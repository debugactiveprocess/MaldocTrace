package payload

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Static PowerShell deobfuscation. Staged droppers hide their script behind
// a few tricks that can be undone without running PowerShell:
//   - a user function that decodes each string literal (keep every second
//     character and reverse, XOR hex bytes with a constant...);
//   - commands run through a variable holding "iex" (.($x) (...), &$x ...);
//   - strings split with +, -join, -f, [char] casts, -replace and .Replace().
//
// DeobfuscatePowerShell recognises those patterns, evaluates them on the
// literals and returns the rewritten script. Nothing is executed.

// PSDeobfuscation is the result of DeobfuscatePowerShell.
type PSDeobfuscation struct {
	Script string
	// Techniques lists what was undone ("string function Name (char skip,
	// reversed)", "iex through variable $x", "concatenation"...).
	Techniques []string
	// APIs lists Windows API names that appear in the deobfuscated script.
	APIs []string
}

// Changed reports whether anything was deobfuscated.
func (d PSDeobfuscation) Changed() bool { return len(d.Techniques) > 0 }

// Strong reports whether something beyond literal concatenation and [char]
// casts was undone (a decoder function, iex through a variable, -f, -join,
// -replace).
func (d PSDeobfuscation) Strong() bool {
	for _, t := range d.Techniques {
		if t != "concatenation" && t != "[char] casts" {
			return true
		}
	}
	return false
}

const maxPSDeobfuscation = 4 << 20

// psString matches a single- or double-quoted PowerShell string literal.
const psString = `'(?:[^']|'')*'|"(?:[^"` + "`" + `]|` + "`" + `.|"")*"`

var (
	rePSFunc      = regexp.MustCompile(`(?i)\bfunction\s+([A-Za-z_][\w-]*)\s*(?:\(\s*(?:\[[\w.\[\]]+\]\s*)?\$(\w+)\s*\))?\s*\{`)
	rePSSkipLoop  = regexp.MustCompile(`(?i)for\s*\(\s*\$(\w+)\s*=\s*(\d+)\s*;\s*\$(\w+)\s*-lt\s*\$\w+\.Length\s*(-\s*\d+)?\s*;\s*\$\w+\s*\+=\s*\(?([\d+\s]+)\)?\s*\)`)
	rePSReverse   = regexp.MustCompile(`(?i)\[\s*\(\s*\$\w+\.Length\s*-\s*1\s*\)\s*\.\.\s*0\s*\]|\[\s*-1\s*\.\.\s*-\s*\(?\s*\$\w+\.Length\s*\)?\s*\]|\[array\]::Reverse`)
	rePSXor       = regexp.MustCompile(`(?i)-bxor\s*(0x[0-9a-f]+|\d+)`)
	rePSSubstr1   = regexp.MustCompile(`(?i)Substring\(\s*\$\w+\s*,\s*1\s*\)`)
	rePSHexPair   = regexp.MustCompile(`(?i)Substring\(\s*\$\w+\s*,\s*2\s*\)|ToByte\([^)]*,\s*16\s*\)`)
	rePSLitAssign = regexp.MustCompile(`(?m)(^|[;{\n]\s*)\$(\w+)\s*=\s*(` + psString + `)\s*(?:;|$|\n|\})`)
	rePSConcat    = regexp.MustCompile(`(` + psString + `)\s*\+\s*(` + psString + `)`)
	rePSChar      = regexp.MustCompile(`(?i)\[char\]\s*(0x[0-9a-f]+|\d+)`)
	rePSJoinList  = regexp.MustCompile(`(?i)-join\s*\(\s*((?:` + psString + `)(?:\s*,\s*(?:` + psString + `))*)\s*\)`)
	rePSFormat    = regexp.MustCompile(`(?i)(` + psString + `)\s*-f\s*((?:` + psString + `)(?:\s*,\s*(?:` + psString + `))*)`)
	rePSReplaceOp = regexp.MustCompile(`(?i)(` + psString + `)\s*-c?replace\s*(` + psString + `)\s*,\s*(` + psString + `)`)
	rePSReplaceM  = regexp.MustCompile(`(` + psString + `)\.Replace\(\s*(` + psString + `)\s*,\s*(` + psString + `)\s*\)`)
	rePSParenLit  = regexp.MustCompile(`(^|[^\w\])])\(\s*(` + psString + `)\s*\)`)
	rePSInvokeVar = regexp.MustCompile(`([.&])\s*\(\s*\$(\w+)\s*\)|([.&])\s*\$(\w+)\b`)
	rePSIexLit    = regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\s*\(?\s*(` + psString + `)\s*\)?`)
	rePSAPI       = regexp.MustCompile(`\b(VirtualAlloc(?:Ex)?|VirtualProtect(?:Ex)?|CallWindowProc[AW]?|NtProtectVirtualMemory|NtAllocateVirtualMemory|NtWriteVirtualMemory|CreateThread|CreateRemoteThread|WriteProcessMemory|ReadProcessMemory|OpenProcess|LoadLibrary[AW]?|GetProcAddress|GetModuleHandle[AW]?|RtlMoveMemory|EnumWindows|EnumDesktopWindows|ShellExecute[AW]?|WinExec|CreateProcess[AW]?|URLDownloadToFile[AW]?|InternetOpen[AW]?|InternetReadFile|NtQueueApcThread|QueueUserAPC|SetThreadContext|ResumeThread|AmsiScanBuffer|EtwEventWrite|DefineDynamicAssembly|GetDelegateForFunctionPointer)\b`)
)

var psIexAliases = map[string]bool{"iex": true, "invoke-expression": true}

// unquotePS returns the value of a PowerShell string literal.
func unquotePS(lit string) string {
	if len(lit) < 2 {
		return lit
	}
	body := lit[1 : len(lit)-1]
	if lit[0] == '\'' {
		return strings.ReplaceAll(body, "''", "'")
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '`' && i+1 < len(body) {
			i++
			switch body[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			default:
				b.WriteByte(body[i])
			}
			continue
		}
		if c == '"' && i+1 < len(body) && body[i+1] == '"' {
			i++
		}
		b.WriteByte(c)
	}
	return b.String()
}

// quotePS returns a single-quoted literal for s.
func quotePS(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// psStringFunc is a user function recognised as a string decoder.
type psStringFunc struct {
	name   string
	desc   string
	decode func(string) (string, bool)
}

// matchBrace returns the index of the brace closing the one at open.
func matchBrace(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func sumDigits(expr string) int {
	n := 0
	for _, part := range strings.Split(expr, "+") {
		v, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return 0
		}
		n += v
	}
	return n
}

// findStringFuncs recognises the decoder functions of a script.
func findStringFuncs(script string) []psStringFunc {
	var out []psStringFunc
	for _, m := range rePSFunc.FindAllStringSubmatchIndex(script, -1) {
		open := m[1] - 1
		end := matchBrace(script, open)
		if end < 0 {
			continue
		}
		name := script[m[2]:m[3]]
		body := script[open+1 : end]
		if l := rePSSkipLoop.FindStringSubmatch(body); l != nil && rePSSubstr1.MatchString(body) && !rePSXor.MatchString(body) {
			start, _ := strconv.Atoi(l[2])
			tail := 0
			if l[4] != "" {
				tail, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l[4], "-")))
			}
			step := sumDigits(l[5])
			reverse := rePSReverse.MatchString(body)
			if step <= 0 {
				continue
			}
			desc := "keeps every " + ordinal(step) + " character"
			if reverse {
				desc += ", reversed"
			}
			out = append(out, psStringFunc{name: name, desc: desc, decode: func(s string) (string, bool) {
				var b strings.Builder
				for i := start; i < len(s)-tail; i += step {
					b.WriteByte(s[i])
				}
				r := b.String()
				if reverse {
					r = reverseString(r)
				}
				return r, true
			}})
			continue
		}
		if x := rePSXor.FindStringSubmatch(body); x != nil && rePSHexPair.MatchString(body) {
			key, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(x[1]), "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(strings.ToLower(x[1]), "0x")], 64)
			if err != nil {
				continue
			}
			k := byte(key)
			out = append(out, psStringFunc{name: name, desc: "hex bytes XORed with 0x" + strconv.FormatInt(key&0xFF, 16), decode: func(s string) (string, bool) {
				s = strings.TrimSpace(s)
				if len(s)%2 != 0 || s == "" {
					return "", false
				}
				b := make([]byte, len(s)/2)
				for i := range b {
					v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
					if err != nil {
						return "", false
					}
					b[i] = byte(v) ^ k
				}
				return string(b), true
			}})
		}
	}
	return out
}

func ordinal(n int) string {
	switch n {
	case 2:
		return "second"
	case 3:
		return "third"
	}
	return strconv.Itoa(n) + "th"
}

func reverseString(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func splitPSList(list string) []string {
	re := regexp.MustCompile(psString)
	var out []string
	for _, lit := range re.FindAllString(list, -1) {
		out = append(out, unquotePS(lit))
	}
	return out
}

// DeobfuscatePowerShell statically undoes common PowerShell obfuscation.
func DeobfuscatePowerShell(script string) PSDeobfuscation {
	res := PSDeobfuscation{Script: script}
	if len(script) > maxPSDeobfuscation {
		return res
	}
	used := map[string]bool{}
	note := func(t string) {
		if !used[t] {
			used[t] = true
			res.Techniques = append(res.Techniques, t)
		}
	}
	s := script
	funcs := findStringFuncs(s)
	for pass := 0; pass < 6; pass++ {
		before := s
		// Decoder functions applied to literals: Name 'x', Name('x'), (Name 'x').
		for _, f := range funcs {
			n := regexp.QuoteMeta(f.name)
			re := regexp.MustCompile(`(?i)\(\s*` + n + `\s+(` + psString + `)\s*\)|\b` + n + `\s*\(\s*(` + psString + `)\s*\)|\b` + n + `\s+(` + psString + `)`)
			s = replaceCode(s, re, func(sub []string) string {
				lit := sub[1] + sub[2] + sub[3]
				dec, ok := f.decode(unquotePS(lit))
				if !ok {
					return sub[0]
				}
				note("string function " + f.name + " (" + f.desc + ")")
				return quotePS(dec)
			})
		}
		// Constant folding.
		s = foldAll(s, rePSConcat, func(m []string) (string, bool) {
			return quotePS(unquotePS(m[1]) + unquotePS(m[2])), true
		}, "concatenation", note)
		s = foldAll(s, rePSChar, func(m []string) (string, bool) {
			v, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(m[1]), "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(strings.ToLower(m[1]), "0x")], 32)
			if err != nil || v < 0 || v > 0x10FFFF {
				return "", false
			}
			return quotePS(string(rune(v))), true
		}, "[char] casts", note)
		s = foldAll(s, rePSParenLit, func(m []string) (string, bool) {
			return m[1] + m[2], true
		}, "parentheses", func(string) {})
		s = foldAll(s, rePSJoinList, func(m []string) (string, bool) {
			return quotePS(strings.Join(splitPSList(m[1]), "")), true
		}, "-join", note)
		s = foldAll(s, rePSFormat, func(m []string) (string, bool) {
			args := splitPSList(m[2])
			out := regexp.MustCompile(`\{(\d+)\}`).ReplaceAllStringFunc(unquotePS(m[1]), func(p string) string {
				i, _ := strconv.Atoi(p[1 : len(p)-1])
				if i < len(args) {
					return args[i]
				}
				return p
			})
			return quotePS(out), true
		}, "-f format", note)
		s = foldAll(s, rePSReplaceOp, func(m []string) (string, bool) {
			re, err := regexp.Compile("(?i)" + unquotePS(m[2]))
			if err != nil {
				return "", false
			}
			return quotePS(re.ReplaceAllLiteralString(unquotePS(m[1]), unquotePS(m[3]))), true
		}, "-replace", note)
		s = foldAll(s, rePSReplaceM, func(m []string) (string, bool) {
			return quotePS(strings.ReplaceAll(unquotePS(m[1]), unquotePS(m[2]), unquotePS(m[3]))), true
		}, ".Replace()", note)
		// Commands run through a variable holding "iex".
		vars := map[string]string{}
		for _, m := range rePSLitAssign.FindAllStringSubmatch(s, -1) {
			vars[strings.ToLower(m[2])] = unquotePS(m[3])
		}
		s = replaceCode(s, rePSInvokeVar, func(sub []string) string {
			name := sub[2]
			if name == "" {
				name = sub[4]
			}
			v, ok := vars[strings.ToLower(name)]
			if !ok || !psIexAliases[strings.ToLower(strings.TrimSpace(v))] {
				return sub[0]
			}
			note("iex through variable $" + name)
			return "iex"
		})
		// iex 'code': put the code in place.
		s = replaceCode(s, rePSIexLit, func(sub []string) string {
			note("iex of a literal")
			return unquotePS(sub[1])
		})
		if s == before {
			break
		}
	}
	res.Script = s
	seen := map[string]bool{}
	for _, a := range rePSAPI.FindAllString(s, -1) {
		if !seen[a] {
			seen[a] = true
			res.APIs = append(res.APIs, a)
		}
	}
	sort.Strings(res.APIs)
	return res
}

func foldAll(s string, re *regexp.Regexp, fn func([]string) (string, bool), what string, note func(string)) string {
	for i := 0; i < 64; i++ {
		changed := false
		s = replaceCode(s, re, func(sub []string) string {
			out, ok := fn(sub)
			if !ok || out == sub[0] {
				return sub[0]
			}
			changed = true
			return out
		})
		if !changed {
			break
		}
		note(what)
	}
	return s
}

// literalMask marks the bytes of s that are inside a string literal (the
// opening quote itself is code).
func literalMask(s string) []bool {
	mask := make([]bool, len(s)+1)
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 {
			if c == '\'' || c == '"' {
				quote = c
			}
			continue
		}
		mask[i] = true
		switch {
		case quote == '"' && c == '`' && i+1 < len(s):
			i++
			mask[i] = true
		case c == quote && i+1 < len(s) && s[i+1] == quote:
			i++
			mask[i] = true
		case c == quote:
			quote = 0
		}
	}
	return mask
}

// replaceCode replaces the matches of re that start outside string literals.
// A match that starts inside a literal is skipped and the search resumes just
// after its first byte, so a real match it overlaps is still found.
func replaceCode(s string, re *regexp.Regexp, fn func([]string) string) string {
	if !re.MatchString(s) {
		return s
	}
	mask := literalMask(s)
	var b strings.Builder
	last, pos := 0, 0
	for pos <= len(s) {
		loc := re.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			break
		}
		for i := range loc {
			if loc[i] >= 0 {
				loc[i] += pos
			}
		}
		if mask[loc[0]] {
			pos = loc[0] + 1
			continue
		}
		sub := make([]string, len(loc)/2)
		for i := range sub {
			if loc[2*i] >= 0 {
				sub[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(fn(sub))
		last = loc[1]
		pos = loc[1]
		if loc[1] == loc[0] {
			pos++
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// PSFileRead is a file a PowerShell script reads and decodes: Base64 text
// read with [IO.File]::ReadAllText, optionally cut at an offset with
// Encoding.GetString(bytes, offset, length).
type PSFileRead struct {
	Path   string // with the environment variable kept, e.g. %appdata%\x.dat
	Base64 bool
	Offset int
	Latin1 bool // decoded with code page 28591
}

var (
	rePSJoinPath   = regexp.MustCompile(`(?i)\$(\w+)\s*=\s*Join-Path\s+\$env:(\w+)\s+(\$\w+|` + psString + `)`)
	rePSReadAll    = regexp.MustCompile(`(?i)\[IO\.File\]::ReadAllText\(\s*\$(\w+)\s*\)`)
	rePSB64ReadAll = regexp.MustCompile(`(?i)FromBase64String\(\s*\(*\s*\[IO\.File\]::ReadAllText\(\s*\$(\w+)\s*\)`)
	rePSGetStrOff  = regexp.MustCompile(`(?i)GetEncoding\(\s*(\d+)\s*\)\.GetString\(\s*\$\w+\s*,\s*(\d+)\s*,`)
)

// FileReads lists the files a (deobfuscated) script reads and decodes.
func FileReads(script string) []PSFileRead {
	vars := map[string]string{}
	for _, m := range rePSLitAssign.FindAllStringSubmatch(script, -1) {
		vars[strings.ToLower(m[2])] = unquotePS(m[3])
	}
	paths := map[string]string{}
	for _, m := range rePSJoinPath.FindAllStringSubmatch(script, -1) {
		leaf := m[3]
		if strings.HasPrefix(leaf, "$") {
			v, ok := vars[strings.ToLower(leaf[1:])]
			if !ok {
				continue
			}
			leaf = v
		} else {
			leaf = unquotePS(leaf)
		}
		paths[strings.ToLower(m[1])] = "%" + strings.ToLower(m[2]) + "%\\" + leaf
	}
	b64 := map[string]bool{}
	for _, m := range rePSB64ReadAll.FindAllStringSubmatch(script, -1) {
		b64[strings.ToLower(m[1])] = true
	}
	offset, latin1 := 0, false
	if m := rePSGetStrOff.FindStringSubmatch(script); m != nil {
		offset, _ = strconv.Atoi(m[2])
		latin1 = m[1] == "28591" || m[1] == "1252"
	}
	var out []PSFileRead
	seen := map[string]bool{}
	for _, m := range rePSReadAll.FindAllStringSubmatch(script, -1) {
		v := strings.ToLower(m[1])
		p, ok := paths[v]
		if !ok || seen[p] {
			continue
		}
		seen[p] = true
		fr := PSFileRead{Path: p, Base64: b64[v]}
		if fr.Base64 {
			fr.Offset, fr.Latin1 = offset, latin1
		}
		out = append(out, fr)
	}
	return out
}
