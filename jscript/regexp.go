package jscript

import (
	"regexp"
	"strconv"
	"strings"
)

// regex is a compiled regular expression. JScript patterns are translated
// to Go's RE2 syntax; constructs RE2 does not have (backreferences,
// lookahead) are approximated and reported, so a script that uses them
// keeps running.
type regex struct {
	re     *regexp.Regexp
	source string
	flags  string
	global bool
	// approx lists the constructs that were approximated.
	approx []string
	// Matches of the last string searched from a non-zero offset.
	lastIn  Value
	lastAll [][]int
}

// maxRegexMatches bounds the matches collected over one string.
const maxRegexMatches = 1 << 20

// translateRegex rewrites a JScript pattern for Go's regexp package.
func translateRegex(src string) (string, []string) {
	var b strings.Builder
	var approx []string
	note := func(s string) {
		for _, a := range approx {
			if a == s {
				return
			}
		}
		approx = append(approx, s)
	}
	// Capture group sources, for the approximation of backreferences.
	type open struct {
		start   int
		capture bool
		drop    bool // a lookahead being removed
		mark    int
		ngroups int
	}
	var stack []open
	var groups []string
	nGroups := strings.Count(src, "(")
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch c {
		case '\\':
			if i+1 >= len(src) {
				b.WriteString(`\\`)
				continue
			}
			i++
			i += writeEscape(&b, src, i, false, groups, nGroups, note)
		case '[':
			i = writeClass(&b, src, i, note)
		case '(':
			o := open{start: b.Len(), capture: true, mark: b.Len(), ngroups: len(groups)}
			rest := src[i+1:]
			switch {
			case strings.HasPrefix(rest, "?="), strings.HasPrefix(rest, "?!"):
				note("lookahead")
				o.capture, o.drop = false, true
				i += 2
				b.WriteString("(?:")
			case strings.HasPrefix(rest, "?<="), strings.HasPrefix(rest, "?<!"):
				note("lookbehind")
				o.capture, o.drop = false, true
				i += 3
				b.WriteString("(?:")
			case strings.HasPrefix(rest, "?:"):
				o.capture = false
				i += 2
				b.WriteString("(?:")
			default:
				if strings.HasPrefix(rest, "?<") {
					o.capture = true
				}
				b.WriteByte('(')
				groups = append(groups, "")
				o.mark = len(groups) - 1
			}
			stack = append(stack, o)
		case ')':
			if len(stack) == 0 {
				b.WriteString(`\)`)
				continue
			}
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if o.drop {
				// The assertion is removed: it consumed nothing.
				// Its capture groups stay, empty, so the numbering holds.
				s := b.String()[:o.start]
				b.Reset()
				b.WriteString(s)
				b.WriteString(strings.Repeat("()", len(groups)-o.ngroups))
				continue
			}
			b.WriteByte(')')
			if o.capture && o.mark < len(groups) {
				inner := b.String()[o.start:]
				groups[o.mark] = "(?:" + inner[1:]
			}
		case '{':
			// A brace that does not start a quantifier is a literal.
			if j := strings.IndexByte(src[i:], '}'); j > 1 && isQuantifier(src[i+1:i+j]) {
				b.WriteString(src[i : i+j+1])
				i += j
			} else {
				b.WriteString(`\{`)
			}
		case '}':
			b.WriteString(`\}`)
		default:
			b.WriteByte(c)
		}
	}
	for range stack {
		note("group without its closing parenthesis")
		b.WriteByte(')')
	}
	return b.String(), approx
}

func isQuantifier(s string) bool {
	lo, hi, has := strings.Cut(s, ",")
	if _, err := strconv.Atoi(lo); err != nil {
		return false
	}
	if has && hi != "" {
		if _, err := strconv.Atoi(hi); err != nil {
			return false
		}
	}
	return true
}

// writeEscape writes the translation of the escape whose character is at
// src[i] and returns how many extra bytes it consumed.
func writeEscape(b *strings.Builder, src string, i int, inClass bool, groups []string, nGroups int, note func(string)) int {
	c := src[i]
	hex := func(n int) (uint64, bool) {
		if i+1+n > len(src) {
			return 0, false
		}
		v, err := strconv.ParseUint(src[i+1:i+1+n], 16, 32)
		return v, err == nil
	}
	switch {
	case strings.IndexByte("dDwWsSnrtfv", c) >= 0:
		b.WriteByte('\\')
		b.WriteByte(c)
	case c == 'b' && inClass:
		b.WriteString(`\x08`)
	case c == 'b' || c == 'B':
		b.WriteByte('\\')
		b.WriteByte(c)
	case c == 'x':
		if v, ok := hex(2); ok {
			b.WriteString(`\x{` + strconv.FormatUint(v, 16) + `}`)
			return 2
		}
		b.WriteByte('x')
	case c == 'u':
		if v, ok := hex(4); ok {
			if v >= 0xD800 && v <= 0xDFFF {
				v = 0xFFFD
			}
			b.WriteString(`\x{` + strconv.FormatUint(v, 16) + `}`)
			return 4
		}
		b.WriteByte('u')
	case c == 'c' && i+1 < len(src):
		b.WriteString(`\x{` + strconv.FormatUint(uint64(src[i+1]&31), 16) + `}`)
		return 1
	case c == '0' && (i+1 >= len(src) || src[i+1] < '0' || src[i+1] > '9'):
		b.WriteString(`\x00`)
	case c >= '0' && c <= '9':
		j := i
		for j < len(src) && src[j] >= '0' && src[j] <= '9' && j < i+2 {
			j++
		}
		n, _ := strconv.Atoi(src[i:j])
		if inClass || n > nGroups {
			// An octal escape.
			j = i
			v := 0
			for j < len(src) && src[j] >= '0' && src[j] <= '7' && j < i+3 {
				v = v*8 + int(src[j]-'0')
				j++
			}
			if j == i {
				b.WriteString(regexp.QuoteMeta(string(c)))
				return 0
			}
			b.WriteString(`\x{` + strconv.FormatUint(uint64(v), 16) + `}`)
			return j - i - 1
		}
		for n > len(groups) && j > i+1 {
			j--
			n, _ = strconv.Atoi(src[i:j])
		}
		// A backreference: RE2 has none. The group's own pattern stands
		// in for the text it matched.
		note("backreference")
		if n >= 1 && n <= len(groups) && groups[n-1] != "" && b.Len()+len(groups[n-1]) < 1<<16 {
			b.WriteString(groups[n-1])
		} else {
			b.WriteString("(?:)")
		}
		return j - i - 1
	case c < 0x80 && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
		b.WriteByte('\\')
		b.WriteByte(c)
	default:
		b.WriteByte(c) // identity escape of a letter or a non-ASCII rune
	}
	return 0
}

// writeClass translates the character class that starts at src[i] and
// returns the index of its closing bracket.
func writeClass(b *strings.Builder, src string, i int, note func(string)) int {
	j := i + 1
	neg := j < len(src) && src[j] == '^'
	if neg {
		j++
	}
	if j < len(src) && src[j] == ']' {
		// [] matches nothing and [^] anything.
		if neg {
			b.WriteString(`(?s:.)`)
		} else {
			b.WriteString(`[^\x{0}-\x{10FFFF}]`)
		}
		return j
	}
	b.WriteByte('[')
	if neg {
		b.WriteByte('^')
	}
	for ; j < len(src); j++ {
		c := src[j]
		switch c {
		case ']':
			b.WriteByte(']')
			return j
		case '\\':
			if j+1 >= len(src) {
				b.WriteString(`\\`)
				continue
			}
			j++
			j += writeEscape(b, src, j, true, nil, 0, note)
		case '[':
			b.WriteString(`\[`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte(']')
	return j
}

// compileRegex compiles a JScript pattern. A pattern that cannot be used
// even after translation yields ok == false.
func compileRegex(source, flags string) (*regex, bool) {
	r := &regex{source: source, flags: flags}
	prefix := ""
	for _, f := range flags {
		switch f {
		case 'g':
			r.global = true
		case 'i':
			prefix += "i"
		case 'm':
			prefix += "m"
		case 's':
			prefix += "s"
		}
	}
	pat, approx := translateRegex(source)
	r.approx = approx
	if prefix != "" {
		pat = "(?" + prefix + ")" + pat
	}
	if len(pat) > 1<<16 {
		return r, false
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return r, false
	}
	r.re = re
	return r, true
}
