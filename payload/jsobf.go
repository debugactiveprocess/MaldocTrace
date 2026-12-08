package payload

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Static resolution of obfuscator.io string arrays (JavaScript). The
// obfuscator moves every string literal into one array (often encoded with
// Base64 and RC4, a key per call site), rotates the array at start-up, and
// replaces each literal with a call to a decoder function: _0x1a2b(0x1f,
// 'key'). The decoder is called through local aliases (var _0x3c = _0x1a2b).
//
// ResolveObfuscatorIO finds the array, the decoders and their aliases,
// determines the rotation by trying each one and keeping the one under which
// every call site decodes to readable text, and rewrites the script with the
// strings in place. A full JavaScript interpreter is not needed.

// JSResolution is the result of ResolveObfuscatorIO.
type JSResolution struct {
	Script   string
	Strings  []string // decoded strings, in call-site order, deduplicated
	Calls    int      // call sites replaced
	Rotation int
	RC4      bool
}

const jsString = `'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"`

var (
	reJSArrayFunc = regexp.MustCompile(`function\s+(_0x[0-9a-f]+)\s*\(\s*\)\s*\{\s*(?:var|const|let)\s+_0x[0-9a-f]+\s*=\s*\[`)
	reJSDecoder   = regexp.MustCompile(`function\s+(_0x[0-9a-f]+)\s*\(\s*(_0x[0-9a-f]+)\s*,\s*_0x[0-9a-f]+\s*\)\s*\{\s*(_0x[0-9a-f]+)\s*=\s*_0x[0-9a-f]+\s*-\s*(0x[0-9a-f]+|\d+)\s*;\s*(?:var|const|let)\s+_0x[0-9a-f]+\s*=\s*(_0x[0-9a-f]+)\s*\(\s*\)`)
	reJSAlias     = regexp.MustCompile(`(_0x[0-9a-f]+)\s*=\s*(_0x[0-9a-f]+)\s*[,;]`)
	reJSCall      = regexp.MustCompile(`(_0x[0-9a-f]+)\s*\(\s*(0x[0-9a-f]+|\d+)\s*(?:,\s*(` + jsString + `))?\s*\)`)
	reJSB64Alpha  = regexp.MustCompile(`'([A-Za-z0-9+/=]{65})'`)
	reJSStrLit    = regexp.MustCompile(jsString)
)

// unquoteJS decodes a JavaScript string literal.
func unquoteJS(lit string) string {
	body := lit[1 : len(lit)-1]
	if !strings.Contains(body, `\`) {
		return body
	}
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' || i+1 >= len(body) {
			b.WriteByte(c)
			continue
		}
		i++
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 < len(body) {
				if v, err := strconv.ParseUint(body[i+1:i+3], 16, 8); err == nil {
					b.WriteRune(rune(v))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case 'u':
			if i+4 < len(body) {
				if v, err := strconv.ParseUint(body[i+1:i+5], 16, 16); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(body[i])
		}
	}
	return b.String()
}

// quoteJS returns a single-quoted JavaScript literal.
func quoteJS(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch {
		case r == '\'' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20:
			b.WriteString(`\x` + strconv.FormatInt(int64(r)|0x100, 16)[1:])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// arrayLiteral parses the string literals of the array starting at open
// ('['), returning nil if an element is not a plain literal.
func arrayLiteral(s string, open int) ([]string, bool) {
	depth := 0
	end := -1
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return nil, false
	}
	body := s[open+1 : end]
	lits := reJSStrLit.FindAllString(body, -1)
	rest := strings.TrimSpace(reJSStrLit.ReplaceAllString(body, ""))
	if strings.Trim(rest, ", \t\r\n") != "" {
		return nil, false
	}
	out := make([]string, len(lits))
	for i, l := range lits {
		out[i] = unquoteJS(l)
	}
	return out, true
}

// obfuscator.io Base64: custom alphabet (lower case first), then the bytes
// are decoded as UTF-8 (decodeURIComponent of %XX escapes).
func jsB64Decode(s, alphabet string) (string, bool) {
	var out []byte
	var acc, n int
	for _, c := range []byte(s) {
		v := strings.IndexByte(alphabet, c)
		if v < 0 || v == 64 {
			continue
		}
		acc = acc<<6 | v
		n++
		if n%4 == 0 {
			out = append(out, byte(acc>>16), byte(acc>>8), byte(acc))
			acc = 0
		}
	}
	switch n % 4 {
	case 2:
		out = append(out, byte(acc>>4))
	case 3:
		out = append(out, byte(acc>>10), byte(acc>>2))
	}
	if utf8.Valid(out) {
		return string(out), true
	}
	if u, err := url.QueryUnescape(string(out)); err == nil {
		return u, true
	}
	return string(out), true
}

func jsRC4(data, key string) string {
	var st [256]int
	for i := range st {
		st[i] = i
	}
	kr := []rune(key)
	if len(kr) == 0 {
		return data
	}
	j := 0
	for i := 0; i < 256; i++ {
		j = (j + st[i] + int(kr[i%len(kr)])) % 256
		st[i], st[j] = st[j], st[i]
	}
	var b strings.Builder
	i, j := 0, 0
	for _, r := range data {
		i = (i + 1) % 256
		j = (j + st[i]) % 256
		st[i], st[j] = st[j], st[i]
		b.WriteRune(rune(int(r) ^ st[(st[i]+st[j])%256]))
	}
	return b.String()
}

func readable(s string) bool {
	if s == "" {
		return true
	}
	bad := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r > 0x7e && r < 0xa0 {
			bad++
		}
	}
	return bad == 0
}

type jsDecoder struct {
	name   string
	offset int
	array  string
	rc4    bool
	b64    bool
}

// ResolveObfuscatorIO resolves the encoded string array of an
// obfuscator.io script. ok is false when the pattern is not found.
func ResolveObfuscatorIO(script string) (JSResolution, bool) {
	res := JSResolution{Script: script}
	if len(script) > maxPSDeobfuscation {
		return res, false
	}
	arrays := map[string][]string{}
	for _, m := range reJSArrayFunc.FindAllStringSubmatchIndex(script, -1) {
		if lits, ok := arrayLiteral(script, m[1]-1); ok && len(lits) > 0 {
			arrays[script[m[2]:m[3]]] = lits
		}
	}
	if len(arrays) == 0 {
		return res, false
	}
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
	if m := reJSB64Alpha.FindStringSubmatch(script); m != nil {
		alphabet = m[1]
	}
	decoders := map[string]*jsDecoder{}
	for _, m := range reJSDecoder.FindAllStringSubmatchIndex(script, -1) {
		name, arr := script[m[2]:m[3]], script[m[10]:m[11]]
		if _, ok := arrays[arr]; !ok {
			continue
		}
		off, _ := strconv.ParseInt(strings.TrimPrefix(script[m[8]:m[9]], "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(script[m[8]:m[9]], "0x")], 64)
		body := script[m[1]:min(len(script), m[1]+3000)]
		d := &jsDecoder{name: name, offset: int(off), array: arr}
		d.b64 = strings.Contains(body, alphabet) || strings.Contains(body, "fromCharCode")
		d.rc4 = d.b64 && strings.Contains(body, "0x100")
		decoders[name] = d
	}
	if len(decoders) == 0 {
		return res, false
	}
	// Aliases (var _0xa = _0xdec, _0xb = _0xdec; also chains).
	alias := map[string]string{}
	for k := range decoders {
		alias[k] = k
	}
	for pass := 0; pass < 4; pass++ {
		for _, m := range reJSAlias.FindAllStringSubmatch(script, -1) {
			if target, ok := alias[m[2]]; ok {
				alias[m[1]] = target
			}
		}
	}
	type site struct {
		start, end int
		dec        *jsDecoder
		idx        int
		key        string
	}
	var sites []site
	for _, m := range reJSCall.FindAllStringSubmatchIndex(script, -1) {
		fn := script[m[2]:m[3]]
		target, ok := alias[fn]
		if !ok {
			continue
		}
		// Skip the decoder's own definition "function _0xdec(".
		if m[0] >= 9 && strings.HasSuffix(strings.TrimRight(script[max(0, m[0]-10):m[0]], " "), "function") {
			continue
		}
		d := decoders[target]
		idx, err := strconv.ParseInt(strings.TrimPrefix(script[m[4]:m[5]], "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(script[m[4]:m[5]], "0x")], 64)
		if err != nil {
			continue
		}
		key := ""
		if m[6] >= 0 {
			key = unquoteJS(script[m[6]:m[7]])
		}
		sites = append(sites, site{start: m[0], end: m[1], dec: d, idx: int(idx) - d.offset, key: key})
	}
	if len(sites) == 0 {
		return res, false
	}
	decode := func(d *jsDecoder, arr []string, rot, idx int, key string) (string, bool) {
		if idx < 0 || idx >= len(arr) {
			return "", false
		}
		s := arr[(idx+rot)%len(arr)]
		if d.b64 {
			var ok bool
			if s, ok = jsB64Decode(s, alphabet); !ok {
				return "", false
			}
			if d.rc4 {
				s = jsRC4(s, key)
			}
		}
		return s, readable(s)
	}
	// The rotation: the shift under which the most call sites decode to
	// readable text (all of them, for the right one, with RC4).
	best, bestScore := 0, -1
	for name, arr := range arrays {
		_ = name
		for rot := 0; rot < len(arr); rot++ {
			score := 0
			for _, st := range sites {
				if st.dec.array != name {
					continue
				}
				if _, ok := decode(st.dec, arr, rot, st.idx, st.key); ok {
					score++
				}
			}
			if score > bestScore {
				best, bestScore = rot, score
			}
		}
	}
	if bestScore <= len(sites)/2 {
		return res, false
	}
	res.Rotation = best
	var b strings.Builder
	last := 0
	seen := map[string]bool{}
	for _, st := range sites {
		s, ok := decode(st.dec, arrays[st.dec.array], best, st.idx, st.key)
		if !ok || st.start < last {
			continue
		}
		res.RC4 = res.RC4 || st.dec.rc4
		b.WriteString(script[last:st.start])
		b.WriteString(quoteJS(s))
		last = st.end
		res.Calls++
		if !seen[s] {
			seen[s] = true
			res.Strings = append(res.Strings, s)
		}
	}
	b.WriteString(script[last:])
	res.Script = b.String()
	return res, res.Calls > 0
}
