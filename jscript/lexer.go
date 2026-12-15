// Package jscript implements a JScript (ECMAScript 3 with the common
// ECMAScript 5 additions) interpreter for the emulation of Windows Script
// Host, HTA and WSF loaders. Like the VBA runtime it never touches the
// host system: ActiveXObject, GetObject and WScript go through the
// runtime.Host interface, whose simulated objects record events.
package jscript

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tKeyword
	tNum
	tStr
	tRegex
	tPunct
	tTemplate
	tCC // conditional compilation directive or variable (@if, @_jscript_version)
)

type token struct {
	kind tokKind
	nl   bool // a line terminator precedes the token
	text string
	num  float64
	str  Value   // decoded string literal
	tpl  []Value // template literal: cooked strings
	tsrc []string
	pos  int
	end  int
}

var keywords = map[string]bool{
	"break": true, "case": true, "catch": true, "continue": true, "default": true, "delete": true,
	"do": true, "else": true, "finally": true, "for": true, "function": true, "if": true, "in": true,
	"instanceof": true, "new": true, "return": true, "switch": true, "this": true, "throw": true,
	"try": true, "typeof": true, "var": true, "void": true, "while": true, "with": true,
	"null": true, "true": true, "false": true, "let": true, "const": true, "debugger": true,
}

// maxSourceSize bounds the script text one parse accepts.
const maxSourceSize = 32 << 20

type lexer struct {
	src   string
	pos   int
	toks  []token
	errs  []ParseError
	cc    bool // conditional compilation is active
	prev  tokKind
	prevT string
	nl    bool
}

// ParseError is a syntax error with its source offset.
type ParseError struct {
	Pos int
	Msg string
}

func (l *lexer) errorf(pos int, msg string) {
	if len(l.errs) < 20 {
		l.errs = append(l.errs, ParseError{Pos: pos, Msg: msg})
	}
}

func isIdentStart(r rune) bool {
	return r == '$' || r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r >= 0x80 && r != 0xA0 && r != 0xFEFF && r != 0x2028 && r != 0x2029 && !unicode.IsSpace(r) && r != utf8.RuneError
}

func isIdentPart(r rune) bool { return isIdentStart(r) || r >= '0' && r <= '9' }

var puncts = []string{
	">>>=", "...", "===", "!==", "<<=", ">>=", ">>>", "=>", "==", "!=", "<=", ">=", "&&", "||", "++", "--",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
}

// regexAllowed reports whether a '/' at this point starts a regular
// expression literal rather than a division, from the previous token.
func (l *lexer) regexAllowed() bool {
	switch l.prev {
	case tNum, tStr, tRegex, tIdent, tTemplate, tCC:
		return false
	case tKeyword:
		switch l.prevT {
		case "this", "null", "true", "false":
			return false
		}
		return true
	case tPunct:
		switch l.prevT {
		case ")", "]", "}", "++", "--":
			return false
		}
	}
	return true
}

func (l *lexer) emit(t token) {
	t.nl = l.nl
	l.nl = false
	l.prev, l.prevT = t.kind, t.text
	l.toks = append(l.toks, t)
}

// lex tokenizes the whole source.
func lex(src string) ([]token, []ParseError) {
	if len(src) > maxSourceSize {
		src = src[:maxSourceSize]
	}
	l := &lexer{src: src, prev: tPunct, prevT: ";"}
	for l.step() {
	}
	l.emit(token{kind: tEOF, pos: len(src), end: len(src)})
	return l.toks, l.errs
}

func (l *lexer) step() bool {
	s := l.src
	if l.pos >= len(s) {
		return false
	}
	c := s[l.pos]
	switch {
	case c == '\n' || c == '\r':
		l.nl = true
		l.pos++
		return true
	case c == ' ' || c == '\t' || c == '\v' || c == '\f':
		l.pos++
		return true
	case c == '/' && l.pos+1 < len(s) && s[l.pos+1] == '/':
		// "//@cc_on" and "//@if" lines are conditional compilation.
		if strings.HasPrefix(s[l.pos:], "//@") && ccDirective(s[l.pos+3:]) {
			l.cc = true
			l.pos += 2
			return true
		}
		l.skipLine()
		return true
	case c == '/' && l.pos+1 < len(s) && s[l.pos+1] == '*':
		if strings.HasPrefix(s[l.pos:], "/*@") && (l.cc || ccDirective(s[l.pos+3:])) {
			// "/*@cc_on ... @*/": the comment body is code under JScript.
			l.cc = true
			l.pos += 2
			return true
		}
		end := strings.Index(s[l.pos+2:], "*/")
		if end < 0 {
			l.pos = len(s)
			return false
		}
		if strings.ContainsAny(s[l.pos:l.pos+2+end], "\r\n") {
			l.nl = true
		}
		l.pos += end + 4
		return true
	case c == '@' && l.cc && strings.HasPrefix(s[l.pos:], "@*/"):
		l.pos += 3
		return true
	case c == '<' && strings.HasPrefix(s[l.pos:], "<!--"):
		l.skipLine()
		return true
	case c == '-' && l.nl && strings.HasPrefix(s[l.pos:], "-->"):
		l.skipLine()
		return true
	case c == '@':
		return l.lexCC()
	case c == '"' || c == '\'':
		return l.lexString(c)
	case c == '`':
		return l.lexTemplate()
	case c >= '0' && c <= '9' || c == '.' && l.pos+1 < len(s) && s[l.pos+1] >= '0' && s[l.pos+1] <= '9':
		return l.lexNumber()
	case c == '/' && l.regexAllowed():
		return l.lexRegex()
	}
	r, size := utf8.DecodeRuneInString(s[l.pos:])
	if r == '\\' || isIdentStart(r) {
		return l.lexIdent()
	}
	if r >= 0x80 {
		// Unicode white space, a byte-order mark or an invalid byte.
		if r == 0x2028 || r == 0x2029 {
			l.nl = true
		}
		l.pos += size
		return true
	}
	for _, p := range puncts {
		if strings.HasPrefix(s[l.pos:], p) {
			l.emit(token{kind: tPunct, text: p, pos: l.pos, end: l.pos + len(p)})
			l.pos += len(p)
			return true
		}
	}
	if strings.IndexByte("{}()[];,<>+-*/%&|^!~?:=.", c) >= 0 {
		l.emit(token{kind: tPunct, text: s[l.pos : l.pos+1], pos: l.pos, end: l.pos + 1})
		l.pos++
		return true
	}
	l.errorf(l.pos, "unexpected character "+strconv.QuoteRune(r))
	l.pos += size
	return true
}

func (l *lexer) skipLine() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
		l.pos++
	}
}

func (l *lexer) lexIdent() bool {
	s := l.src
	start := l.pos
	var b strings.Builder
	escaped := false
	for l.pos < len(s) {
		r, size := utf8.DecodeRuneInString(s[l.pos:])
		if r == '\\' && strings.HasPrefix(s[l.pos:], `\u`) && l.pos+6 <= len(s) {
			if n, err := strconv.ParseUint(s[l.pos+2:l.pos+6], 16, 16); err == nil {
				b.WriteRune(rune(n))
				l.pos += 6
				escaped = true
				continue
			}
		}
		if !isIdentPart(r) {
			break
		}
		b.WriteString(s[l.pos : l.pos+size])
		l.pos += size
	}
	if l.pos == start {
		l.errorf(l.pos, "unexpected character '\\'")
		l.pos++
		return true
	}
	name := b.String()
	kind := tIdent
	if keywords[name] && !escaped {
		kind = tKeyword
	}
	l.emit(token{kind: kind, text: name, pos: start, end: l.pos})
	return true
}

func (l *lexer) lexNumber() bool {
	s := l.src
	start := l.pos
	i := l.pos
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	radix := func(base int, ok func(c byte) bool) bool {
		j := i + 2
		for j < len(s) && (ok(s[j]) || s[j] == '_') {
			j++
		}
		if j == i+2 {
			return false
		}
		n, err := strconv.ParseUint(strings.ReplaceAll(s[i+2:j], "_", ""), base, 64)
		f := float64(n)
		if err != nil {
			f = parseBigRadix(s[i+2:j], base)
		}
		l.pos = j
		l.emit(token{kind: tNum, num: f, pos: start, end: j})
		return true
	}
	if s[i] == '0' && i+1 < len(s) {
		switch s[i+1] {
		case 'x', 'X':
			if radix(16, func(c byte) bool { return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'f' }) {
				return true
			}
		case 'b', 'B':
			if radix(2, func(c byte) bool { return c == '0' || c == '1' }) {
				return true
			}
		case 'o', 'O':
			if radix(8, func(c byte) bool { return c >= '0' && c <= '7' }) {
				return true
			}
		}
		// Legacy octal literal: 0 followed by octal digits only.
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '7' {
			j++
		}
		if j > i+1 && (j >= len(s) || !isDigit(s[j]) && s[j] != '.' && s[j] != 'e' && s[j] != 'E') {
			n, _ := strconv.ParseUint(s[i+1:j], 8, 64)
			l.pos = j
			l.emit(token{kind: tNum, num: float64(n), pos: start, end: j})
			return true
		}
	}
	for i < len(s) && (isDigit(s[i]) || s[i] == '_' && i+1 < len(s) && isDigit(s[i+1])) {
		i++
	}
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			i = j
		}
	}
	f, _ := strconv.ParseFloat(strings.ReplaceAll(s[start:i], "_", ""), 64)
	if i < len(s) && s[i] == 'n' { // BigInt suffix: read as a number
		i++
	}
	l.pos = i
	l.emit(token{kind: tNum, num: f, pos: start, end: i})
	return true
}

func parseBigRadix(digits string, base int) float64 {
	f := 0.0
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if c == '_' {
			continue
		}
		d := 0
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		default:
			d = int(c|0x20-'a') + 10
		}
		f = f*float64(base) + float64(d)
	}
	return f
}

// readEscape decodes the escape sequence after a backslash at s[i] and
// returns the code units it stands for and the bytes consumed.
func readEscape(s string, i int, out []uint16) ([]uint16, int) {
	if i >= len(s) {
		return out, 0
	}
	hex := func(n int) (uint64, bool) {
		if i+1+n > len(s) {
			return 0, false
		}
		v, err := strconv.ParseUint(s[i+1:i+1+n], 16, 32)
		return v, err == nil
	}
	switch c := s[i]; c {
	case 'n':
		return append(out, '\n'), 1
	case 'r':
		return append(out, '\r'), 1
	case 't':
		return append(out, '\t'), 1
	case 'b':
		return append(out, '\b'), 1
	case 'f':
		return append(out, '\f'), 1
	case 'v':
		return append(out, '\v'), 1
	case 'x':
		if v, ok := hex(2); ok {
			return append(out, uint16(v)), 3
		}
		return append(out, 'x'), 1
	case 'u':
		if i+1 < len(s) && s[i+1] == '{' {
			if j := strings.IndexByte(s[i:], '}'); j > 2 && j <= 8 {
				if v, err := strconv.ParseUint(s[i+2:i+j], 16, 32); err == nil && v <= 0x10FFFF {
					return appendRune(out, rune(v)), j + 1
				}
			}
		}
		if v, ok := hex(4); ok {
			return append(out, uint16(v)), 5
		}
		return append(out, 'u'), 1
	case '\r':
		if i+1 < len(s) && s[i+1] == '\n' {
			return out, 2
		}
		return out, 1
	case '\n':
		return out, 1
	case '0', '1', '2', '3', '4', '5', '6', '7':
		j, v := i, 0
		for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' && v*8+int(s[j]-'0') <= 255 {
			v = v*8 + int(s[j]-'0')
			j++
		}
		return append(out, uint16(v)), j - i
	}
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size == 1 {
		return append(out, uint16(s[i])), 1
	}
	return appendRune(out, r), size
}

func appendRune(out []uint16, r rune) []uint16 {
	if r >= 0x10000 {
		r -= 0x10000
		return append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
	}
	return append(out, uint16(r))
}

func (l *lexer) lexString(quote byte) bool {
	s := l.src
	start := l.pos
	i := l.pos + 1
	// Fast path: plain ASCII without escapes.
	j := i
	for j < len(s) && s[j] != quote && s[j] != '\\' && s[j] != '\n' && s[j] != '\r' && s[j] < 0x80 {
		j++
	}
	if j < len(s) && s[j] == quote {
		l.pos = j + 1
		l.emit(token{kind: tStr, str: s[i:j], pos: start, end: l.pos})
		return true
	}
	var u []uint16
	for i < len(s) {
		c := s[i]
		if c == quote {
			i++
			l.pos = i
			l.emit(token{kind: tStr, str: fromUnits(u), pos: start, end: i})
			return true
		}
		if c == '\n' || c == '\r' {
			break
		}
		if c == '\\' {
			var n int
			u, n = readEscape(s, i+1, u)
			i += 1 + n
			continue
		}
		if c < 0x80 {
			u = append(u, uint16(c))
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			u = append(u, uint16(c)) // a stray byte of a legacy code page
		} else {
			u = appendRune(u, r)
		}
		i += size
	}
	l.errorf(start, "unterminated string constant")
	l.pos = i
	l.emit(token{kind: tStr, str: fromUnits(u), pos: start, end: i})
	return true
}

func (l *lexer) lexRegex() bool {
	s := l.src
	start := l.pos
	i := l.pos + 1
	inClass := false
	for i < len(s) {
		c := s[i]
		if c == '\n' || c == '\r' {
			break
		}
		if c == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			body := s[start+1 : i]
			i++
			f := i
			for i < len(s) && (s[i] >= 'a' && s[i] <= 'z') {
				i++
			}
			l.pos = i
			l.emit(token{kind: tRegex, text: body, str: s[f:i], pos: start, end: i})
			return true
		}
		i++
	}
	// Not a regular expression after all: a division sign.
	l.emit(token{kind: tPunct, text: "/", pos: start, end: start + 1})
	l.pos = start + 1
	return true
}

func (l *lexer) lexTemplate() bool {
	s := l.src
	start := l.pos
	i := l.pos + 1
	var u []uint16
	t := token{kind: tTemplate, pos: start}
	for i < len(s) {
		c := s[i]
		switch {
		case c == '`':
			t.tpl = append(t.tpl, fromUnits(u))
			l.pos = i + 1
			t.end = l.pos
			l.emit(t)
			return true
		case c == '\\':
			var n int
			u, n = readEscape(s, i+1, u)
			i += 1 + n
		case c == '$' && i+1 < len(s) && s[i+1] == '{':
			depth, j := 1, i+2
			for j < len(s) && depth > 0 {
				switch s[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			if depth != 0 {
				i = len(s)
				continue
			}
			t.tpl = append(t.tpl, fromUnits(u))
			t.tsrc = append(t.tsrc, s[i+2:j-1])
			u = nil
			i = j
		case c < 0x80:
			u = append(u, uint16(c))
			i++
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			u = appendRune(u, r)
			i += size
		}
	}
	l.errorf(start, "unterminated template literal")
	l.pos = len(s)
	t.tpl = append(t.tpl, fromUnits(u))
	t.end = l.pos
	l.emit(t)
	return true
}
