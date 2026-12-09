// Package pdf reads the objects of a PDF file without rendering it: enough
// to find the scripts, actions and attached files a malicious document
// uses. It scans for objects instead of trusting the cross-reference table
// (malicious files often break it), decodes the common stream filters and
// object streams, and opens files encrypted with the standard security
// handler when the user password is empty. Every length, offset and
// decompressed size is bounded.
package pdf

import (
	"fmt"
	"strconv"
	"strings"
)

// Object is a PDF object: nil (null), bool, int64, float64, String, Name,
// Array, Dict, Ref or *Stream.
type Object any

// String is a PDF string (literal or hexadecimal), as decoded bytes.
type String []byte

// Name is a PDF name without the slash, #xx escapes resolved.
type Name string

// Array is a PDF array.
type Array []Object

// Dict is a PDF dictionary keyed by name (without the slash).
type Dict map[string]Object

// Ref is an indirect reference "num gen R".
type Ref struct{ Num, Gen int }

func (r Ref) String() string { return fmt.Sprintf("%d %d R", r.Num, r.Gen) }

// Stream is a stream object: its dictionary and its raw (still encoded,
// possibly encrypted) data.
type Stream struct {
	Dict Dict
	Raw  []byte
}

// Name returns d[key] as a name, or "".
func (d Dict) Name(key string) string {
	if n, ok := d[key].(Name); ok {
		return string(n)
	}
	return ""
}

// Text decodes a PDF text string: UTF-16BE with a BOM, UTF-8 with a BOM,
// or PDFDocEncoding (read as Latin-1, which matches it for printable
// characters).
func Text(s String) string {
	b := []byte(s)
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		u := make([]rune, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, rune(uint16(b[i])<<8|uint16(b[i+1])))
		}
		return decodeSurrogates(u)
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]rune, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, rune(uint16(b[i])|uint16(b[i+1])<<8))
		}
		return decodeSurrogates(u)
	}
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return string(b[3:])
	}
	var sb strings.Builder
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

func decodeSurrogates(u []rune) string {
	var sb strings.Builder
	for i := 0; i < len(u); i++ {
		c := u[i]
		if c >= 0xD800 && c <= 0xDBFF && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] <= 0xDFFF {
			sb.WriteRune((c-0xD800)<<10 | (u[i+1] - 0xDC00) + 0x10000)
			i++
			continue
		}
		sb.WriteRune(c)
	}
	return sb.String()
}

// parser reads objects from a byte slice.
type parser struct {
	b     []byte
	pos   int
	depth int
}

const maxDepth = 64

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	return strings.IndexByte("()<>[]{}/%", c) >= 0
}

func (p *parser) skipSpace() {
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		if isSpace(c) {
			p.pos++
			continue
		}
		if c == '%' {
			for p.pos < len(p.b) && p.b[p.pos] != '\r' && p.b[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		return
	}
}

// keyword reads a regular token (a number, keyword or bool).
func (p *parser) keyword() string {
	start := p.pos
	for p.pos < len(p.b) && !isSpace(p.b[p.pos]) && !isDelim(p.b[p.pos]) {
		p.pos++
	}
	return string(p.b[start:p.pos])
}

// object parses one object. References "n g R" are recognised after an
// integer. ok is false at the end of input or on a token that is not an
// object (">>", "]", "endobj"...), which is left unread.
func (p *parser) object() (Object, bool) {
	p.skipSpace()
	if p.pos >= len(p.b) {
		return nil, false
	}
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, false
	}
	c := p.b[p.pos]
	switch {
	case c == '/':
		p.pos++
		return Name(decodeName(p.keyword())), true
	case c == '(':
		p.pos++
		return p.literal(), true
	case c == '<' && p.pos+1 < len(p.b) && p.b[p.pos+1] == '<':
		p.pos += 2
		return p.dict(), true
	case c == '<':
		p.pos++
		return p.hexString(), true
	case c == '[':
		p.pos++
		var a Array
		for {
			p.skipSpace()
			if p.pos >= len(p.b) {
				return a, true
			}
			if p.b[p.pos] == ']' {
				p.pos++
				return a, true
			}
			o, ok := p.object()
			if !ok {
				// Skip one unexpected byte so a malformed array ends.
				p.pos++
				continue
			}
			a = append(a, o)
		}
	case c == '>' || c == ']' || c == ')' || c == '{' || c == '}':
		return nil, false
	}
	start := p.pos
	kw := p.keyword()
	if kw == "" {
		p.pos++
		return nil, false
	}
	switch kw {
	case "true":
		return true, true
	case "false":
		return false, true
	case "null":
		return nil, true
	case "endobj", "stream", "endstream", "obj", "R", "trailer", "xref", "startxref":
		p.pos = start
		return nil, false
	}
	if n, err := strconv.ParseInt(kw, 10, 64); err == nil {
		// "n g R"?
		save := p.pos
		p.skipSpace()
		g := p.keyword()
		if gen, err := strconv.Atoi(g); err == nil && gen >= 0 {
			p.skipSpace()
			if p.pos < len(p.b) && p.b[p.pos] == 'R' && (p.pos+1 == len(p.b) || isSpace(p.b[p.pos+1]) || isDelim(p.b[p.pos+1])) {
				p.pos++
				if n >= 0 && n < 1<<31 {
					return Ref{int(n), gen}, true
				}
			}
		}
		p.pos = save
		return n, true
	}
	if f, err := strconv.ParseFloat(kw, 64); err == nil {
		return f, true
	}
	// An unknown keyword: treat as a name-like token so parsing goes on.
	return Name(kw), true
}

func (p *parser) dict() Dict {
	d := Dict{}
	for {
		p.skipSpace()
		if p.pos >= len(p.b) {
			return d
		}
		if p.b[p.pos] == '>' {
			if p.pos+1 < len(p.b) && p.b[p.pos+1] == '>' {
				p.pos += 2
			} else {
				p.pos++
			}
			return d
		}
		k, ok := p.object()
		if !ok {
			if p.pos < len(p.b) && p.b[p.pos] == 'e' {
				return d // "endobj" without ">>"
			}
			p.pos++
			continue
		}
		name, isName := k.(Name)
		if !isName {
			continue
		}
		v, ok := p.object()
		if !ok {
			d[string(name)] = nil
			continue
		}
		if len(d) < 4096 {
			d[string(name)] = v
		}
	}
}

func (p *parser) literal() String {
	var out []byte
	depth := 1
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		p.pos++
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return out
			}
		case '\\':
			if p.pos >= len(p.b) {
				return out
			}
			e := p.b[p.pos]
			p.pos++
			switch e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '\r':
				if p.pos < len(p.b) && p.b[p.pos] == '\n' {
					p.pos++
				}
			case '\n':
			default:
				if e >= '0' && e <= '7' {
					v := int(e - '0')
					for k := 0; k < 2 && p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '7'; k++ {
						v = v*8 + int(p.b[p.pos]-'0')
						p.pos++
					}
					out = append(out, byte(v))
				} else {
					out = append(out, e)
				}
			}
			continue
		}
		out = append(out, c)
	}
	return out
}

func (p *parser) hexString() String {
	var out []byte
	hi, have := byte(0), false
	for p.pos < len(p.b) {
		c := p.b[p.pos]
		p.pos++
		if c == '>' {
			break
		}
		v, ok := hexDigit(c)
		if !ok {
			continue
		}
		if have {
			out = append(out, hi<<4|v)
			have = false
		} else {
			hi, have = v, true
		}
	}
	if have {
		out = append(out, hi<<4)
	}
	return out
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func decodeName(s string) string {
	if !strings.Contains(s, "#") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && i+2 < len(s) {
			if h, ok := hexDigit(s[i+1]); ok {
				if l, ok := hexDigit(s[i+2]); ok {
					b.WriteByte(h<<4 | l)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
