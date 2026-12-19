package maldoctrace

import (
	"encoding/base64"
	"strings"
)

// Script Encoder (screnc.exe, Scripting.Encoder) output: the .jse and .vbe
// files and the "JScript.Encode"/"VBScript.Encode" script blocks that
// Windows Script Host and mshta run directly. The text is a substitution
// cipher: each character below 128 is replaced through one of three tables,
// chosen by its position in a 64-step sequence.

const (
	scrEncStart = "#@~^"
	scrEncEnd   = "^#~@"
	// scrEncPick names the table used at each position modulo 64.
	scrEncPick = "0120121221210212021200122102122100212120200120210212001220012021"
)

// scrEncTables hold, for the characters 9 and 32..127 in that order, the
// character each table writes.
var scrEncTables = [3]string{
	"7~ZE:yY'vcbMQSR &Tq+f*X\x7f{01lI<x>_@)$/93o!u(BFJ\\H6K}]jPi#\x09pet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz\"`kN=g",
	"i,er[fuLEv*C3B cJZ8y2Wl+FRO=p<{>Q@z~;GAwV_&xndtg}h5\"U:`jqoI\\]'Y%|#m(19\x7f6T4bN0^s\x09Ka$MkD!7SXH.P-)?/",
	"dP\"Ja^][B`#e_~ORz!F &c*vG%,)i<'>g@bAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\x09u8UQ",
}

// scrDecTables is the reverse mapping, built once.
var scrDecTables = func() (t [3][128]byte) {
	for i := range t {
		for c := range t[i] {
			t[i][c] = byte(c) // characters outside the tables are kept
		}
		for j := 0; j < len(scrEncTables[i]); j++ {
			plain := byte(9)
			if j > 0 {
				plain = byte(31 + j)
			}
			t[i][scrEncTables[i][j]] = plain
		}
	}
	return
}()

// isScriptEncoded reports text that starts with a Script Encoder block.
func isScriptEncoded(text string) bool {
	return strings.HasPrefix(strings.TrimLeft(text, "\xef\xbb\xbf \t\r\n"), scrEncStart)
}

// decodeScriptEncoder decodes every Script Encoder block in text, leaving
// the text around the blocks in place. It reports whether a block was
// decoded.
func decodeScriptEncoder(text string) (string, bool) {
	var out strings.Builder
	decoded := false
	for {
		i := strings.Index(text, scrEncStart)
		if i < 0 {
			break
		}
		body, rest, ok := scrEncBlock(text[i+len(scrEncStart):])
		if !ok {
			break
		}
		out.WriteString(text[:i])
		out.WriteString(scrEncDecode(body))
		text = rest
		decoded = true
	}
	if !decoded {
		return text, false
	}
	out.WriteString(text)
	return out.String(), true
}

// scrEncBlock splits the text after a start marker into the encoded body
// and what follows the block. The header is the body length (four bytes,
// Base64) and "=="; the trailer a checksum and the end marker.
func scrEncBlock(s string) (body, rest string, ok bool) {
	if len(s) < 8 || s[6:8] != "==" {
		return "", "", false
	}
	if raw, err := base64.StdEncoding.DecodeString(s[:8]); err == nil && len(raw) == 4 {
		n := int(raw[0]) | int(raw[1])<<8 | int(raw[2])<<16 | int(raw[3])<<24
		const trailer = 8 + len(scrEncEnd) // checksum, "==" and the marker
		if n >= 0 && n <= len(s)-8-trailer && strings.HasPrefix(s[8+n+8:], scrEncEnd) {
			return s[8 : 8+n], strings.TrimPrefix(s[8+n+trailer:], "\x00"), true
		}
	}
	// A wrong length (a file edited or cut after encoding): the end marker
	// bounds the body.
	end := strings.Index(s, scrEncEnd)
	if end < 16 {
		return "", "", false
	}
	return s[8 : end-8], strings.TrimPrefix(s[end+len(scrEncEnd):], "\x00"), true
}

func scrEncDecode(body string) string {
	out := make([]byte, 0, len(body))
	idx := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c >= 128 {
			out = append(out, c) // not encoded, and does not advance the sequence
			continue
		}
		if c == '@' && i+1 < len(body) {
			esc := byte(0)
			switch body[i+1] {
			case '&':
				esc = '\n'
			case '#':
				esc = '\r'
			case '*':
				esc = '>'
			case '!':
				esc = '<'
			case '$':
				esc = '@'
			}
			if esc != 0 {
				out = append(out, esc)
				i++
				idx++
				continue
			}
		}
		out = append(out, scrDecTables[scrEncPick[idx%64]-'0'][c])
		idx++
	}
	return string(out)
}
