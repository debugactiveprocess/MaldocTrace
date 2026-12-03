package payload

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Base64Literal is a Base64 string that a PowerShell command passes to
// [Convert]::FromBase64String, decoded to text.
type Base64Literal struct {
	Encoded  string
	Text     string
	Encoding string // "UTF-16LE" or "UTF-8"
	Bytes    []byte
}

var (
	// $name = '...'  /  $name="..."
	rePSAssign = regexp.MustCompile(`(?i)\$([a-z_][a-z0-9_]*)\s*=\s*['"]([A-Za-z0-9+/=\s]{24,})['"]`)
	// FromBase64String('...')  or  FromBase64String($name)
	rePSFromB64 = regexp.MustCompile(`(?i)FromBase64String\(\s*(?:['"]([A-Za-z0-9+/=\s]{24,})['"]|\$([a-z_][a-z0-9_]*))\s*\)`)
)

// FromBase64Literals finds the Base64 literals a PowerShell command decodes
// with FromBase64String, directly or through a variable assigned in the same
// command, and decodes them. Nothing is executed. Only literals that decode to
// mostly printable text are returned: binary results are left to other stages.
func FromBase64Literals(script string) []Base64Literal {
	vars := map[string]string{}
	for _, m := range rePSAssign.FindAllStringSubmatch(script, -1) {
		vars[strings.ToLower(m[1])] = m[2]
	}
	var out []Base64Literal
	seen := map[string]bool{}
	for _, m := range rePSFromB64.FindAllStringSubmatch(script, -1) {
		enc := m[1]
		if enc == "" {
			enc = vars[strings.ToLower(m[2])]
		}
		enc = strings.Join(strings.Fields(enc), "")
		if enc == "" || seen[enc] || len(enc) > MaxPayloadBytes*2 {
			continue
		}
		seen[enc] = true
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			continue
		}
		if text, encName, ok := decodeText(b); ok {
			out = append(out, Base64Literal{Encoded: enc, Text: text, Encoding: encName, Bytes: b})
		}
	}
	return out
}

// decodeText reads b as UTF-16LE when every other byte is zero, otherwise as
// UTF-8, and accepts it only when it is mostly printable text.
func decodeText(b []byte) (string, string, bool) {
	if len(b) >= 4 && len(b)%2 == 0 {
		zeros := 0
		for i := 1; i < len(b); i += 2 {
			if b[i] == 0 {
				zeros++
			}
		}
		if zeros*10 >= len(b)/2*8 {
			u := make([]uint16, len(b)/2)
			for i := range u {
				u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
			}
			s := strings.TrimPrefix(string(utf16.Decode(u)), "\ufeff")
			if printable(s) {
				return s, "UTF-16LE", true
			}
		}
	}
	if utf8.Valid(b) && printable(string(b)) {
		return strings.TrimPrefix(string(b), "\ufeff"), "UTF-8", true
	}
	return "", "", false
}

func printable(s string) bool {
	if s == "" {
		return false
	}
	ok, n := 0, 0
	for _, r := range s {
		n++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r != 0x7f && r != utf8.RuneError) {
			ok++
		}
	}
	return ok*100 >= n*95
}
