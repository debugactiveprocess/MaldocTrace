package maldoctrace

import (
	"unicode/utf16"
	"unicode/utf8"
)

// utf16Text converts a UTF-16 text file with a byte-order mark (how
// Notepad and PowerShell's Out-File save "Unicode" scripts) to UTF-8, so
// the script detection and the emulators read it like any other script.
// It returns false for data that is not BOM-marked UTF-16 text.
func utf16Text(b []byte) ([]byte, bool) {
	if len(b) < 4 || len(b)%2 != 0 && len(b) < 64 {
		return nil, false
	}
	var le bool
	switch {
	case b[0] == 0xFF && b[1] == 0xFE:
		le = true
	case b[0] == 0xFE && b[1] == 0xFF:
	default:
		return nil, false
	}
	n := (len(b) - 2) / 2
	u := make([]uint16, n)
	ctrl := 0
	for i := range n {
		lo, hi := b[2+2*i], b[3+2*i]
		if !le {
			lo, hi = hi, lo
		}
		u[i] = uint16(lo) | uint16(hi)<<8
		if c := u[i]; c < 0x20 && c != '\t' && c != '\r' && c != '\n' && c != 0x0C {
			ctrl++
		}
	}
	// Text, not a binary format that happens to start with FF FE.
	if ctrl > n/100+2 {
		return nil, false
	}
	s := string(utf16.Decode(u))
	if !utf8.ValidString(s) {
		return nil, false
	}
	return []byte(s), true
}
