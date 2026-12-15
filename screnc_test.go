package maldoctrace

import (
	"strings"
	"testing"
)

// The encoded texts below were produced with Windows' own Scripting.Encoder
// from the plain texts next to them.
func TestDecodeScriptEncoder(t *testing.T) {
	cases := []struct{ enc, want string }{
		{"#@~^CgAAAA==-mD~mP{PFpswIAAA==^#~@", "var a = 1;"},
		{"#@~^EgAAAA==C@#@&8@&m@!N@*\x7f@$6MAMAAA==^#~@", "a\r\nb\nc<d>e@f"},
		{"#@~^0AAAAA==-mD~XP{PB4+^sW,hGD^NvI,zz,-lMP6,x~B4+^VGPAGMV[Bp~zJP-CMP6~x,B4+^sKPAKD^NBpPJ&P7l.PXPx~Et+^sW,hWMs[BpPJz~\\C.,6~',vt\x7fVsG,hW.s9BIPJ&,\\CMPXP',B4nV^W~hKDs[EiPJ&P7lD,a~',B4+sVG~SW.V9vi,z&~7lD~a,'~B4n^VG,hKDV9Bp~zJPCD8AAA==^#~@",
			strings.Repeat("var x = 'hello world'; // ", 8)},
		{"#@~^CQAAAA==CmlC\xe9mlmlCAMAAA==^#~@", "aaaa\xe9aaaa"},
	}
	for _, c := range cases {
		got, ok := decodeScriptEncoder(c.enc)
		if !ok || got != c.want {
			t.Errorf("decode(%q) = %q, %v; want %q", c.enc, got, ok, c.want)
		}
	}
	// Text around a block stays, a wrong length falls back to the end
	// marker, and plain text is left alone.
	got, ok := decodeScriptEncoder("<x>#@~^FFAAAA==-mD~mP{PFpswIAAA==^#~@</x>")
	if !ok || got != "<x>var a = 1;</x>" {
		t.Errorf("embedded block: %q %v", got, ok)
	}
	if _, ok := decodeScriptEncoder("var a = '#@~^';"); ok {
		t.Error("plain text reported as encoded")
	}
	for _, s := range []string{"#@~^", "#@~^AAAAAA==", "#@~^AAAAAA==^#~@", "#@~^/////w==xxxxxxxx^#~@"} {
		decodeScriptEncoder(s) // must not panic
	}
}
