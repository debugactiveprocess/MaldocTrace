package payload

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16b64(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		b[2*i], b[2*i+1] = byte(v), byte(v>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// HTA droppers start PowerShell through "%ComSpec%""/c with abbreviated,
// mixed-case switches separated by tabs; the doubled quote makes the whole
// command one argv token.
func TestUnwrapShellAndEncodedCommand(t *testing.T) {
	enc := utf16b64(`Write-Output "harmless"`)
	cases := []string{
		`"%coMSpec%""/c POWErSHelL ` + "\t\t" + `-eX   BYPass` + "\t" + `-NOP -W 1 -Ec ` + enc + "		\"",
		`cmd.exe /c powershell.exe -nop -w hidden -enc ` + enc,
		`C:\Windows\System32\cmd.exe /q /c powershell -EncodedCommand ` + enc,
		`powershell -e ` + enc,
	}
	for _, c := range cases {
		argv, err := SplitCommand(c)
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		argv = UnwrapShell(argv)
		got, found, err := EncodedArgument(argv)
		if err != nil || !found || got != enc {
			t.Fatalf("%q: found=%v err=%v argv=%q", c, found, err, argv)
		}
		text, _, err := DecodeEncodedCommand(got)
		if err != nil || text != `Write-Output "harmless"` {
			t.Fatalf("%q: decoded %q, %v", c, text, err)
		}
	}
	// Not a shell wrapper: left alone.
	if a := UnwrapShell([]string{"rundll32.exe", "x.dll,#1"}); a[0] != "rundll32.exe" {
		t.Fatalf("unwrapped a non-shell command: %q", a)
	}
}

func TestFromBase64Literals(t *testing.T) {
	src := "using System;\npublic class Loader { static string u = \"https://relay.example.invalid:8443\"; }"
	b64 := base64.StdEncoding.EncodeToString([]byte(src))
	viaVar := `powershell -NoProfile -Command "$b64='` + b64 + `'; $bytes=[Convert]::FromBase64String($b64); $code=[Text.Encoding]::UTF8.GetString($bytes)"`
	lits := FromBase64Literals(viaVar)
	if len(lits) != 1 || lits[0].Text != src || lits[0].Encoding != "UTF-8" {
		t.Fatalf("via variable: %+v", lits)
	}
	direct := `powershell -c "iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('` + utf16b64("Get-Date") + `')))"`
	lits = FromBase64Literals(direct)
	if len(lits) != 1 || lits[0].Text != "Get-Date" || lits[0].Encoding != "UTF-16LE" {
		t.Fatalf("direct UTF-16LE: %+v", lits)
	}
	// Binary content is not returned as text.
	bin := base64.StdEncoding.EncodeToString([]byte{0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0xff, 0xff, 0x00, 0x00, 0xb8, 0x00, 0x01, 0x02, 0xfe, 0xfd})
	if lits := FromBase64Literals(`[Convert]::FromBase64String('` + bin + `')`); len(lits) != 0 {
		t.Fatalf("binary decoded as text: %+v", lits)
	}
	if !strings.Contains(viaVar, "FromBase64String") {
		t.Fatal("test input broken")
	}
}
