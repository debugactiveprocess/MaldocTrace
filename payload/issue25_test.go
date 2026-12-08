package payload

import (
	"fmt"
	"strings"
	"testing"
)

// skipEncode builds the literal that "keep every second character from 1,
// then reverse" turns back into s.
func skipEncode(s string) string {
	r := reverseString(s)
	var b strings.Builder
	for i := 0; i < len(r); i++ {
		b.WriteByte('#')
		b.WriteByte(r[i])
	}
	b.WriteString("##")
	return b.String()
}

func TestDeobfuscatePowerShellStringFunctionAndIex(t *testing.T) {
	script := `Function Dec ([String]$s){$o='';For($i=1; $i -lt $s.Length-1; $i+=(1+1)){$c=$s.Substring($i, 1);$o=$o+$c}if($o){-join $o[($o.Length-1)..0]}else{$o}};` +
		`$x=Dec '` + skipEncode("iex") + `';` +
		`.($x) (Dec ` + quotePS(skipEncode(`Write-Output ('{0}{1}' -f 'ht','tp://example.invalid/a') + ([char]33)`)) + `);` +
		`&$x ('Get-' + 'Date' -replace 'Date','Item')`
	d := DeobfuscatePowerShell(script)
	for _, want := range []string{"Write-Output 'http://example.invalid/a!'", "Get-Item", "$x='iex'"} {
		if !strings.Contains(d.Script, want) {
			t.Fatalf("missing %q in\n%s\ntechniques %v", want, d.Script, d.Techniques)
		}
	}
	if !d.Strong() {
		t.Fatalf("techniques %v", d.Techniques)
	}
}

func TestDeobfuscatePowerShellHexXor(t *testing.T) {
	enc := ""
	for _, c := range []byte("VirtualAlloc") {
		enc += fmt.Sprintf("%02x", c^0xFF)
	}
	script := `Function Hx([String]$t) { $b = New-Object byte[] ($t.Length / 2); For($i=0; $i -lt $t.Length; $i+=2){ $b[$i/2] = [convert]::ToByte($t.Substring($i, 2), 16); $b[$i/2] = ($b[$i/2] -bxor 255) }; [String][System.Text.Encoding]::ASCII.GetString($b) }` +
		"\n$a = Hx '" + enc + "'\n"
	d := DeobfuscatePowerShell(script)
	if !strings.Contains(d.Script, "$a = 'VirtualAlloc'") || len(d.APIs) != 1 || d.APIs[0] != "VirtualAlloc" {
		t.Fatalf("%s\n%v %v", d.Script, d.Techniques, d.APIs)
	}
}

// Rewriting stays out of string literals: an "iex" inside a literal is data.
func TestDeobfuscatePowerShellLiteralsUntouched(t *testing.T) {
	script := `$v='iex';$w='a''b';Write-Host '"' + 'x'`
	d := DeobfuscatePowerShell(script)
	if !strings.Contains(d.Script, `$v='iex';$w='a''b'`) {
		t.Fatalf("%s", d.Script)
	}
}

func TestPowerShellFileReads(t *testing.T) {
	script := `$n='blob.dat';$p=Join-Path $env:AppData $n;$b=[Convert]::FromBase64String(([IO.File]::ReadAllText($p).Trim()));$s=[Text.Encoding]::GetEncoding(28591).GetString($b,1024,$b.Length-1024);iex $s`
	fr := FileReads(script)
	if len(fr) != 1 || fr[0].Path != `%appdata%\blob.dat` || !fr[0].Base64 || fr[0].Offset != 1024 || !fr[0].Latin1 {
		t.Fatalf("%+v", fr)
	}
}

// obfuscator.io: a rotated array of Base64+RC4 strings, a decoder, aliases.
func TestResolveObfuscatorIO(t *testing.T) {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
	b64 := func(s string) string {
		data := []byte(s)
		var b strings.Builder
		for i := 0; i < len(data); i += 3 {
			var n uint
			k := 0
			for j := 0; j < 3; j++ {
				n <<= 8
				if i+j < len(data) {
					n |= uint(data[i+j])
					k++
				}
			}
			for j := 0; j < 4; j++ {
				if j <= k {
					b.WriteByte(alpha[(n>>(18-6*j))&63])
				} else {
					b.WriteByte('=')
				}
			}
		}
		return b.String()
	}
	plain := []string{"WScript.Shell", "MSXML2.XMLHTTP", "powershell -nop -File ", "GET", "Run"}
	keys := []string{"k1", "Zx%2", "q", "abc", "0O"}
	enc := make([]string, len(plain))
	for i, s := range plain {
		enc[i] = b64(jsRC4(s, keys[i])) // RC4 is its own inverse
	}
	const rot = 2
	arr := make([]string, len(enc))
	for i := range enc {
		arr[(i+rot)%len(enc)] = enc[i]
	}
	var lits []string
	for _, s := range arr {
		lits = append(lits, "'"+s+"'")
	}
	script := "function _0x1a2b(){var _0x9c=[" + strings.Join(lits, ",") + "];_0x1a2b=function(){return _0x9c;};return _0x1a2b();}\n" +
		"function _0x3c4d(_0x11, _0x22){_0x11=_0x11-0x0;var _0x33=_0x1a2b();var _0x44=_0x33[_0x11];if(_0x3c4d['x']===undefined){var _0x55='" + alpha + "';var t=0x100;String['fromCharCode'];}return _0x44;}\n" +
		"var _0xaa=_0x3c4d, _0xbb=_0xaa;\n" +
		"var sh=new ActiveXObject(_0xaa(0x0,'k1'));var h=new ActiveXObject(_0xbb(0x1,'Zx%2'));h[_0xaa(0x3,'abc')]=1;sh[_0xbb(0x4,'0O')](_0xaa(0x2,'q')+'a.ps1');\n"
	res, ok := ResolveObfuscatorIO(script)
	if !ok || res.Calls != 5 || !res.RC4 {
		t.Fatalf("ok=%v %+v", ok, res)
	}
	for _, want := range []string{"new ActiveXObject('WScript.Shell')", "new ActiveXObject('MSXML2.XMLHTTP')", "sh['Run']('powershell -nop -File '+'a.ps1')"} {
		if !strings.Contains(res.Script, want) {
			t.Fatalf("missing %q in\n%s", want, res.Script)
		}
	}
}
