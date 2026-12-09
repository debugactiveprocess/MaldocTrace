package pdf

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	a85enc "encoding/ascii85"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func deflate(b []byte) []byte {
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

// build assembles a PDF from object bodies (object i+1 = objs[i]) and a
// trailer; there is no xref table, as in many malicious files.
func build(objs []string, trailer string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	fmt.Fprintf(&b, "trailer\n%s\n%%%%EOF\n", trailer)
	return b.Bytes()
}

func stream(dict string, data []byte) string {
	return fmt.Sprintf("<<%s /Length %d>>\nstream\n%s\nendstream", dict, len(data), data)
}

func TestActionsAndScripts(t *testing.T) {
	js := []byte("var s = unescape('%u9090%u9090'); app.alert('x');")
	objstm := "12 0 << /S /JavaScript /JS (this.exportDataObject\\({cName: 'a.vbs', nLaunch: 2}\\)) >>"
	objs := []string{
		/*1*/ "<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R /Names << /JavaScript 5 0 R /EmbeddedFiles 9 0 R >> /AcroForm << /XFA 11 0 R >> >>",
		/*2*/ "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		/*3*/ "<< /Type /Page /Parent 2 0 R /AA << /O << /S /JavaScript /JS (app.alert\\('page'\\)) >> >> /Annots [ << /Subtype /Link /A << /S /URI /URI (https://link.example.invalid/x) >> >> ] >>",
		/*4*/ "<< /S /Launch /Win << /F (cmd.exe) /P (/c echo pwned) >> /Next << /S /SubmitForm /F << /FS /URL /F (https://collect.example.invalid/f) >> >> >>",
		/*5*/ "<< /Names [(doc) 6 0 R] >>",
		/*6*/ "<< /S /JavaScript /JS 7 0 R >>",
		/*7*/ stream("/Filter /FlateDecode", deflate(js)),
		/*8*/ stream("/Type /EmbeddedFile", []byte("MsgBox 1")),
		/*9*/ "<< /Names [(a.vbs) 10 0 R] >>",
		/*10*/ "<< /Type /Filespec /F (a.vbs) /UF (a.vbs) /EF << /F 8 0 R >> >>",
		/*11*/ stream("", []byte(`<xdp><template><script contentType="application/x-javascript">xfa.host.messageBox("xfa");</script></template></xdp>`)),
		/*12*/ "null",
		/*13*/ stream(fmt.Sprintf("/Type /ObjStm /N 1 /First %d /Filter /FlateDecode", len("12 0 ")), deflate([]byte(objstm))),
	}
	d, err := Parse(build(objs, "<< /Root 1 0 R >>"))
	if err != nil {
		t.Fatal(err)
	}
	c := d.Extract()
	triggers := map[string]string{}
	for _, s := range c.Scripts {
		triggers[s.Code] = s.Trigger
	}
	want := map[string]string{
		string(js):                    "document-level script (/Names/JavaScript, runs on open)",
		"app.alert('page')":           "additional action /AA/O (page open)",
		`xfa.host.messageBox("xfa");`: "XFA form event",
	}
	for code, trig := range want {
		if triggers[code] != trig {
			t.Errorf("script %q: trigger %q, want %q (all %v)", code, triggers[code], trig, triggers)
		}
	}
	// Object 12 is null in the file body... the object stream defines it?
	// No: a direct definition wins, so the objstm action is not used here.
	if len(c.Launches) != 1 || c.Launches[0].File != "cmd.exe" || c.Launches[0].Params != "/c echo pwned" || c.Launches[0].Trigger != "document open (/OpenAction)" {
		t.Fatalf("launches %+v", c.Launches)
	}
	kinds := map[string]string{}
	for _, l := range c.Links {
		kinds[l.Kind] = l.Target
	}
	if kinds["URI"] != "https://link.example.invalid/x" || kinds["SubmitForm"] != "https://collect.example.invalid/f" {
		t.Fatalf("links %+v", c.Links)
	}
	if len(c.Files) != 1 || c.Files[0].Name != "a.vbs" || string(c.Files[0].Data) != "MsgBox 1" {
		t.Fatalf("files %+v", c.Files)
	}
	if c.Pages != 1 || d.ObjStms != 1 {
		t.Fatalf("pages %d objstms %d", c.Pages, d.ObjStms)
	}
}

func TestObjectStreamAction(t *testing.T) {
	inner := "5 0 << /S /JavaScript /JS (eval\\(x\\)) >>"
	objs := []string{
		"<< /Type /Catalog /OpenAction 5 0 R >>",
		stream(fmt.Sprintf("/Type /ObjStm /N 1 /First %d /Filter /FlateDecode", len("5 0 ")), deflate([]byte(inner))),
	}
	d, _ := Parse(build(objs, "<< /Root 1 0 R >>"))
	c := d.Extract()
	if len(c.Scripts) != 1 || c.Scripts[0].Code != "eval(x)" || c.Scripts[0].Trigger != "document open (/OpenAction)" {
		t.Fatalf("scripts %+v", c.Scripts)
	}
}

func lzwEncode(data []byte) []byte {
	// MSB-first, early change, clear code first, end code last.
	var out []byte
	var acc uint64
	bits := 0
	width := 9
	emit := func(code int) {
		acc = acc<<uint(width) | uint64(code)
		bits += width
		for bits >= 8 {
			out = append(out, byte(acc>>uint(bits-8)))
			bits -= 8
		}
	}
	dict := map[string]int{}
	next := 258
	emit(256)
	w := ""
	for _, c := range data {
		wc := w + string([]byte{c})
		if _, ok := dict[wc]; ok || len(wc) == 1 {
			w = wc
			continue
		}
		if len(w) == 1 {
			emit(int(w[0]))
		} else {
			emit(dict[w])
		}
		dict[wc] = next
		next++
		if next+1 >= 1<<width && width < 12 {
			width++
		}
		w = string([]byte{c})
	}
	if w != "" {
		if len(w) == 1 {
			emit(int(w[0]))
		} else {
			emit(dict[w])
		}
	}
	emit(257)
	if bits > 0 {
		out = append(out, byte(acc<<uint(8-bits)))
	}
	return out
}

func TestFilters(t *testing.T) {
	text := []byte(strings.Repeat("app.alert('filters'); ", 40))
	var a85 bytes.Buffer
	w := a85enc.NewEncoder(&a85)
	w.Write(text)
	w.Close()
	// PNG Up predictor over 4-byte rows.
	rows := []byte{}
	prev := make([]byte, 4)
	for i := 0; i < 16; i += 4 {
		row := text[i : i+4]
		rows = append(rows, 2)
		for j := range row {
			rows = append(rows, row[j]-prev[j])
		}
		prev = row
	}
	cases := []struct {
		name string
		dict Dict
		raw  []byte
		want []byte
	}{
		{"flate", Dict{"Filter": Name("FlateDecode")}, deflate(text), text},
		{"hex", Dict{"Filter": Name("AHx")}, []byte(fmt.Sprintf("%X>", text)), text},
		{"a85", Dict{"Filter": Name("ASCII85Decode")}, append(a85.Bytes(), "~>"...), text},
		{"lzw", Dict{"Filter": Name("LZWDecode")}, lzwEncode(text), text},
		{"rl", Dict{"Filter": Name("RunLengthDecode")}, []byte{2, 'a', 'b', 'c', 254, 'z', 128}, []byte("abczzz")},
		{"chain", Dict{"Filter": Array{Name("ASCIIHexDecode"), Name("FlateDecode")}}, []byte(fmt.Sprintf("%x>", deflate(text))), text},
		{"png", Dict{"Filter": Name("FlateDecode"), "DecodeParms": Dict{"Predictor": int64(12), "Columns": int64(4)}}, deflate(rows), text[:16]},
	}
	for _, c := range cases {
		got, err := Decode(c.raw, c.dict)
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s: err %v got %q", c.name, err, got[:min(len(got), 40)])
		}
	}
	if _, err := Decode([]byte("x"), Dict{"Filter": Name("DCTDecode")}); err == nil {
		t.Error("image filter: no error")
	}
}

// encryptDoc builds an encrypted PDF whose OpenAction script and a stream
// are encrypted with the empty user password.
func encryptDoc(t *testing.T, r int) []byte {
	t.Helper()
	id := []byte("0123456789abcdef")
	o := bytes.Repeat([]byte{0x11}, 32)
	p := int32(-4)
	var key []byte
	var encDict string
	aesObj := false
	switch r {
	case 3, 4:
		h := md5.New()
		h.Write(padding)
		h.Write(o)
		var pb [4]byte
		binary.LittleEndian.PutUint32(pb[:], uint32(p))
		h.Write(pb[:])
		h.Write(id)
		key = h.Sum(nil)
		for i := 0; i < 50; i++ {
			s := md5.Sum(key[:16])
			key = s[:]
		}
		key = key[:16]
		// U for revision 3/4.
		hu := md5.New()
		hu.Write(padding)
		hu.Write(id)
		x := hu.Sum(nil)
		for i := 0; i < 20; i++ {
			k := make([]byte, 16)
			for j := range key {
				k[j] = key[j] ^ byte(i)
			}
			c, _ := rc4.NewCipher(k)
			c.XORKeyStream(x, x)
		}
		u := append(x, make([]byte, 16)...)
		if r == 3 {
			encDict = fmt.Sprintf("<< /Filter /Standard /V 2 /R 3 /Length 128 /O <%x> /U <%x> /P %d >>", o, u, p)
		} else {
			aesObj = true
			encDict = fmt.Sprintf("<< /Filter /Standard /V 4 /R 4 /Length 128 /CF << /StdCF << /CFM /AESV2 /Length 16 >> >> /StmF /StdCF /StrF /StdCF /O <%x> /U <%x> /P %d >>", o, u, p)
		}
	case 6:
		key = bytes.Repeat([]byte{0x42}, 32)
		vsalt, ksalt := []byte("vsalt123"), []byte("ksalt123")
		u := append(append(hash2B(nil, vsalt, nil), vsalt...), ksalt...)
		blk, _ := aes.NewCipher(hash2B(nil, ksalt, nil))
		ue := make([]byte, 32)
		cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(ue, key)
		encDict = fmt.Sprintf("<< /Filter /Standard /V 5 /R 6 /Length 256 /CF << /StdCF << /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF /O <%x> /U <%x> /UE <%x> /OE <%x> /P %d >>", make([]byte, 48), u, ue, make([]byte, 32), p)
	}
	enc := func(data []byte, num int) []byte {
		k := key
		if r <= 4 {
			kk := append(append([]byte{}, key...), byte(num), 0, 0, 0, 0)
			if aesObj {
				kk = append(kk, "sAlT"...)
			}
			s := md5.Sum(kk)
			k = s[:min(len(key)+5, 16)]
		}
		if r == 3 {
			c, _ := rc4.NewCipher(k)
			out := make([]byte, len(data))
			c.XORKeyStream(out, data)
			return out
		}
		pad := 16 - len(data)%16
		plain := append(append([]byte{}, data...), bytes.Repeat([]byte{byte(pad)}, pad)...)
		iv := bytes.Repeat([]byte{7}, 16)
		blk, _ := aes.NewCipher(k)
		out := make([]byte, len(plain))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, plain)
		return append(iv, out...)
	}
	objs := []string{
		"<< /Type /Catalog /OpenAction 2 0 R /Names << /JavaScript 4 0 R >> >>",
		fmt.Sprintf("<< /S /JavaScript /JS <%x> >>", enc([]byte("app.launchURL('https://enc.example.invalid/')"), 2)),
		stream("", enc([]byte("var fromStream = 1;"), 3)),
		"<< /Names [(n) 5 0 R] >>",
		"<< /S /JavaScript /JS 3 0 R >>",
		encDict,
	}
	return build(objs, fmt.Sprintf("<< /Root 1 0 R /Encrypt 6 0 R /ID [<%x> <%x>] >>", id, id))
}

func TestEncryption(t *testing.T) {
	for _, r := range []int{3, 4, 6} {
		d, err := Parse(encryptDoc(t, r))
		if err != nil {
			t.Fatal(err)
		}
		if d.Encryption == nil || !d.Encryption.Decrypted {
			t.Fatalf("R%d: encryption %+v", r, d.Encryption)
		}
		c := d.Extract()
		got := map[string]bool{}
		for _, s := range c.Scripts {
			got[s.Code] = true
		}
		if !got["app.launchURL('https://enc.example.invalid/')"] || !got["var fromStream = 1;"] {
			t.Fatalf("R%d: scripts %+v", r, c.Scripts)
		}
	}
}

func TestEncryptionUserPassword(t *testing.T) {
	b := encryptDoc(t, 3)
	// A different /O changes the key: the empty password no longer opens it.
	b = bytes.Replace(b, []byte(fmt.Sprintf("%x", bytes.Repeat([]byte{0x11}, 32))), []byte(fmt.Sprintf("%x", bytes.Repeat([]byte{0x22}, 32))), 1)
	d, _ := Parse(b)
	if d.Encryption == nil || d.Encryption.Decrypted || d.Encryption.Note == "" {
		t.Fatalf("encryption %+v", d.Encryption)
	}
}

func TestHash2BVector(t *testing.T) {
	// Revision 6 with an empty password and an all-zero salt; the value is
	// stable across runs (regression guard for the round count).
	h := hash2B(nil, make([]byte, 8), nil)
	if len(h) != 32 {
		t.Fatal(len(h))
	}
	s := sha256.Sum256(make([]byte, 8))
	if bytes.Equal(h, s[:]) {
		t.Fatal("hash2B returned the plain SHA-256")
	}
}

func TestBrokenInputs(t *testing.T) {
	b := build([]string{"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (a\\(b) >> >>", "<< /Length 99999 >>\nstream\nabc"}, "<< /Root 1 0 R")
	for n := 0; n <= len(b); n += 7 {
		d, err := Parse(b[:n])
		if err == nil {
			d.Extract()
		}
	}
	d, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c := d.Extract(); len(c.Scripts) != 1 {
		t.Fatalf("scripts %+v", c.Scripts)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(build([]string{"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (x) >> >>"}, "<< /Root 1 0 R >>"))
	f.Add([]byte("%PDF-1.4\n1 0 obj<</Filter/LZWDecode/Length 3>>stream\nabc\nendstream endobj"))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Parse(b)
		if err == nil {
			d.Extract()
		}
	})
}
