package extractor

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/internal/cfbtest"
)

// mtefRandomHeader builds MTEF data the way current exploit builders do:
// a 5-byte header with random bytes (version included), a junk first
// record, then LINE and the overflowing record.
func mtefRandomHeader(record []byte) []byte {
	return append([]byte{0x02, 0x7E, 0x0A, 0xEB, 0x47, 0xDC, 0x01}, record...)
}

func fontOverflow() []byte {
	return append(append([]byte{0x08, 0x5A, 0x5A}, bytes.Repeat([]byte{0x90}, 47)...), 0)
}

func TestMTEFRandomizedHeader(t *testing.T) {
	if x := mtefExploit(mtefRandomHeader(fontOverflow())); !strings.Contains(x.detail, "CVE-2017-11882") || len(x.payload) != 47 {
		t.Errorf("font: %+v", x)
	}
	matrix := []byte{0x05, 0x9B, 0xD2, 0x7E, 0xEC, 0x91, 0xCC, 0xCC}
	if x := mtefExploit(mtefRandomHeader(matrix)); !strings.Contains(x.detail, "236 rows x 145 columns") {
		t.Errorf("matrix: %+v", x)
	}
	// OLE1 native stream: 4-byte size, then MTEF.
	wrapped := append(binary.LittleEndian.AppendUint32(nil, 0x04EA672A), mtefRandomHeader(fontOverflow())...)
	if x := mtefExploit(wrapped); x.detail == "" {
		t.Error("size-prefixed MTEF not detected")
	}
	// A legitimate equation (short font name) is not an exploit.
	benign := append([]byte{0x03, 0x01, 0x01, 0x03, 0x0A, 0x01, 0x08, 0x01, 0x00}, []byte("Times New Roman\x00")...)
	if x := mtefExploit(benign); x.detail != "" {
		t.Errorf("false positive: %+v", x)
	}
}

// An Equation Editor object whose MTEF data sits in a case-mangled OLE1
// native stream (no "Equation Native", no CompObj) inside an .xlsx.
func TestEquationInMangledOle10Native(t *testing.T) {
	clsidEquation := [16]byte{0x02, 0xCE, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}
	stream := append(binary.LittleEndian.AppendUint32(nil, 0x0387886F), mtefRandomHeader(fontOverflow())...)
	obj := cfbtest.SetRootCLSID(cfbtest.Build(
		cfbtest.Stream{Name: "gktZa7idD8FQqRxg6lw", Data: []byte{1, 2, 3}},
		cfbtest.Stream{Name: "\x01olE10naTIVe", Data: stream},
	), clsidEquation)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"[Content_Types].xml":                 []byte(`<Types/>`),
		"xl/workbook.xml":                     []byte(`<workbook/>`),
		"xl/embeddings/utLyavNu.GxTaxgD":      obj,
		"xl/worksheets/_rels/sheet1.xml.rels": []byte(`<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="../embeddings/utLyavNu.GxTaxgD"/></Relationships>`),
	} {
		w, _ := zw.Create(name)
		w.Write(data)
	}
	zw.Close()
	res, err := Extract(context.Background(), buf.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var exploit, pkg bool
	for _, e := range res.External {
		if e.Kind == "equation_editor_exploit" {
			exploit = true
		}
		if strings.Contains(e.Detail, "OLE Package") {
			pkg = true
		}
	}
	if !exploit || pkg {
		t.Fatalf("exploit=%v package=%v: %+v", exploit, pkg, res.External)
	}
}

// A .docx that imports an RTF through altChunk: the RTF is analysed as an
// embedded file.
func TestAltChunkImport(t *testing.T) {
	rtf := []byte(`{\rtf1{\*\template http://example.invalid/t.dotm}}`)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range map[string][]byte{
		"[Content_Types].xml":          []byte(`<Types/>`),
		"word/document.xml":            []byte(`<w:document xmlns:w="w"><w:body><w:altChunk r:id="BMl5"/></w:body></w:document>`),
		"word/itio.rtf":                rtf,
		"word/_rels/document.xml.rels": []byte(`<Relationships><Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" Target="/word/itio.rtf" Id="BMl5"/></Relationships>`),
	} {
		w, _ := zw.Create(name)
		w.Write(data)
	}
	zw.Close()
	res, err := Extract(context.Background(), buf.Bytes(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var finding bool
	for _, e := range res.External {
		if e.Kind == "altchunk" && e.Target == "word/itio.rtf" {
			finding = true
		}
	}
	if !finding || len(res.Embedded) != 1 || !bytes.Equal(res.Embedded[0].Data, rtf) {
		t.Fatalf("finding=%v embedded=%+v", finding, res.Embedded)
	}
}

// altChunkDocx builds a .docx whose only body element imports rtf.
func altChunkDocx(rtf []byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range []struct {
		name string
		data []byte
	}{
		{"[Content_Types].xml", []byte(`<Types/>`)},
		{"word/document.xml", []byte(`<w:document xmlns:w="w"><w:body><w:altChunk r:id="JuR2"/></w:body></w:document>`)},
		{"word/ntrib.rtf", rtf},
		{"word/_rels/document.xml.rels", []byte(`<Relationships><Relationship Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" Target="/word/ntrib.rtf" Id="JuR2"/></Relationships>`)},
	} {
		w, _ := zw.Create(p.name)
		w.Write(p.data)
	}
	zw.Close()
	return buf.Bytes()
}

// An altChunk padded past the module size limit (54 MB of RTF table junk
// in the wild against a 32 MiB limit) is still read and analysed: imports are
// capped by the input size limit.
func TestAltChunkLargerThanModuleLimit(t *testing.T) {
	rtf := append([]byte(`{\rtf1{\*\template http://example.invalid/t.dotm}`), bytes.Repeat([]byte(`\trowd\cell `), 2000)...)
	rtf = append(rtf, '}')
	lim := DefaultLimits()
	lim.MaxModuleSize = 4096
	res, err := Extract(context.Background(), altChunkDocx(rtf), &lim)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Embedded) != 1 || !bytes.Equal(res.Embedded[0].Data, rtf) {
		t.Fatalf("padded altChunk not analysed: embedded=%d diags=%+v", len(res.Embedded), res.Diagnostics)
	}
}

// An altChunk beyond every limit is reported as a finding (Word still imports
// it), never silently skipped.
func TestAltChunkBeyondLimitsIsReported(t *testing.T) {
	rtf := append([]byte(`{\rtf1 `), bytes.Repeat([]byte(`\par `), 4000)...)
	lim := DefaultLimits()
	lim.MaxModuleSize = 1024
	lim.MaxInputSize = 8192
	data := altChunkDocx(rtf)
	if int64(len(data)) > lim.MaxInputSize {
		t.Fatalf("test document too large: %d", len(data))
	}
	res, err := Extract(context.Background(), data, &lim)
	if err != nil {
		t.Fatal(err)
	}
	var finding bool
	for _, e := range res.External {
		if e.Kind == "altchunk" && e.Target == "word/ntrib.rtf" && strings.Contains(e.Detail, "not inspected") {
			finding = true
		}
	}
	if !finding || len(res.LimitsHit) == 0 || len(res.Embedded) != 0 {
		t.Fatalf("finding=%v limits=%v embedded=%d: %+v", finding, res.LimitsHit, len(res.Embedded), res.External)
	}
}

// ole1Package builds an OLE1 embedded Package object carrying one file.
func ole1Package(name string, data []byte) []byte {
	var native []byte
	native = append(native, 2, 0)
	native = append(native, name+"\x00"+`C:\Path\`+name+"\x00"...)
	native = append(native, 0, 0, 3, 0)
	tmp := `C:\Path\` + name + "\x00"
	native = binary.LittleEndian.AppendUint32(native, uint32(len(tmp)))
	native = append(native, tmp...)
	native = binary.LittleEndian.AppendUint32(native, uint32(len(data)))
	native = append(native, data...)
	var obj []byte
	obj = binary.LittleEndian.AppendUint32(obj, 0x0501)
	obj = binary.LittleEndian.AppendUint32(obj, 2)
	obj = binary.LittleEndian.AppendUint32(obj, 8)
	obj = append(obj, "Package\x00"...)
	obj = binary.LittleEndian.AppendUint32(obj, 0)
	obj = binary.LittleEndian.AppendUint32(obj, 0)
	obj = binary.LittleEndian.AppendUint32(obj, uint32(len(native)))
	return append(obj, native...)
}

// Hex-looking text in a nested group that switches destination (\panose)
// is not object data: counting it shifts the whole object by a nibble. The
// OLE Package found once the junk is dropped is extracted and analysed.
func TestRTFObjdataOtherDestinationAndPackage(t *testing.T) {
	script := []byte("Set s = CreateObject(\"WScript.Shell\")\r\ns.Run \"calc.exe\"\r\n")
	hx := hex.EncodeToString(ole1Package("486964.vbs", script))
	// 24 hex digits in, a group with an odd number of hex letters.
	junk := `{\dao97556105\panose "function hexadeciamlTobinary(){var e=convertFromBaseToBase";}}`
	rtf := []byte(`{\rtf1{\object\objemb{\*\objclass Package}{\objdata ` + hx[:24] + junk + hx[24:] + `}}}`)
	objs := rtfObjData(rtf, 4)
	if len(objs) != 1 || !bytes.Equal(objs[0].data, ole1Package("486964.vbs", script)) {
		t.Fatalf("object data shifted by the other destination: %d objects", len(objs))
	}
	res, err := Extract(context.Background(), rtf, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got *EmbeddedFile
	for i := range res.Embedded {
		if res.Embedded[i].Name == "486964.vbs" {
			got = &res.Embedded[i]
		}
	}
	if got == nil || !bytes.Equal(got.Data, script) {
		t.Fatalf("package file not extracted: %+v", res.Embedded)
	}
}

// Junk bytes before the OLE1 header of an RTF object are skipped.
func TestRTFObjectJunkBeforeHeader(t *testing.T) {
	var obj []byte
	u32 := func(v uint32) { obj = binary.LittleEndian.AppendUint32(obj, v) }
	u32(0x0501)
	u32(2)
	u32(11)
	obj = append(obj, "Equation.3\x00"...)
	u32(0)
	u32(0)
	native := mtefRandomHeader(fontOverflow())
	u32(uint32(len(native)))
	obj = append(obj, native...)
	junk := bytes.Repeat([]byte{0xAB, 0xED, 0xED, 0xBC}, 16)
	rtf := `{\rtf1{\object\objemb\objupdate{\*\objdata ` + hexString(append(junk, obj...)) + `}}}`
	res, _ := Extract(context.Background(), []byte(rtf), nil)
	var cls, exploit bool
	for _, e := range res.External {
		if e.Kind == "embedded_ole" && e.Target == "Equation.3" && strings.Contains(e.Detail, "64 junk bytes") {
			cls = true
		}
		if e.Kind == "equation_editor_exploit" {
			exploit = true
		}
	}
	if !cls || !exploit {
		t.Fatalf("class=%v exploit=%v %+v", cls, exploit, res.External)
	}
}

func TestReadStreamFold(t *testing.T) {
	lim := DefaultLimits()
	cfb, err := parseCFB(cfbtest.Build(cfbtest.Stream{Name: "\x01oLe10NaTIve", Data: []byte("x")}), &lim)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := cfb.readStreamFold("\x01Ole10Native"); err != nil || len(b) == 0 || b[0] != 'x' {
		t.Fatalf("%v %v", b, err)
	}
}
