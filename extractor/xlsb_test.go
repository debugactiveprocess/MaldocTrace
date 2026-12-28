package extractor

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/internal/cfbtest"
)

func zipPairs(t testing.TB, pairs ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i+1 < len(pairs); i += 2 {
		f, err := w.Create(pairs[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(pairs[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestXLSBMacroSheet(t *testing.T) {
	parts := cfbtest.BinaryWorkbookParts("Макрос", 787, "label ü", []cfbtest.Formula12{
		{Row: 70000, Rgce: cfbtest.Cat(cfbtest.PtgRef3d12(0, 0, 0), cfbtest.PtgStr12(`a"b`), cfbtest.PtgConcat)},
		{Row: 70001, Rgce: cfbtest.Cat(cfbtest.PtgInt(1), cfbtest.PtgInt(9), cfbtest.PtgFunc(464))},
	})
	custom := append([]string(nil), parts...)
	for i, p := range custom { // a workbook part under another name
		custom[i] = string(bytes.ReplaceAll([]byte(p), []byte("workbook.bin"), []byte("other.bin")))
	}
	for name, pairs := range map[string][]string{"standard": parts, "renamed part": custom} {
		res, err := Extract(context.Background(), zipPairs(t, pairs...), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.HasXLM() || len(res.Sheets) != 2 {
			t.Fatalf("%s: sheets=%+v diags=%+v", name, res.Sheets, res.Diagnostics)
		}
		ws, ms := res.Sheets[0], res.Sheets[1]
		if len(ws.Cells) != 1 || ws.Cells[0].Value != "label ü" || ws.Kind != "worksheet" {
			t.Errorf("%s: worksheet = %+v", name, ws)
		}
		if ms.Name != "Макрос" || ms.Kind != "macrosheet" || ms.Visibility != "hidden" || len(ms.Cells) != 2 {
			t.Fatalf("%s: macro sheet = %+v", name, ms)
		}
		if c := ms.Cells[0]; c.Row != 70000 || c.Formula != `=Sheet1!$A$1&"a""b"` || c.Undecoded {
			t.Errorf("%s: cell = %+v", name, c)
		}
		if c := ms.Cells[1]; c.Formula != "=RANDBETWEEN(1,9)" || c.Undecoded {
			t.Errorf("%s: cell = %+v", name, c)
		}
		if len(res.Names) != 1 || res.Names[0].Name != "Auto_Open" || res.Names[0].Formula != "=Макрос!$A$788" {
			t.Errorf("%s: names = %+v", name, res.Names)
		}
	}
}

func TestXLSBTokens(t *testing.T) {
	b := &biffBook{wide: true, sheetNames: []string{"S"}, xti: [][3]int{{0, 0, 0}}}
	rc := func(row uint32, col uint16) []byte {
		return cfbtest.Cat(cfbtest.U32(row), []byte{byte(col), byte(col >> 8)})
	}
	area := cfbtest.Cat(cfbtest.U32(0, 99999), []byte{0, 0, 2, 0})
	for want, rgce := range map[string][]byte{
		"$A$100000":         append([]byte{0x24}, rc(99999, 0)...),
		"BH524":             append([]byte{0x44}, rc(523, 0xC03B)...),
		"$A$1:$C$100000":    append([]byte{0x25}, area...),
		"S!$A$1:$C$100000":  append([]byte{0x3B, 0, 0}, area...),
		"R[-1]C[-2]":        append([]byte{0x2C}, rc(0xFFFFF, 0xFFFE)...),
		"#REF!":             append([]byte{0x2A}, make([]byte, 6)...),
		"1+{array}":         cfbtest.Cat(cfbtest.PtgInt(1), []byte{0x20}, make([]byte, 14), []byte{0x03}),
		"GET.WORKSPACE(19)": cfbtest.Cat(cfbtest.PtgInt(19), cfbtest.PtgFunc(186)),
		"WHILE(TRUE)":       cfbtest.Cat([]byte{0x1D, 1}, cfbtest.PtgFunc(172)),
		"ISODD(#REF!)":      cfbtest.Cat([]byte{0x3D}, make([]byte, 14), cfbtest.PtgFunc(421)),
	} {
		if got, ok := b.decompile(rgce, ""); got != want || !ok {
			t.Errorf("% x = %q, %v; want %q", rgce, got, ok, want)
		}
	}
}

func TestXLSBExternalDDE(t *testing.T) {
	parts := cfbtest.BinaryWorkbookParts("M", 0, "x", nil)
	parts = append(parts, "xl/externalLinks/externalLink1.bin",
		string(cfbtest.Record12(360, cfbtest.Cat([]byte{1, 0}, cfbtest.WideString("cmd"), cfbtest.WideString("/c calc")))))
	res, err := Extract(context.Background(), zipPairs(t, parts...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.External) != 1 || res.External[0].Kind != "dde" || res.External[0].Target != "cmd|/c calc" {
		t.Fatalf("external = %+v", res.External)
	}
}

func FuzzXLSB(f *testing.F) {
	parts := cfbtest.BinaryWorkbookParts("M", 5, "x", []cfbtest.Formula12{{Row: 5, Rgce: cfbtest.Cat(cfbtest.PtgStr12("a"), cfbtest.PtgFuncVar(1, 110))}})
	f.Add([]byte(parts[5]), []byte(parts[11]), []byte(parts[13]))
	f.Add([]byte{0x83, 0x01, 0x00, 0x9C, 0x01, 0xFF, 0xFF, 0xFF, 0xFF}, []byte{0x00, 0x04, 1, 2, 3, 4, 0x0A, 0x08, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0x13, 0x00})
	f.Fuzz(func(t *testing.T, wb, sheet, sst []byte) {
		// The parts are given directly: compressing them would only slow
		// the fuzzer down.
		read := func(name string) []byte {
			switch name {
			case "xl/workbook.bin":
				return wb
			case "xl/_rels/workbook.bin.rels":
				return []byte(parts[7])
			case "xl/macrosheets/sheet1.bin", "xl/worksheets/sheet1.bin":
				return sheet
			case "xl/sharedStrings.bin":
				return sst
			}
			return nil
		}
		extractXLSB(read, &Result{})
		scanExternalLinkBin("p", wb, &Result{})
	})
}
