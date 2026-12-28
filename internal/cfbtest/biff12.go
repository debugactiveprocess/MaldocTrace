package cfbtest

import (
	"encoding/binary"
	"unicode/utf16"
)

// BIFF12 (.xlsb) builders.

// Record12 is a BIFF12 record.
func Record12(typ int, data []byte) []byte {
	b := []byte{byte(typ)}
	if typ >= 0x80 {
		b = []byte{byte(typ) | 0x80, byte(typ >> 7)}
	}
	n := len(data)
	for n >= 0x80 {
		b = append(b, byte(n)|0x80)
		n >>= 7
	}
	return append(append(b, byte(n)), data...)
}

// U32 is a sequence of little-endian 32-bit integers.
func U32(v ...uint32) []byte {
	var b []byte
	for _, n := range v {
		b = binary.LittleEndian.AppendUint32(b, n)
	}
	return b
}

func utf16le(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

// WideString is an XLWideString.
func WideString(s string) []byte {
	b := utf16le(s)
	return append(U32(uint32(len(b)/2)), b...)
}

// PtgStr12 is a BIFF12 string constant.
func PtgStr12(s string) []byte {
	b := utf16le(s)
	return Cat([]byte{0x17, byte(len(b) / 2), byte(len(b) / 2 >> 8)}, b)
}

// PtgRef3d12 is an absolute BIFF12 reference through entry ixti.
func PtgRef3d12(ixti uint16, row uint32, col uint16) []byte {
	return Cat([]byte{0x3A, byte(ixti), byte(ixti >> 8)}, U32(row), []byte{byte(col), byte(col >> 8)})
}

// Formula12 is a formula cell of column A of a BIFF12 macro sheet.
type Formula12 struct {
	Row  uint32
	Rgce []byte
}

// BinaryWorkbookParts returns the parts of an .xlsb as name, content pairs:
// a worksheet "Sheet1" whose A1 is the shared string label, a hidden Excel
// 4.0 macro sheet with the formulas, and Auto_Open pointing to its cell
// (autoRow, column A). Entry 0 of the sheet references is Sheet1.
func BinaryWorkbookParts(macroName string, autoRow uint32, label string, formulas []Formula12) []string {
	const relType = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
	auto := PtgRef3d12(1, autoRow, 0)
	wb := Cat(Record12(131, nil),
		Record12(156, Cat(U32(0, 1), WideString("rId1"), WideString("Sheet1"))),
		Record12(156, Cat(U32(1, 2), WideString("rId2"), WideString(macroName))),
		Record12(357, nil),
		Record12(362, U32(2, 0, 0, 0, 0, 1, 1)),
		Record12(39, Cat(U32(0x20), []byte{0}, U32(0xFFFFFFFF), WideString("Auto_Open"), U32(uint32(len(auto))), auto, U32(0, 0xFFFFFFFF))),
		Record12(132, nil))
	sheet := Cat(Record12(129, nil), Record12(0, U32(0, 0)), Record12(7, U32(0, 0, 0)), Record12(130, nil))
	macro := Record12(129, nil)
	for _, f := range formulas {
		macro = Cat(macro, Record12(0, U32(f.Row, 0)),
			Record12(10, Cat(U32(0, 0), []byte{0, 0, 0}, U32(uint32(len(f.Rgce))), f.Rgce, U32(0))))
	}
	macro = Cat(macro, Record12(130, nil))
	return []string{
		"[Content_Types].xml", `<Types/>`,
		"_rels/.rels", `<Relationships><Relationship Id="rId1" Type="` + relType + `officeDocument" Target="xl/workbook.bin"/></Relationships>`,
		"xl/workbook.bin", string(wb),
		"xl/_rels/workbook.bin.rels", `<Relationships><Relationship Id="rId1" Type="` + relType + `worksheet" Target="worksheets/sheet1.bin"/>` +
			`<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" Target="macrosheets/sheet1.bin"/>` +
			`<Relationship Id="rId3" Type="` + relType + `sharedStrings" Target="sharedStrings.bin"/></Relationships>`,
		"xl/worksheets/sheet1.bin", string(sheet),
		"xl/macrosheets/sheet1.bin", string(macro),
		"xl/sharedStrings.bin", string(Cat(Record12(159, U32(1, 1)), Record12(19, Cat([]byte{0}, WideString(label))), Record12(160, nil))),
	}
}
