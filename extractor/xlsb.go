package extractor

import (
	"encoding/binary"
	"encoding/xml"
	"math"
	"strconv"
	"strings"
)

// BIFF12 record types ([MS-XLSB] 2.3).
const (
	brtRowHdr       = 0
	brtCellRk       = 2
	brtCellError    = 3
	brtCellBool     = 4
	brtCellReal     = 5
	brtCellSt       = 6
	brtCellIsst     = 7
	brtFmlaString   = 8
	brtFmlaNum      = 9
	brtFmlaBool     = 10
	brtFmlaError    = 11
	brtSSTItem      = 19
	brtName         = 39
	brtCellRString  = 62
	brtBundleSh     = 156
	brtSupBookSrc   = 355
	brtSupSelf      = 357
	brtSupSame      = 358
	brtBeginSupBook = 360
	brtExternSheet  = 362
	brtSupAddin     = 667
)

// biff12Records calls fn for each record: a type and a size, both stored as
// little-endian base-128 numbers, then the data. It stops at a record that
// does not fit.
func biff12Records(b []byte, fn func(typ int, d []byte)) {
	varint := func(maxLen int) (int, bool) {
		n := 0
		for i := 0; i < maxLen; i++ {
			if i >= len(b) {
				return 0, false
			}
			n |= int(b[i]&0x7F) << (7 * i)
			if b[i]&0x80 == 0 || i == maxLen-1 {
				b = b[i+1:]
				return n, true
			}
		}
		return 0, false
	}
	for len(b) > 0 {
		typ, ok1 := varint(2)
		size, ok2 := varint(4)
		if !ok1 || !ok2 || size > len(b) {
			return
		}
		fn(typ, b[:size])
		b = b[size:]
	}
}

// wideString reads an XLWideString (cch u32, UTF-16LE characters) and
// returns the bytes after it. A null string (cch 0xFFFFFFFF) is empty.
func wideString(b []byte) (string, []byte) {
	if len(b) < 4 {
		return "", nil
	}
	cch := binary.LittleEndian.Uint32(b)
	b = b[4:]
	if cch == 0xFFFFFFFF {
		return "", b
	}
	if uint64(cch)*2 > uint64(len(b)) {
		return "", nil
	}
	return utf16String(b[:cch*2]), b[cch*2:]
}

// formula12 returns the tokens of a parsed formula (cce u32, rgce).
func formula12(b []byte) []byte {
	if len(b) < 4 {
		return nil
	}
	cce := uint64(binary.LittleEndian.Uint32(b))
	return b[4 : 4+min(cce, uint64(len(b)-4))]
}

// binaryWorkbookPart returns the name of the BIFF12 workbook part, or "".
// The package relationships name it; xl/workbook.bin is where Excel puts it.
func binaryWorkbookPart(read func(string) []byte) string {
	var rels xmlRels
	if b := read("_rels/.rels"); b != nil && xml.Unmarshal(b, &rels) == nil {
		for _, r := range rels.Rels {
			// BrtBeginBook, the first record, is 0x83 0x01.
			if strings.HasSuffix(r.Type, "/officeDocument") && !strings.EqualFold(r.TargetMode, "External") {
				name := relTarget("", r.Target)
				if b := read(name); len(b) > 2 && b[0] == 0x83 && b[1] == 0x01 {
					return name
				}
			}
		}
	}
	if read("xl/workbook.bin") != nil {
		return "xl/workbook.bin"
	}
	return ""
}

// extractXLSB reads sheets, macro sheets and defined names of a binary
// OOXML workbook (.xlsb): the package of an .xlsx with BIFF12 parts.
func extractXLSB(read func(string) []byte, res *Result) {
	wbPart := binaryWorkbookPart(read)
	if wbPart == "" {
		return
	}
	res.addCheck("Excel binary workbook (.xlsb) sheets and Excel 4.0 macros")
	targets := map[string][2]string{} // rId -> (part, type)
	sstPart := relTarget(wbPart, "sharedStrings.bin")
	dir, base := "", wbPart
	if i := strings.LastIndexByte(wbPart, '/'); i >= 0 {
		dir, base = wbPart[:i+1], wbPart[i+1:]
	}
	if b := read(dir + "_rels/" + base + ".rels"); b != nil {
		var rels xmlRels
		if xml.Unmarshal(b, &rels) == nil {
			for _, r := range rels.Rels {
				typ := strings.ToLower(r.Type[strings.LastIndex(r.Type, "/")+1:])
				targets[r.ID] = [2]string{relTarget(wbPart, r.Target), typ}
				if typ == "sharedstrings" {
					sstPart = relTarget(wbPart, r.Target)
				}
			}
		}
	}

	book := &biffBook{wide: true}
	var sheets []*Sheet
	biff12Records(read(wbPart), func(typ int, d []byte) {
		switch typ {
		case brtBundleSh:
			if len(d) < 12 || len(sheets) >= maxCells {
				return
			}
			rid, rest := wideString(d[8:])
			name, _ := wideString(rest)
			tgt := targets[rid]
			kind := "worksheet"
			switch {
			case strings.Contains(tgt[1], "macrosheet"):
				kind = "macrosheet"
			case strings.Contains(tgt[1], "chartsheet"):
				kind = "chart"
			case strings.Contains(tgt[1], "dialogsheet"):
				kind = "dialog"
			}
			sheets = append(sheets, &Sheet{Name: name, Kind: kind, Source: tgt[0],
				Visibility: [...]string{"visible", "hidden", "very_hidden", "visible"}[d[0]&3]})
			book.sheetNames = append(book.sheetNames, name)
		case brtSupSelf, brtSupSame:
			book.supbooks = append(book.supbooks, &biffSupBook{self: true})
		case brtSupBookSrc, brtSupAddin:
			book.supbooks = append(book.supbooks, &biffSupBook{})
		case brtExternSheet:
			for p := 4; p+12 <= len(d); p += 12 {
				book.xti = append(book.xti, [3]int{int(binary.LittleEndian.Uint32(d[p:])),
					int(int32(binary.LittleEndian.Uint32(d[p+4:]))), int(int32(binary.LittleEndian.Uint32(d[p+8:])))})
			}
		case brtName:
			if len(d) < 9 {
				book.names = append(book.names, biffName{name: "?"}) // keep the index
				return
			}
			grbit := binary.LittleEndian.Uint32(d)
			name, rest := wideString(d[9:])
			book.names = append(book.names, biffName{name: strings.TrimPrefix(name, "_xlnm."),
				hidden: grbit&0x01 != 0, builtin: grbit&0x20 != 0, rgce: formula12(rest)})
		}
	})
	if len(sheets) == 0 {
		res.addDiag("warning", "xlsb", wbPart+": no sheets could be read from the binary workbook")
	}

	var sst []string
	biff12Records(read(sstPart), func(typ int, d []byte) {
		if typ == brtSSTItem && len(d) > 0 && len(sst) < maxCells {
			s, _ := wideString(d[1:])
			sst = append(sst, s)
		}
	})

	budget := res.cellBudget()
	for _, sh := range sheets {
		if sh.Source != "" {
			if b := read(sh.Source); b != nil {
				readSheet12(b, sst, book, sh, &budget, res)
			} else {
				res.addDiag("warning", "xlsb", "sheet "+strconv.Quote(sh.Name)+": part "+sh.Source+" could not be read")
			}
		}
		res.Sheets = append(res.Sheets, sh)
	}
	if budget <= 0 {
		res.LimitsHit = append(res.LimitsHit, "MaxCells")
	}
	for _, n := range book.names {
		text, _ := book.decompile(n.rgce, "")
		res.Names = append(res.Names, DefinedName{Name: n.name, Builtin: n.builtin, Hidden: n.hidden, Formula: "=" + text})
	}
}

func readSheet12(b []byte, sst []string, book *biffBook, sh *Sheet, budget *int, res *Result) {
	row := 0
	biff12Records(b, func(typ int, d []byte) {
		if typ == brtRowHdr {
			if len(d) >= 4 {
				row = int(binary.LittleEndian.Uint32(d) & 0xFFFFF)
			}
			return
		}
		if (typ < brtCellRk || typ > brtFmlaError) && typ != brtCellRString || len(d) < 9 || *budget <= 0 {
			return
		}
		// Cell: column u32, style and flags u32.
		c := Cell{Row: row, Col: int(binary.LittleEndian.Uint32(d) & 0x3FFF)}
		v := d[8:]
		var fmla []byte // what follows the cached value of a formula cell
		switch typ {
		case brtCellRk:
			if len(v) < 4 {
				return
			}
			c.Value, c.ValueKind = fmtNum(rkValue(binary.LittleEndian.Uint32(v))), "number"
		case brtCellReal, brtFmlaNum:
			if len(v) < 8 {
				return
			}
			c.Value, c.ValueKind = fmtNum(math.Float64frombits(binary.LittleEndian.Uint64(v))), "number"
			fmla = v[8:]
		case brtCellError, brtFmlaError:
			c.Value, c.ValueKind = errName(v[0]), "error"
			fmla = v[1:]
		case brtCellBool, brtFmlaBool:
			c.Value, c.ValueKind = strings.ToUpper(strconv.FormatBool(v[0] != 0)), "bool"
			fmla = v[1:]
		case brtCellIsst:
			if len(v) < 4 {
				return
			}
			if i := binary.LittleEndian.Uint32(v); uint64(i) < uint64(len(sst)) {
				c.Value = sst[i]
			}
			c.ValueKind = "string"
		case brtCellSt, brtFmlaString:
			c.Value, fmla = wideString(v)
			c.ValueKind = "string"
		case brtCellRString:
			c.Value, _ = wideString(v[1:])
			c.ValueKind = "string"
		}
		if typ >= brtFmlaString && typ <= brtFmlaError {
			var rgce []byte
			if len(fmla) > 2 { // grbit u16
				rgce = formula12(fmla[2:])
			}
			text, ok := book.decompile(rgce, sh.Name)
			c.Formula, c.Undecoded = "="+text, !ok || len(rgce) == 0
			checkFormulaDDE(sh.Source+"!"+CellName(c.Row, c.Col), c.Formula, res)
		}
		*budget--
		sh.Cells = append(sh.Cells, c)
	})
}

// scanExternalLinkBin reports DDE links stored in the external links of a
// binary workbook.
func scanExternalLinkBin(part string, b []byte, res *Result) {
	biff12Records(b, func(typ int, d []byte) {
		// BrtBeginSupBook: kind u16 (1 is DDE), service, topic.
		if typ == brtBeginSupBook && len(d) > 2 && binary.LittleEndian.Uint16(d) == 1 {
			svc, rest := wideString(d[2:])
			topic, _ := wideString(rest)
			addDDELink(part, svc, topic, res)
		}
	})
}
