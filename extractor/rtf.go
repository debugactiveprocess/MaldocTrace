package extractor

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"strings"
)

// rtfObject is one \objdata destination decoded to bytes.
type rtfObject struct {
	offset int
	data   []byte
}

// rtfObjData extracts every \objdata destination the way Word reads it:
// hex digit pairs, ignoring other characters, control words (with any
// numeric parameter, a common obfuscation), ignorable {\*...} groups and
// \binN raw runs. Exploit documents rely on these rules to hide the object
// from naive parsers.
func rtfObjData(b []byte, maxObjects int) []rtfObject {
	var out []rtfObject
	for start := 0; len(out) < maxObjects; {
		i := indexControlWord(b, start, "objdata")
		if i < 0 {
			break
		}
		p := skipControlWord(b, i)
		var hexd []byte
		depth := 0
		// otherDest is the depth of a nested group that switched to another
		// destination (\panose, \fonttbl, ...): Word sends its text there, not
		// to the object. Droppers put hex-looking junk in such groups
		// ("{\dao123\panose function hexadecimal...}") so that a parser
		// collecting every hex digit is shifted by a nibble and decodes noise.
		otherDest := -1
	scan:
		for p < len(b) && len(hexd) < 2*MaxRTFObject {
			c := b[p]
			switch {
			case c == '{':
				if p+2 < len(b) && b[p+1] == '\\' && b[p+2] == '*' {
					p = skipGroup(b, p)
					continue
				}
				depth++
				p++
			case c == '}':
				depth--
				p++
				if depth < otherDest {
					otherDest = -1
				}
				if depth < 0 {
					break scan
				}
			case c == '\\':
				if p+1 < len(b) && isLetter(b[p+1]) {
					word, param, next := readControlWord(b, p)
					if word == "bin" && param > 0 {
						next += param
					}
					if depth > 0 && otherDest < 0 && rtfDestinations[word] {
						otherDest = depth
					}
					p = next
				} else if p+1 < len(b) && b[p+1] == '\'' {
					p += 4
				} else {
					p += 2
				}
			case isHex(c):
				if otherDest < 0 {
					hexd = append(hexd, c)
				}
				p++
			default:
				p++
			}
		}
		if len(hexd)%2 == 1 {
			hexd = hexd[:len(hexd)-1]
		}
		data := make([]byte, len(hexd)/2)
		for j := range data {
			data[j] = unhex(hexd[2*j])<<4 | unhex(hexd[2*j+1])
		}
		out = append(out, rtfObject{offset: i, data: data})
		start = p
	}
	return out
}

// rtfDestinations are RTF control words that start a destination (RTF 1.9.1
// specification): inside a group, the text after them belongs to that
// destination and is not part of an enclosing \objdata.
var rtfDestinations = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`aftncn aftnsep aftnsepc annotation atnauthor atndate atnicn atnid
	atnparent atnref atntime atrfend atrfstart author background bkmkend bkmkstart blipuid buptim
	category colorschememapping colortbl comment company creatim datafield datastore defchp defpap
	do doccomm docvar dptxbxtext ebcend ebcstart factoidname falt fchars ffdeftext ffentrymcr
	ffexitmcr ffformat ffhelptext ffl ffname ffstattext field file filetbl fldinst fldrslt fldtype
	fname fontemb fontfile fonttbl footer footerf footerl footerr footnote formfield ftncn ftnsep
	ftnsepc g generator gridtbl header headerf headerl headerr hl hlfr hlinkbase hlloc hlsrc hsv
	htmltag info keycode keywords latentstyles lchars levelnumbers leveltext lfolevel linkval list
	listlevel listname listoverride listoverridetable listpicture liststylename listtable listtext
	lsdlockedexcept macc maccPr mailmerge maln malnScr manager margPr mbar mbarPr mbaseJc mbegChr
	mborderBox mborderBoxPr mbox mboxPr mchr mcount mctrlPr md mdeg mdegHide mden mdiff mdPr me
	mendChr meqArr meqArrPr mf mfName mfPr mfunc mfuncPr mgroupChr mgroupChrPr mgrow mhideBot
	mhideLeft mhideRight mhideTop mhtmltag mlim mlimloc mlimlow mlimlowPr mlimupp mlimuppPr mm
	mmaddfieldname mmath mmathPict mmathPr mmaxdist mmc mmcJc mmconnectstr mmconnectstrdata mmcPr
	mmcs mmdatasource mmheadersource mmmailsubject mmodso mmodsofilter mmodsofldmpdata
	mmodsomappedname mmodsoname mmodsorecipdata mmodsosort mmodsosrc mmodsotable mmodsoudl
	mmodsoudldata mmodsouniquetag mmPr mmquery mmr mnary mnaryPr mnoBreak mnum mobjDist moMath
	moMathPara moMathParaPr mopEmu mphant mphantPr mplcHide mpos mr mrad mradPr mrPr msepChr mshow
	mshp msPre msPrePr msSub msSubPr msSubSup msSubSupPr msSup msSupPr mstrikeBLTR mstrikeH
	mstrikeTLBR mstrikeV msub msubHide msup msupHide mtransp mtype mvertJc mvfmf mvfml mvtof mvtol
	mzeroAsc mzeroDesc mzeroWid nesttableprops nextfile nonesttables objalias objclass objdata object
	objname objsect objtime oldcprops oldpprops oldsprops oldtprops oleclsid operator panose password
	passwordhash pgp pgptbl picprop pict pn pnseclvl pntext pntxta pntxtb printim private propname
	protend protstart protusertbl pxe result revtbl revtim rsidtbl rxe shp shpgrp shpinst shppict
	shprslt shptxt sn sp staticval stylesheet subject sv svb tc template themedata title txe ud upr
	userprops wgrffmtfilter windowcaption writereservation writereservhash xe xform xmlattrname
	xmlattrvalue xmlclose xmlname xmlnstbl xmlopen`) {
		m[w] = true
	}
	return m
}()

// MaxRTFObject bounds one decoded embedded object.
const MaxRTFObject = 32 << 20

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isHex(c byte) bool    { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// indexControlWord finds "\word" not followed by another letter.
func indexControlWord(b []byte, from int, word string) int {
	pat := []byte(`\` + word)
	for from < len(b) {
		i := bytes.Index(b[from:], pat)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(pat)
		if end >= len(b) || !isLetter(b[end]) {
			return i
		}
		from = end
	}
	return -1
}

// readControlWord parses \letters[-digits][space] at p.
func readControlWord(b []byte, p int) (string, int, int) {
	q := p + 1
	for q < len(b) && isLetter(b[q]) && q-p < 64 {
		q++
	}
	word := string(b[p+1 : q])
	neg := false
	if q < len(b) && b[q] == '-' {
		neg = true
		q++
	}
	ds := q
	for q < len(b) && b[q] >= '0' && b[q] <= '9' && q-ds < 10 {
		q++
	}
	// Overlong digit runs are consumed too (Word ignores the excess).
	for q < len(b) && b[q] >= '0' && b[q] <= '9' {
		q++
	}
	param := 0
	if q > ds {
		digits := string(b[ds:min(q, ds+9)])
		param, _ = strconv.Atoi(digits)
		if neg {
			param = -param
		}
	}
	if q < len(b) && b[q] == ' ' {
		q++
	}
	if param > len(b)-q {
		param = len(b) - q
	}
	return word, param, q
}

func skipControlWord(b []byte, p int) int {
	_, _, q := readControlWord(b, p)
	return q
}

// skipGroup returns the position after the group opening at p.
func skipGroup(b []byte, p int) int {
	depth := 0
	for ; p < len(b); p++ {
		switch b[p] {
		case '\\':
			p++
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return p + 1
			}
		}
	}
	return p
}

// ole1Info describes an OLE1 object ([MS-OLEDS] 2.2.4 ObjectHeader).
type ole1Info struct {
	class  string
	linked bool
	topic  string // linked object source (path or URL)
	native []byte
}

func lpString(b []byte, p int) (string, int, bool) {
	if p+4 > len(b) {
		return "", p, false
	}
	n := int(binary.LittleEndian.Uint32(b[p:]))
	p += 4
	if n < 0 || n > 4096 || p+n > len(b) {
		return "", p, false
	}
	return strings.TrimRight(string(b[p:p+n]), "\x00"), p + n, true
}

func parseOLE1(b []byte) (ole1Info, bool) {
	var info ole1Info
	if len(b) < 12 {
		return info, false
	}
	format := binary.LittleEndian.Uint32(b[4:])
	class, p, ok := lpString(b, 8)
	if !ok || class == "" || !printableASCII(class) {
		return info, false
	}
	info.class = class
	topic, p, ok := lpString(b, p)
	if !ok {
		return info, true
	}
	_, p, ok = lpString(b, p) // item name
	if !ok {
		return info, true
	}
	switch format {
	case 1:
		info.linked, info.topic = true, topic
	case 2:
		if p+4 <= len(b) {
			n := int(binary.LittleEndian.Uint32(b[p:]))
			if n >= 0 && p+4+n <= len(b) {
				info.native = b[p+4 : p+4+n]
			} else {
				info.native = b[p+4:]
			}
		}
	}
	return info, true
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

type mtefFinding struct {
	detail  string
	payload []byte
}

// mtefExploit walks the first MTEF records of Equation Native data
// (optional 28-byte EQNOLEFILEHDR, 5-byte MTEF header, records) looking for
// the malformed records that overflow EQNEDT32.EXE buffers:
//   - FONT with a name longer than 40 bytes (CVE-2017-11882 / CVE-2018-0802);
//   - MATRIX with oversized row/column counts (CVE-2018-0798).
//
// Exploit builders often strip or corrupt the header, so both layouts are
// tried.
func mtefExploit(native []byte) mtefFinding {
	var starts []int
	if len(native) >= 2 && binary.LittleEndian.Uint16(native) == 28 {
		starts = append(starts, 28)
	}
	// An OLE1 native stream wraps the MTEF data in a 4-byte size; exploit
	// builders also put a bogus size there, so only the version is checked.
	if len(native) > 4 && native[4] == 3 {
		starts = append(starts, 4)
	}
	starts = append(starts, 0)
	for _, s := range starts {
		if s >= len(native) || native[s] != 3 { // MTEF version 3
			continue
		}
		p := s + 5
		for rec := 0; rec < 16 && p < len(native); rec++ {
			switch native[p] & 0x0F {
			case 0x00, 0x01: // END, LINE (no options modelled)
				p++
			case 0x08: // FONT: tface, style, NUL-terminated name
				if p+3 > len(native) {
					return mtefFinding{}
				}
				name := native[p+3:]
				if i := bytes.IndexByte(name, 0); i >= 0 {
					name = name[:i]
				}
				if len(name) > 40 {
					return mtefFinding{"MTEF FONT name of " + strconv.Itoa(len(name)) + " bytes overflows Equation Editor's 40-byte buffer (CVE-2017-11882 / CVE-2018-0802)", name}
				}
				p += 3 + len(name) + 1
			case 0x05: // MATRIX: valign, h_just, v_just, rows, cols, partitions
				if p+6 > len(native) {
					return mtefFinding{}
				}
				rows, cols := int(native[p+4]), int(native[p+5])
				if rows > 64 || cols > 64 {
					return mtefFinding{"MTEF MATRIX record declares " + strconv.Itoa(rows) + " rows x " + strconv.Itoa(cols) + " columns, overflowing Equation Editor's partition buffer (CVE-2018-0798)", native[p+6:]}
				}
				p += 6 + ((rows+1)*2+7)/8 + ((cols+1)*2+7)/8
			default:
				rec = 16
			}
		}
	}
	return mtefFontScan(native)
}

// mtefFontScan is the fallback for exploit builders that randomize the
// whole MTEF header (version byte included) and the first record, which
// EQNEDT32.EXE does not validate: right after any of the header positions
// it looks for a LINE record followed by a FONT record whose name runs past
// the 40-byte buffer, or by a MATRIX record with oversized dimensions.
func mtefFontScan(native []byte) mtefFinding {
	for _, s := range []int{0, 4, 28} {
		for i := s + 5; i < s+5+12 && i+3 < len(native); i++ {
			if native[i-1]&0x0F != 0x01 {
				continue
			}
			switch native[i] & 0x0F {
			case 0x08:
				name := native[i+3:]
				if j := bytes.IndexByte(name, 0); j >= 0 {
					name = name[:j]
				}
				if len(name) > 40 {
					return mtefFinding{"MTEF FONT name of " + strconv.Itoa(len(name)) + " bytes overflows Equation Editor's 40-byte buffer (CVE-2017-11882 / CVE-2018-0802; randomized MTEF header)", name}
				}
			case 0x05:
				if i+6 > len(native) {
					continue
				}
				rows, cols := int(native[i+4]), int(native[i+5])
				if rows > 64 || cols > 64 {
					return mtefFinding{"MTEF MATRIX record declares " + strconv.Itoa(rows) + " rows x " + strconv.Itoa(cols) + " columns, overflowing Equation Editor's partition buffer (CVE-2018-0798; randomized MTEF header)", native[i+6:]}
				}
			}
		}
	}
	return mtefFinding{}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 2*len(b))
	for i, c := range b {
		out[2*i], out[2*i+1] = digits[c>>4], digits[c&15]
	}
	return string(out)
}

// knownObjectClasses maps OLE class names to why they matter.
var knownObjectClasses = []struct{ prefix, severity, note string }{
	{"equation.3", "high", "Equation Editor object (EQNEDT32.EXE, a frequent exploit target)"},
	{"package", "high", "OLE Package: embeds a file the user can run"},
	{"ole2link", "high", "OLE2Link moniker: fetches a remote document (CVE-2017-0199 pattern)"},
	{"htmlfile", "high", "HTML file object (remote script execution pattern)"},
	{"word.document", "medium", "embedded Word document (may carry macros)"},
	{"excel.sheet", "medium", "embedded Excel workbook (may carry macros)"},
	{"forms.", "medium", "embedded ActiveX/Forms control"},
	{"shell.explorer.1", "high", "Shell.Explorer.1 (legacy Internet Explorer browser object left without a kill bit; it loads a URL when the document opens, CVE-2026-21509)"},
	{"shell.explorer", "high", "Shell.Explorer (embedded browser) object"},
	{"microsoft office word", "medium", "embedded Word document (may carry macros)"},
	{"microsoft word", "medium", "embedded Word document (may carry macros)"},
	{"microsoft office excel", "medium", "embedded Excel workbook (may carry macros)"},
	{"microsoft excel", "medium", "embedded Excel workbook (may carry macros)"},
	{"acroexch", "medium", "embedded PDF document (Adobe Acrobat)"},
}

// ole1EmbeddedSig starts an OLE1 embedded object header (version 0x0501,
// format 2); eqnHeaderSig starts the 28-byte EQNOLEFILEHDR of an "Equation
// Native" stream (cbHdr 0x1C, version 0x00020000).
var (
	ole1EmbeddedSig = []byte{0x01, 0x05, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
	eqnHeaderSig    = []byte{0x1C, 0x00, 0x00, 0x00, 0x02, 0x00}
)

// classifyRTFObject reports an embedded object and anything it reveals.
func classifyRTFObject(o rtfObject, res *Result) {
	loc := "rtf \\objdata at offset " + strconv.Itoa(o.offset)
	info, ok := parseOLE1(o.data)
	junk := 0
	if !ok {
		// Junk bytes before the OLE1 header are skipped by Word; find the
		// header (version 0x0501, format 2 = embedded) after them.
		if i := bytes.Index(o.data[:min(len(o.data), 64<<10)], ole1EmbeddedSig); i > 0 {
			if alt, altOK := parseOLE1(o.data[i:]); altOK {
				info, ok, junk = alt, true, i
			}
		}
	}
	class := info.class
	if !ok {
		// Exploit builders often corrupt the OLE1 header; fall back to the
		// class names and markers found anywhere in the object.
		low := strings.ToLower(string(o.data))
		for _, k := range knownObjectClasses {
			if strings.Contains(low, k.prefix) {
				class = k.prefix
				break
			}
		}
	}
	native := info.native
	if native == nil {
		native = o.data
	}
	// The native data of an embedded object is usually an OLE compound
	// file whose root storage CLSID is the class Office instantiates; it
	// identifies the object even when the OLE1 class name is missing,
	// corrupted or forged.
	var inner *cfbReader
	rootClass, rootCLSID := "", ""
	if i := bytes.Index(native, cfbMagic); i >= 0 {
		if cfb, err := parseCFB(native[i:], &Limits{MaxContainerEntries: 4096, MaxStreams: 4096}); err == nil {
			inner = cfb
			rootCLSID = formatCLSID(cfb.storageCLSID(""))
			rootClass = oleClassCLSIDs[rootCLSID]
		}
	}
	if class == "" {
		class = rootClass
	}
	e := ExternalRef{Kind: "embedded_ole", Severity: "medium", Location: loc, Target: class,
		Detail: "embedded OLE object (" + strconv.Itoa(len(o.data)) + " bytes)"}
	if class == "" {
		e.Target = ""
		e.Detail += " with an unreadable or deliberately corrupted OLE1 header"
	} else {
		e.Detail = "embedded OLE object of class " + class + " (" + strconv.Itoa(len(o.data)) + " bytes)"
	}
	if junk > 0 {
		e.Detail += "; its OLE1 header follows " + strconv.Itoa(junk) + " junk bytes (anti-analysis padding Word skips)"
	}
	if rootClass != "" {
		if strings.EqualFold(rootClass, class) {
			e.Detail += " (storage CLSID " + rootCLSID + ")"
		} else {
			e.Detail += "; its storage CLSID " + rootCLSID + " is " + rootClass + ", the class Office actually instantiates"
		}
	}
	lowClass := strings.ToLower(class)
	for _, name := range []string{rootClass, class} {
		if sev, note, ok := classNote(name); ok {
			e.Severity = sev
			e.Detail += "; " + note
			break
		}
	}
	if info.linked {
		e.Kind, e.Severity = "external_ole", "high"
		e.Detail = "linked OLE object of class " + class + " loaded from " + info.topic
		e.Target = info.topic
	}
	var browserURLs map[string]bool
	for _, name := range []string{rootClass, class} {
		if isBrowserClass(name) {
			browserURLs = reportBrowserURLs(name, native, loc, res)
			if len(browserURLs) == 0 {
				e.Detail += "; no navigation URL could be decoded from its data"
			}
			break
		}
	}
	isEquation := strings.HasPrefix(lowClass, "equation.3") || rootClass == "Equation.3"
	// The MTEF data is the OLE1 native data itself, or a stream of the
	// compound file it holds ("Equation Native", or an OLE1 native stream
	// with a case-mangled name).
	mtefSources := [][]byte{native}
	if bytes.Contains(native, cfbMagic) {
		e.Detail += "; contains an OLE compound file"
		if inner != nil {
			for _, s := range inner.listStreams() {
				switch strings.ToLower(leafName(s)) {
				case "equation native":
					e.Severity = "high"
					e.Detail += " with an \"Equation Native\" stream (Equation Editor exploit carrier)"
					isEquation = true
					fallthrough
				case "\x01ole10native":
					if b, err := inner.readStream(s); err == nil {
						mtefSources = append(mtefSources, b)
					}
				}
			}
		}
	}
	if isEquation {
		// A deliberately malformed compound file hides the Equation Native
		// stream from strict parsers but not from Equation Editor: also try
		// the MTEF data at each EQNOLEFILEHDR found in the raw bytes.
		for from, n := 0, 0; n < 8; n++ {
			i := bytes.Index(native[from:], eqnHeaderSig)
			if i < 0 {
				break
			}
			mtefSources = append(mtefSources, native[from+i:])
			from += i + 1
		}
		for _, src := range mtefSources {
			x := mtefExploit(src)
			if x.detail == "" {
				continue
			}
			e.Severity = "high"
			e.Detail += "; " + x.detail
			payload := x.payload
			if len(payload) > 1024 {
				payload = payload[:1024]
			}
			defer res.addExternal(ExternalRef{Kind: "equation_editor_exploit", Severity: "high", Location: loc,
				Target: hexString(payload), Detail: x.detail + "; target is the bytes after the malformed record (hex; usually the first-stage shellcode)"})
			break
		}
	}
	// An OLE1 Package carries a file (script, executable, shortcut) the
	// document drops when the object is activated: it is analysed as an
	// embedded file. The OLE1 native data is the Packager data without the
	// size prefix of a \x01Ole10Native stream.
	if strings.HasPrefix(lowClass, "package") && len(info.native) > 0 {
		sized := binary.LittleEndian.AppendUint32(make([]byte, 0, len(info.native)+4), uint32(len(info.native)))
		if pkg := parseOle10Native(append(sized, info.native...)); pkg != nil && len(pkg.Data) > 0 {
			name := firstNonEmpty(pkg.Label, baseName(pkg.Path), "package")
			e.Detail += "; carries the file " + strconv.Quote(name) + " (" + strconv.Itoa(len(pkg.Data)) + " bytes)"
			if pkg.Path != "" {
				e.Detail += ", original path " + strconv.Quote(pkg.Path)
			}
			res.addEmbedded(EmbeddedFile{Name: name, Location: loc + "/Package", Class: class, Data: pkg.Data})
		}
	}
	res.addExternal(e)
	for _, u := range append(utf16URLs(o.data), urlText.FindAllString(string(o.data), 16)...) {
		if browserURLs[u] {
			continue
		}
		res.addExternal(ExternalRef{Kind: "embedded_url", Severity: "medium", Location: loc, Target: u, Detail: "URL inside the embedded object"})
	}
}
