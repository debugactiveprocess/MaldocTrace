package extractor

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Diagnostic is a non-fatal observation produced during extraction or later
// analysis. Severity is one of "info", "warning", "error".
type Diagnostic struct {
	Severity string `json:"severity"`
	Stage    string `json:"stage"`
	Message  string `json:"message"`
}

// Module is a single extracted VBA module.
type Module struct {
	Name       string     `json:"name"`
	StreamName string     `json:"stream_name,omitempty"`
	FileName   string     `json:"file_name"`
	Type       ModuleType `json:"-"`
	TypeName   string     `json:"type"`
	Codepage   uint16     `json:"codepage"`
	TextOffset uint32     `json:"text_offset,omitempty"`
	CodeRaw    []byte     `json:"-"`
	Code       string     `json:"code"`
	// PCode is the compiled performance cache that precedes the compressed
	// source in the module stream (empty when the module was never compiled).
	PCode      []byte `json:"-"`
	SourceFile string `json:"source_file,omitempty"`
	// Project is the VBA project the module belongs to (its identifier
	// table is needed to read the p-code).
	Project *Project `json:"-"`
	// Hidden is set when the module is in the dir stream (so Office loads
	// and runs it) but not listed in the PROJECT stream, which hides it
	// from the VBA editor (the EvilClippy technique).
	Hidden bool `json:"hidden,omitempty"`
}

// Project is a VBA project found in a container.
type Project struct {
	Name       string `json:"name"`
	DirStream  string `json:"dir_stream"`
	SourceFile string `json:"source_file,omitempty"`
	Codepage   uint16 `json:"codepage"`
	SysKind    uint32 `json:"sys_kind"`
	LCID       uint32 `json:"lcid"`
	// VBAProject is the raw _VBA_PROJECT stream (version and identifier
	// table of the compiled p-code); nil when it is missing.
	VBAProject []byte `json:"-"`
}

// Result is the outcome of extraction. Modules and Projects are populated even
// when a later pipeline stage fails, so earlier evidence is never lost.
type Result struct {
	Forms     []FormControl `json:"forms,omitempty"`
	Format    Format        `json:"format"`
	Encrypted bool          `json:"encrypted"`
	// Decryption describes the encryption scheme and whether a candidate
	// password opened it (nil when the document is not encrypted).
	Decryption  *Decryption  `json:"decryption,omitempty"`
	Projects    []*Project   `json:"projects,omitempty"`
	Modules     []*Module    `json:"modules,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	LimitsHit   []string     `json:"limits_hit,omitempty"`
	// DocumentText is the main-story body text of a Word document (paragraphs
	// end with "\r"); empty when the input is not a Word document.
	DocumentText string `json:"-"`
	// External lists references to content outside the file (template
	// injection, linked OLE objects, DDE fields) found by static inspection.
	External []ExternalRef `json:"external,omitempty"`
	// Sheets holds Excel worksheets and macro sheets with their cells.
	Sheets []*Sheet `json:"sheets,omitempty"`
	// Names are workbook defined names (Auto_Open and friends).
	Names []DefinedName `json:"names,omitempty"`
	// Properties are document properties and document variables.
	Properties []DocProperty `json:"properties,omitempty"`
	// Checks names the structures that were examined, so an empty result
	// can say what was looked at.
	Checks []string `json:"checks,omitempty"`
	// Embedded lists files carried by OLE objects and embedded documents.
	Embedded []EmbeddedFile `json:"-"`
	// StorageTimes are the timestamps of the top-level CFB container.
	StorageTimes []StorageTime `json:"storage_times,omitempty"`
}

// HasXLM reports whether an Excel 4.0 macro sheet with formulas was found.
func (r *Result) HasXLM() bool {
	for _, s := range r.Sheets {
		if s.Kind == "macrosheet" {
			for _, c := range s.Cells {
				if c.Formula != "" {
					return true
				}
			}
		}
	}
	return false
}

// Unreadable reports whether encryption hid content that could not be
// decrypted (so absence of macros proves nothing).
func (r *Result) Unreadable() bool {
	return r.Encrypted && (r.Decryption == nil || !r.Decryption.Decrypted)
}

// HasModules reports whether any module source was extracted.
func (r *Result) HasModules() bool { return len(r.Modules) > 0 }

func (r *Result) addCheck(c string) {
	for _, x := range r.Checks {
		if x == c {
			return
		}
	}
	r.Checks = append(r.Checks, c)
}

func (r *Result) addDiag(sev, stage, msg string) {
	r.Diagnostics = append(r.Diagnostics, Diagnostic{Severity: sev, Stage: stage, Message: msg})
}

// Extract runs the full extraction pipeline over a single input. ctx is used
// for cancellation; lim bounds resource usage. It returns a Result even when a
// step fails, so earlier evidence is preserved.
func Extract(ctx context.Context, data []byte, lim *Limits) (*Result, error) {
	l := DefaultLimits()
	if lim != nil {
		l = *lim
	}
	res := &Result{Format: Detect(data)}
	if int64(len(data)) > l.MaxInputSize {
		res.addDiag("error", "extract", "input exceeds MaxInputSize")
		res.LimitsHit = append(res.LimitsHit, "MaxInputSize")
		return res, Wrap("extract", ErrLimitExceeded)
	}

	switch res.Format {
	case FormatCFB:
		if err := extractFromCFB(ctx, data, "", &l, res); err != nil {
			return res, err
		}
	case FormatOOXML:
		if err := extractOOXML(ctx, data, &l, res); err != nil {
			return res, err
		}
	case FormatRTF:
		scanRTF(data, res)
	case FormatWordXML:
		return res, extractWordXML(ctx, data, &l, res)
	case FormatFlatOPC:
		return res, extractFlatOPC(ctx, data, &l, res)
	case FormatMHT:
		return res, extractMHT(ctx, data, &l, res)
	case FormatSYLK:
		return res, extractSYLK(data, &l, res)
	case FormatIQY:
		return res, extractIQY(data, res)
	case FormatCSV:
		return res, extractDDECSV(data, res)
	case FormatVBA:
		code := NormalizeNewlines(string(data))
		res.Modules = append(res.Modules, &Module{
			Name:     "Module1",
			FileName: "Module1.bas",
			Type:     ModuleTypeProcedural,
			TypeName: "procedural",
			Codepage: 65001,
			Code:     code,
			CodeRaw:  data,
		})
	default:
		res.addDiag("info", "extract", "unrecognised input format; no VBA extracted")
	}
	return res, nil
}

// extractOOXML extracts body text, static findings and nested VBA projects
// from an OOXML (ZIP) package.
func extractOOXML(ctx context.Context, data []byte, l *Limits, res *Result) error {
	if text, err := ooxmlDocumentText(data, l); err != nil {
		res.addDiag("info", "doctext", "document text not extracted: "+err.Error())
	} else if text != "" {
		res.DocumentText = text
	}
	scanOOXML(data, l, res)
	res.addCheck("VBA projects (vbaProject.bin) and forms")
	files, diags, err := openZip(data, l)
	res.Diagnostics = append(res.Diagnostics, diags...)
	if err != nil {
		return err
	}
	for _, nf := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := extractFromCFB(ctx, nf.data, nf.name, l, res); err != nil {
			res.addDiag("error", "extract", fmt.Sprintf("nested OLE %s: %v", nf.name, err))
		}
	}
	return nil
}

// extractEncryptedPackage handles an OOXML document wrapped in a CFB
// container (EncryptionInfo + EncryptedPackage): it tries the candidate
// passwords and, on success, analyses the decrypted package.
func extractEncryptedPackage(ctx context.Context, cfb *cfbReader, lim *Limits, res *Result) error {
	res.Encrypted = true
	info, err1 := cfb.readStream("EncryptionInfo")
	pkg, err2 := cfb.readStream("EncryptedPackage")
	if err1 != nil || err2 != nil {
		res.Decryption = &Decryption{Scheme: "ECMA-376", Note: "EncryptionInfo or EncryptedPackage stream unreadable"}
		res.addDiag("warning", "decrypt", "container is encrypted; "+res.Decryption.Note)
		return Wrap("extract", ErrEncrypted)
	}
	plain, dec := openEncryptedPackage(info, pkg, candidatePasswords(lim))
	res.Decryption = dec
	if !dec.Decrypted {
		res.addDiag("warning", "decrypt", fmt.Sprintf("container is encrypted (%s): %s", dec.Scheme, dec.Note))
		return Wrap("extract", ErrEncrypted)
	}
	res.addDiag("info", "decrypt", fmt.Sprintf("decrypted %s with %s", dec.Scheme, describePassword(dec.Password)))
	if Detect(plain) != FormatOOXML {
		res.addDiag("warning", "decrypt", "decrypted package is not a ZIP archive")
		return nil
	}
	res.Format = FormatOOXML
	return extractOOXML(ctx, plain, lim, res)
}

func describePassword(p string) string {
	switch p {
	case "":
		return "an empty password"
	case "VelvetSweatshop":
		return `Excel's default password "VelvetSweatshop"`
	}
	return fmt.Sprintf("password %q", p)
}

// extractFromCFB parses a CFB container and extracts any VBA projects it
// contains. sourceFile names the nested container (empty for the top level).
func extractFromCFB(ctx context.Context, data []byte, sourceFile string, lim *Limits, res *Result) error {
	cfb, err := parseCFB(data, lim)
	if err != nil {
		return err
	}
	if sourceFile == "" && cfb.find("EncryptionInfo") != nil && cfb.find("EncryptedPackage") != nil {
		return extractEncryptedPackage(ctx, cfb, lim, res)
	}
	if cfb.find("EncryptionInfo") != nil || cfb.find("EncryptedSummary") != nil {
		res.Encrypted = true
		res.addDiag("info", "extract", "container is encrypted (EncryptionInfo stream present)")
		return Wrap("extract", ErrEncrypted)
	}
	if sourceFile == "" && cfb.find("WordDocument") != nil {
		if text, err := wordBinaryText(cfb); err != nil {
			res.addDiag("info", "doctext", "document text not extracted: "+err.Error())
		} else {
			res.DocumentText = text
		}
	}
	if sourceFile == "" {
		res.StorageTimes = storageTimes(cfb)
		readOLEProperties(cfb, res)
		if cfb.find("WordDocument") != nil {
			readWordVariables(cfb, res)
		}
		if cfb.find("WordDocument") != nil {
			scanWordBinary(cfb, res)
		}
		n := scanOLEStorages(cfb, res)
		res.addCheck("OLE object storages: ObjectPool, MBD (" + strconv.Itoa(n) + " object(s))")
		if cfb.find("PowerPoint Document") != nil {
			scanPowerPoint(ctx, cfb, lim, res)
		}
		for _, name := range []string{"Workbook", "Book"} {
			if cfb.find(name) != nil {
				extractBIFF(cfb, name, lim, res)
				break
			}
		}
	}
	if sourceFile == "" {
		res.addCheck("OLE document properties")
		res.addCheck("VBA projects and forms")
	}
	storages := cfb.storageByLeafName("VBA")
	extractForms(cfb, sourceFile, res)
	if len(storages) == 0 {
		if dir := cfb.find("VBA/dir"); dir != nil {
			storages = append(storages, &cfbEntry{name: "VBA", objType: 1, path: "VBA"})
		} else if dir := cfb.find("dir"); dir != nil {
			storages = append(storages, &cfbEntry{name: "VBA", objType: 1, path: ""})
		}
	}
	if len(storages) == 0 {
		res.addDiag("info", "extract", "no VBA storage found in container")
		return nil
	}
	for _, s := range storages {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		vbaRoot := parentPath(s.path)
		extractVBAProject(ctx, cfb, vbaRoot, sourceFile, lim, res)
	}
	return nil
}

// projectStreamModules returns the lower-cased module names declared in a
// PROJECT stream ([MS-OVBA] 2.3.1: Module=, Document=Name/&H..., Class=,
// BaseClass=).
func projectStreamModules(text string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
		if strings.HasPrefix(line, "[") {
			break // [Host Extender Info] and [Workspace] follow the properties
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "module", "document", "class", "baseclass":
			if i := strings.Index(val, "/&H"); i >= 0 {
				val = val[:i]
			}
			if v := strings.ToLower(strings.TrimSpace(val)); v != "" {
				out[v] = true
			}
		}
	}
	return out
}

// parentPath returns the parent directory path of a storage path ("" for a
// top-level storage), with a trailing slash when non-empty.
func parentPath(p string) string {
	if p == "" || !strings.Contains(p, "/") {
		return ""
	}
	return p[:strings.LastIndex(p, "/")+1]
}

// extractVBAProject extracts one VBA project rooted at vbaRoot.
func extractVBAProject(ctx context.Context, cfb *cfbReader, vbaRoot, sourceFile string, lim *Limits, res *Result) {
	dirPath := vbaRoot + "VBA/dir"
	dirCompressed, err := cfb.readStream(dirPath)
	if err != nil {
		res.addDiag("warning", "extract", fmt.Sprintf("cannot read dir stream %q: %v", dirPath, err))
		return
	}
	dirData, err := decompressOVBA(dirCompressed, lim.MaxDecompressed)
	if err != nil {
		res.addDiag("warning", "extract", fmt.Sprintf("cannot decompress dir stream %q: %v", dirPath, err))
		return
	}
	proj, err := parseDir(dirData)
	if err != nil {
		res.addDiag("warning", "extract", fmt.Sprintf("cannot parse dir stream %q: %v", dirPath, err))
		return
	}
	p := &Project{
		Name:       proj.name,
		DirStream:  dirPath,
		SourceFile: sourceFile,
		Codepage:   proj.codepage,
		SysKind:    proj.sysKind,
		LCID:       proj.lcid,
	}
	if b, err := cfb.readStream(vbaRoot + "VBA/_VBA_PROJECT"); err == nil {
		p.VBAProject = b
	}
	res.Projects = append(res.Projects, p)
	// The PROJECT stream lists the modules the VBA editor shows; nil when
	// the stream is missing (then nothing can be called hidden).
	var listed map[string]bool
	if b, err := cfb.readStream(vbaRoot + "PROJECT"); err == nil {
		listed = projectStreamModules(decodeCodepage(proj.codepage, b))
	}

	for i := range proj.modules {
		if ctx.Err() != nil {
			return
		}
		rm := &proj.modules[i]
		codeRaw, code, pcode, ok := readModuleSource(cfb, vbaRoot, rm, proj.codepage, lim, res)
		if !ok {
			continue
		}
		m := &Module{
			Name:       firstNonEmpty(rm.nameUni, rm.name, "Module"),
			StreamName: firstNonEmpty(rm.streamNameUni, rm.streamName),
			Type:       rm.typ,
			TypeName:   moduleTypeName(rm.typ),
			Codepage:   proj.codepage,
			TextOffset: rm.textOffset,
			CodeRaw:    codeRaw,
			Code:       code,
			PCode:      pcode,
			SourceFile: sourceFile,
			Project:    p,
		}
		m.FileName = m.Name + moduleExt(rm.typ)
		if listed != nil && !listed[strings.ToLower(m.Name)] && !listed[strings.ToLower(m.StreamName)] {
			m.Hidden = true
		}
		res.Modules = append(res.Modules, m)
	}
}

// readModuleSource locates and decompresses a module source stream.
func readModuleSource(cfb *cfbReader, vbaRoot string, rm *rawModule, cp uint16, lim *Limits, res *Result) ([]byte, string, []byte, bool) {
	names := []string{rm.streamNameUni, rm.streamName, rm.nameUni, rm.name}
	var streamBytes []byte
	for _, n := range names {
		if n == "" || n == "None" {
			continue
		}
		if b, err := cfb.readStream(vbaRoot + "VBA/" + n); err == nil {
			streamBytes = b
			break
		}
	}
	if streamBytes == nil {
		leaf := firstNonEmpty(rm.streamNameUni, rm.streamName, rm.nameUni, rm.name)
		for _, path := range cfb.listStreams() {
			if strings.Contains(path, "VBA/") && strings.EqualFold(leafName(path), leaf) {
				if b, err := cfb.readStream(path); err == nil {
					streamBytes = b
					break
				}
			}
		}
	}
	if streamBytes == nil {
		res.addDiag("warning", "extract", fmt.Sprintf("module %q source stream not found", rm.name))
		return nil, "", nil, false
	}
	off := int(rm.textOffset)
	if off < 0 || off > len(streamBytes) {
		off = 0
	}
	codeRaw, err := decompressOVBA(streamBytes[off:], lim.MaxDecompressed)
	if err != nil {
		if off > 0 {
			// The source was destroyed (a VBA stomping technique) but the
			// compiled p-code before it is intact: keep the module so the
			// code can be rebuilt from the p-code.
			res.addDiag("warning", "extract", fmt.Sprintf("module %q source is unreadable (%v); only its p-code is available", rm.name, err))
			return nil, "", streamBytes[:off], true
		}
		res.addDiag("warning", "extract", fmt.Sprintf("module %q decompression failed: %v", rm.name, err))
		return nil, "", nil, false
	}
	if int64(len(codeRaw)) > lim.MaxModuleSize {
		res.addDiag("warning", "extract", fmt.Sprintf("module %q exceeds MaxModuleSize", rm.name))
		res.LimitsHit = append(res.LimitsHit, "MaxModuleSize")
		return nil, "", nil, false
	}
	return codeRaw, NormalizeNewlines(decodeCodepage(cp, codeRaw)), streamBytes[:off], true
}

// NormalizeNewlines turns bare CR and bare LF line breaks into CRLF. The VBA
// editor writes CRLF, but generators (and old macro viruses) store modules
// with CR alone, which line-based checks would otherwise read as a single
// line. Line numbers are unchanged: each break stays one break.
func NormalizeNewlines(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/32)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\r' && i+1 < len(s) && s[i+1] == '\n':
			b.WriteString("\r\n")
			i++
		case c == '\r' || c == '\n':
			b.WriteString("\r\n")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func moduleTypeName(t ModuleType) string {
	if t == ModuleTypeDocumentClassDesigner {
		return "document/class/designer"
	}
	return "procedural"
}

func moduleExt(t ModuleType) string {
	if t == ModuleTypeDocumentClassDesigner {
		return ".cls"
	}
	return ".bas"
}
