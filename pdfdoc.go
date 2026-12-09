package maldoctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/payload"
	"github.com/debugactiveprocess/MaldocTrace/pdf"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

// A page-sized link in a PDF with at most a few links is a lure.
const (
	pdfLureCoverage = 0.25
	pdfLureMaxLinks = 4
)

// pdfExploitAPIs are Acrobat JavaScript calls with public exploits, and
// the calls a malicious script uses to reach the next stage.
var pdfExploitAPIs = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\butil\.printf\s*\(`), "util.printf (CVE-2008-2992)"},
	{regexp.MustCompile(`(?i)\bCollab\.collectEmailInfo\b`), "Collab.collectEmailInfo (CVE-2007-5659)"},
	{regexp.MustCompile(`(?i)\bCollab\.getIcon\b`), "Collab.getIcon (CVE-2009-0927)"},
	{regexp.MustCompile(`(?i)\bmedia\.newPlayer\b`), "media.newPlayer (CVE-2009-4324)"},
	{regexp.MustCompile(`(?i)\bspell\.customDictionaryOpen\b`), "spell.customDictionaryOpen (CVE-2009-1493)"},
	{regexp.MustCompile(`(?i)\bgetAnnots\s*\(\s*-`), "getAnnots with a negative page (CVE-2009-1492)"},
	{regexp.MustCompile(`(?i)\bprintSeps\s*\(`), "printSeps (CVE-2010-4091)"},
}

var pdfStageAPIs = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\bexportDataObject\s*\(`), "exportDataObject (saves or opens an attached file)"},
	{regexp.MustCompile(`(?i)\bapp\.launchURL\s*\(|\bthis\.getURL\s*\(`), "launchURL/getURL (opens a web page)"},
	{regexp.MustCompile(`(?i)\bsubmitForm\s*\(`), "submitForm (sends form data)"},
	{regexp.MustCompile(`(?i)\bapp\.openDoc\s*\(`), "app.openDoc"},
	{regexp.MustCompile(`(?i)\bimportDataObject\s*\(`), "importDataObject"},
}

var (
	pdfObfuscation = regexp.MustCompile(`(?i)\beval\s*\(|\bunescape\s*\(|String\.fromCharCode|\bstringFromStream\b|\[\s*"\w*"\s*\+|\(\s*\{\s*\}\s*\+\s*\[\s*\]\s*\)`)
	reUnicodeEsc   = regexp.MustCompile(`(?i)(?:%u[0-9a-f]{4}){8,}`)
	reUnescapeLit  = regexp.MustCompile(`(?i)unescape\s*\(\s*["']((?:%u[0-9a-f]{4}|%[0-9a-f]{2}|[^"'%]){8,})["']\s*\)`)
	reFromCharCode = regexp.MustCompile(`String\.fromCharCode\s*\(\s*((?:\d{1,5}\s*,\s*){7,}\d{1,5})\s*\)`)
	reHTMLScript   = regexp.MustCompile(`(?i)<script\b|<html\b|<iframe\b|window\.location`)
)

// analyzePDF reports a PDF: its automatic actions, its JavaScript (with
// the obfuscation removed where it can be done statically), its /Launch
// commands, its links and its attachments, analysed recursively.
func analyzePDF(ctx context.Context, r *report.Report, data []byte, opts Options) {
	r.Format = "PDF document"
	r.Macros = "absent"
	r.Checks = append(r.Checks, "PDF objects, actions, JavaScript and attachments")
	doc, err := pdf.Parse(data)
	if err != nil {
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "PDF not parsed: " + err.Error()})
		return
	}
	c := doc.Extract()
	markers := payload.DescribePDF(data[strings.Index(string(data[:min(len(data), 1024)]), "%PDF-"):])
	info := &report.PDFDocument{Version: doc.Version, Objects: len(doc.Objects), ObjectStreams: doc.ObjStms, Pages: c.Pages,
		Markers: markers.Markers, Triggers: c.Triggers, Scripts: len(c.Scripts), Launches: len(c.Launches), Links: len(c.Links),
		EmbeddedFiles: len(c.Files), Info: c.Info}
	if len(info.Markers) == 0 {
		info.Markers = nil
	}
	if len(info.Info) == 0 {
		info.Info = nil
	}
	r.PDF = info
	src := report.Source{Module: "pdf"}
	for _, n := range doc.Notes {
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "info", Stage: "extract", Message: "PDF: " + n})
	}
	if e := doc.Encryption; e != nil {
		info.Encryption = &report.PDFEncryption{Filter: e.Filter, Version: e.V, Revision: e.R, KeyBits: e.KeyBits, Method: e.Method, Decrypted: e.Decrypted, Note: e.Note}
		if !e.Decrypted {
			r.Status = "partial"
			r.Encrypted = true
			addFinding(r, report.StaticFinding{Kind: "pdf_encrypted", Severity: "low", Location: "pdf",
				Detail: "the PDF is encrypted (" + e.Note + "); its scripts and actions are not visible"})
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "PDF encrypted: " + e.Note})
		}
	}
	if reHTMLScript.Match(data[:min(len(data), 64<<10)]) {
		addFinding(r, report.StaticFinding{Kind: "pdf_html_polyglot", Severity: "medium", Location: "pdf",
			Detail: "the file is also HTML (script or iframe tags between the PDF objects): a browser given it as a web page runs the HTML"})
	}
	for _, t := range c.Triggers {
		if strings.HasSuffix(t, ": URI") {
			addFinding(r, report.StaticFinding{Kind: "pdf_auto_action", Severity: "medium", Location: "pdf", Target: t,
				Detail: "the PDF opens a link without a click"})
		}
	}

	// JavaScript.
	for _, s := range c.Scripts {
		analyzePDFScript(r, s, src)
	}

	// /Launch: the command the viewer starts (after a warning dialog).
	for _, l := range c.Launches {
		cmd := l.File
		if strings.ContainsAny(cmd, " \t") {
			cmd = `"` + cmd + `"`
		}
		if p := strings.TrimSpace(l.Params); p != "" {
			cmd += " " + p
		}
		module := fmt.Sprintf("pdf object %d", l.Object)
		r.Events = append(r.Events, report.Event{ID: len(r.Events) + 1, Type: "pdf_launch", Receiver: "PDF", Method: "Launch",
			Module: module, Raw: []string{cmd}, Resolved: []string{cmd},
			Extra: map[string]string{"trigger": l.Trigger, "file": l.File, "params": l.Params, "dir": l.Dir, "operation": l.Op}})
		addFinding(r, report.StaticFinding{Kind: "pdf_launch", Severity: "high", Location: module, Target: cmd,
			Detail: "a /Launch action starts " + l.File + " (" + l.Trigger + "); the viewer shows a warning before running it"})
	}

	// A link annotation over most of a page with few links in the file:
	// the page is a picture of a document and a click anywhere opens the
	// phishing site.
	if len(c.Links) <= pdfLureMaxLinks {
		for _, l := range c.Links {
			if l.Kind != "URI" {
				continue
			}
			detail := ""
			switch {
			case l.Coverage >= pdfLureCoverage:
				detail = fmt.Sprintf("a link covers %.0f%% of the page: a click anywhere on the document opens it", 100*l.Coverage)
			case l.ImagePage:
				detail = "the page is an image with no text and a link over it: a picture of a document with a button to click"
			default:
				continue
			}
			addFinding(r, report.StaticFinding{Kind: "pdf_link_lure", Severity: "medium", Location: fmt.Sprintf("pdf object %d", l.Object), Target: l.Target, Detail: detail})
			break
		}
	}

	// A link that downloads a payload: a file type Windows runs or
	// unpacks, or a server addressed by IP.
	for _, l := range c.Links {
		if l.Kind != "URI" {
			continue
		}
		if why := payloadLink(l.Target); why != "" {
			addFinding(r, report.StaticFinding{Kind: "pdf_payload_link", Severity: "medium", Location: fmt.Sprintf("pdf object %d", l.Object), Target: l.Target,
				Detail: "a link " + why})
			break
		}
	}

	// Links and form submissions.
	for _, l := range c.Links {
		scanEvidence(r, l.Target, "static", "pdf", src)
		switch l.Kind {
		case "SubmitForm", "ImportData", "GoToR", "GoToE":
			if strings.Contains(l.Target, "://") || strings.HasPrefix(l.Target, `\\`) {
				addFinding(r, report.StaticFinding{Kind: "pdf_remote_action", Severity: "medium", Location: fmt.Sprintf("pdf object %d", l.Object),
					Target: l.Target, Detail: "/" + l.Kind + " action to a remote location (" + l.Trigger + ")"})
			}
		}
	}
	for _, v := range c.Info {
		scanEvidence(r, v, "static", "pdf", src)
	}

	// Attachments: analysed like any embedded file.
	var files []childFile
	for _, f := range c.Files {
		if len(f.Data) == 0 {
			continue
		}
		name := f.Name
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		files = append(files, childFile{source: "pdf_attachment", name: name, location: fmt.Sprintf("pdf object %d (%s)", f.Object, name), data: f.Data})
	}
	if len(files) > 0 {
		addFinding(r, report.StaticFinding{Kind: "pdf_embedded_file", Severity: "medium", Location: "pdf",
			Detail: fmt.Sprintf("%d file(s) are attached to the PDF; a script or a link can save and open them", len(files))})
		processChildren(ctx, r, files, opts)
	}
}

// analyzePDFScript records one script as a payload and reports what it
// does: exploit APIs, heap spraying, the calls that reach the next stage,
// and the strings it hides with unescape or String.fromCharCode.
func analyzePDFScript(r *report.Report, s pdf.Script, src report.Source) {
	code := s.Code
	sum := sha256.Sum256([]byte(code))
	id := fmt.Sprintf("payload-%d", len(r.DecodedPayloads)+1)
	module := "pdf javascript"
	if s.Object >= 0 {
		module = "pdf object " + strconv.Itoa(s.Object)
	}
	r.DecodedPayloads = append(r.DecodedPayloads, report.DecodedPayload{ID: id, Kind: "PDF " + s.Lang + " (" + s.Trigger + ")",
		Category: "script", Language: s.Lang, Content: code, Raw: []byte(code), DerivedFrom: module,
		Encoding: []string{}, Facts: []string{"trigger: " + s.Trigger, "stored as " + s.Source}, Depth: 1, Status: "recovered",
		Size: len(code), SHA256: hex.EncodeToString(sum[:])})
	src.Module = module
	scanEvidenceOpts(r, code, "decoded_payload", id, src, true)
	detectObfuscatorIO(r, module, code)

	var evidence []string
	exploit := false
	for _, a := range pdfExploitAPIs {
		if a.re.MatchString(code) {
			evidence = append(evidence, a.what)
			exploit = true
		}
	}
	for _, a := range pdfStageAPIs {
		if a.re.MatchString(code) {
			evidence = append(evidence, a.what)
		}
	}
	obf := pdfObfuscation.MatchString(code)
	if obf {
		evidence = append(evidence, "obfuscation (eval, unescape, String.fromCharCode or computed property names)")
	}

	// Strings decoded statically.
	decoded := 0
	addDecoded := func(text, method string) {
		if len(strings.TrimSpace(text)) < 8 || decoded >= 32 {
			return
		}
		decoded++
		h := sha256.Sum256([]byte(text))
		pid := fmt.Sprintf("payload-%d", len(r.DecodedPayloads)+1)
		r.DecodedPayloads = append(r.DecodedPayloads, report.DecodedPayload{ID: pid, Kind: "string decoded from PDF JavaScript",
			Category: "script", Language: "JavaScript", Content: text, Raw: []byte(text), DerivedFrom: id,
			Encoding: []string{method}, Depth: 2, Status: "decoded", Size: len(text), SHA256: hex.EncodeToString(h[:])})
		scanEvidenceOpts(r, text, "decoded_payload", pid, src, true)
	}
	spray := false
	for _, m := range reUnescapeLit.FindAllStringSubmatch(code, 64) {
		text, bin := jsUnescape(m[1])
		if len(bin) >= 32 {
			addShellcode(r, bin, id, module)
			spray = spray || isSprayFill(bin)
			continue
		}
		addDecoded(text, "unescape")
	}
	for _, m := range reUnicodeEsc.FindAllString(code, 16) {
		if _, bin := jsUnescape(m); len(bin) >= 32 && !strings.Contains(code, "unescape(\""+m) {
			addShellcode(r, bin, id, module)
			spray = spray || isSprayFill(bin)
		}
	}
	for _, m := range reFromCharCode.FindAllStringSubmatch(code, 64) {
		var sb strings.Builder
		for _, n := range strings.Split(m[1], ",") {
			v, err := strconv.Atoi(strings.TrimSpace(n))
			if err == nil && v >= 0 && v < 0x110000 {
				sb.WriteRune(rune(v))
			}
		}
		addDecoded(sb.String(), "String.fromCharCode")
	}
	if spray || strings.Contains(strings.ToLower(code), "%u0c0c%u0c0c") || strings.Contains(strings.ToLower(code), "%u9090%u9090") {
		evidence = append(evidence, "heap spray (a NOP-like fill repeated to place shellcode at a guessed address)")
		exploit = true
	}

	auto := strings.Contains(s.Trigger, "open") || strings.Contains(s.Trigger, "/Names") || strings.Contains(s.Trigger, "page")
	sev := "medium"
	switch {
	case exploit:
		sev = "high"
	case auto && (obf || len(evidence) > 0):
		sev = "high"
	}
	kind := "pdf_javascript"
	if exploit {
		kind = "pdf_js_exploit"
	}
	detail := "JavaScript runs on " + s.Trigger
	if len(evidence) > 0 {
		detail += "; it uses " + strings.Join(evidence, ", ")
	}
	addFinding(r, report.StaticFinding{Kind: kind, Severity: sev, Location: module, Target: id, Detail: detail, Evidence: evidence})
}

// jsUnescape decodes a JavaScript unescape() argument: %uXXXX gives two
// little-endian bytes (how shellcode is written), %XX one byte. text is
// the string as JavaScript sees it.
func jsUnescape(s string) (string, []byte) {
	var text strings.Builder
	var bin []byte
	wide := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+5 < len(s)+0 && (s[i+1] == 'u' || s[i+1] == 'U') && i+6 <= len(s) {
			if v, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				text.WriteRune(rune(v))
				bin = append(bin, byte(v), byte(v>>8))
				wide = true
				i += 5
				continue
			}
		}
		if c == '%' && i+3 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				text.WriteByte(byte(v))
				bin = append(bin, byte(v))
				i += 2
				continue
			}
		}
		text.WriteByte(c)
		bin = append(bin, c)
	}
	if !wide {
		bin = nil // plain text, not machine code
	}
	return text.String(), bin
}

// isSprayFill reports a buffer that is one or two bytes repeated (0x0c0c,
// 0x9090): the fill of a heap spray.
func isSprayFill(b []byte) bool {
	if len(b) < 32 {
		return false
	}
	for i := 2; i < len(b); i++ {
		if b[i] != b[i-2] {
			return false
		}
	}
	return true
}

func addShellcode(r *report.Report, bin []byte, from, module string) {
	if len(r.Artifacts) >= 64 || isSprayFill(bin) {
		return
	}
	sum := sha256.Sum256(bin)
	h := hex.EncodeToString(sum[:])
	for _, a := range r.Artifacts {
		if a.SHA256 == h {
			return
		}
	}
	typ, facts := payload.DescribeBinary(bin)
	if typ == "" {
		typ = "shellcode (from unescape %u sequences)"
	}
	r.Artifacts = append(r.Artifacts, report.Artifact{Name: "shellcode.bin", Path: module + " (" + from + ")", SHA256: h, Size: len(bin),
		Discovery: "decoded", FileType: typ, Facts: facts, Raw: bin})
}

var (
	rePayloadExt = regexp.MustCompile(`(?i)\.(zip|rar|7z|gz|tgz|iso|img|vhdx?|exe|scr|msi|msix|appx|dll|cpl|lnk|js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1|jar|apk)(?:$|[?#])`)
	reIPHost     = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[[0-9a-f:]+\])(?::\d+)?(?:/|$)`)
)

// payloadLink says why a link target looks like a payload download, or "".
func payloadLink(u string) string {
	u = strings.TrimSpace(u)
	path := u
	if i := strings.Index(path, "://"); i >= 0 {
		if j := strings.IndexByte(path[i+3:], '/'); j >= 0 {
			path = path[i+3+j:]
		} else {
			path = ""
		}
	}
	if m := rePayloadExt.FindStringSubmatch(path); m != nil {
		return "downloads a ." + strings.ToLower(m[1]) + " file"
	}
	if reIPHost.MatchString(u) {
		return "points to a server by its IP address"
	}
	return ""
}
