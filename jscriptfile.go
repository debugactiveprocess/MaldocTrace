package maldoctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/emulation"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/indicators"
	"github.com/debugactiveprocess/MaldocTrace/jscript"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Script languages of a Windows Script Host or mshta script.
const (
	langJScript  = "jscript"
	langVBScript = "vbscript"
)

// scriptBlock is one piece of script source and the engine that runs it.
type scriptBlock struct {
	lang string
	code string
}

// scriptRun is the script code of one file: a .js file is one JScript
// block; an HTML application (.hta) or a Windows Script File (.wsf) has a
// block per <script> element, possibly in both languages.
type scriptRun struct {
	// format is the report format: "jscript", "hta", "wsf", "html", or
	// empty to keep the format the file already has.
	format string
	blocks []scriptBlock
	// dom gives the scripts a window and a document (mshta).
	dom bool
	// decoded is the source recovered from Script Encoder text.
	decoded     string
	decodedLang string
}

func (s *scriptRun) hasJScript() bool {
	for _, b := range s.blocks {
		if b.lang == langJScript && strings.TrimSpace(b.code) != "" {
			return true
		}
	}
	return false
}

// vbscript returns the VBScript blocks as one module.
func (s *scriptRun) vbscript() string {
	var parts []string
	for _, b := range s.blocks {
		if b.lang == langVBScript && strings.TrimSpace(b.code) != "" {
			parts = append(parts, b.code)
		}
	}
	return strings.Join(parts, "\n")
}

// jscriptFirst reports whether the first block is JScript: the blocks of
// each language run together, in the order the languages first appear.
func (s *scriptRun) jscriptFirst() bool {
	for _, b := range s.blocks {
		if strings.TrimSpace(b.code) != "" {
			return b.lang == langJScript
		}
	}
	return true
}

var (
	reScriptBlock = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)(?:</script\s*>|\z)`)
	reScriptLang  = regexp.MustCompile(`(?i)\b(?:language|type)\s*=\s*["']?\s*([^"'\s>]+)`)
	reBodyOnload  = regexp.MustCompile(`(?is)<body\b[^>]*?\bonload\s*=\s*(?:"([^"]*)"|'([^']*)')`)

	reJSVar      = regexp.MustCompile(`\bvar\s+[A-Za-z_$][\w$]*\s*[=;,]`)
	reJSFunction = regexp.MustCompile(`\bfunction\b\s*[\w$]*\s*\([^)]*\)\s*\{`)
	reJSActiveX  = regexp.MustCompile(`\bnew\s+ActiveXObject\s*\(`)
	reJSTry      = regexp.MustCompile(`\btry\s*\{|\}\s*catch\s*\(`)
	reJSEval     = regexp.MustCompile(`\beval\s*\(|===|!==|\bWScript\.CreateObject\s*\(`)
	reVBLine     = regexp.MustCompile(`(?mi)^[ \t]*(?:end[ \t]+(?:sub|function|if|with)|dim[ \t]+\w|next\b|wend\b|loop\b|on[ \t]+error[ \t]|(?:public[ \t]+|private[ \t]+)?sub[ \t]+\w|set[ \t]+\w+[ \t]*=)|\bthen[ \t]*\r?$`)
)

// looksLikeJScript recognises JScript source in a text file whose name
// does not say what it is.
func looksLikeJScript(text string) bool {
	if len(text) > 1<<20 {
		text = text[:1<<20]
	}
	if reVBLine.MatchString(text) {
		return false
	}
	n := 0
	for _, re := range []*regexp.Regexp{reJSVar, reJSFunction, reJSActiveX, reJSTry, reJSEval} {
		if re.MatchString(text) {
			n++
		}
	}
	return n >= 2
}

func fileExt(name string) string {
	low := strings.ToLower(name)
	if i := strings.LastIndexAny(low, `./\`); i >= 0 && low[i] == '.' {
		return low[i:]
	}
	return ""
}

// blockLanguage maps the language or type attribute of a script element to
// an engine; encoded reports the Script Encoder variants.
func blockLanguage(attr string) (lang string, encoded, known bool) {
	low := strings.ToLower(attr)
	encoded = strings.Contains(low, ".encode")
	switch {
	case strings.Contains(low, "vbs"):
		return langVBScript, encoded, true
	case strings.Contains(low, "jscript"), strings.Contains(low, "javascript"), strings.Contains(low, "ecmascript"), low == "js":
		return langJScript, encoded, true
	}
	return "", false, false
}

// parseScriptMarkup extracts the script blocks of an HTML application, a
// Windows Script File or an HTML page.
func parseScriptMarkup(ext, text string) *scriptRun {
	low := strings.ToLower(text)
	run := &scriptRun{format: "html", dom: true}
	switch {
	case ext == ".wsf" || ext == ".wsc" || ext == ".sct" || strings.Contains(low, "<job") || strings.Contains(low, "<scriptlet") || strings.Contains(low, "<package"):
		run.format, run.dom = "wsf", false
	case ext == ".hta" || strings.Contains(low, "<hta:application"):
		run.format = "hta"
	}
	def := ""
	for _, m := range reScriptBlock.FindAllStringSubmatchIndex(text, 256) {
		attrs, body := text[m[2]:m[3]], text[m[4]:m[5]]
		lang, encoded, known := "", false, false
		if a := reScriptLang.FindStringSubmatch(attrs); a != nil {
			if lang, encoded, known = blockLanguage(a[1]); !known {
				continue // another engine (PerlScript, a data block)
			}
			if def == "" {
				def = lang
			}
		}
		if lang == "" {
			if lang = def; lang == "" {
				lang = langJScript
			}
		}
		if encoded || isScriptEncoded(body) {
			if dec, ok := decodeScriptEncoder(body); ok {
				body = dec
				run.decoded += dec + "\n"
				run.decodedLang = lang
			}
		}
		body = stripScriptWrappers(body, lang)
		if strings.TrimSpace(body) == "" {
			continue
		}
		if lang == langJScript {
			// Keep the line numbers of the file in the events.
			body = strings.Repeat("\n", strings.Count(text[:m[4]], "\n")) + body
		}
		run.blocks = append(run.blocks, scriptBlock{lang: lang, code: body})
	}
	if m := reBodyOnload.FindStringSubmatch(text); m != nil && run.dom {
		code := strings.TrimSpace(m[1] + m[2])
		lang := def
		if lang == "" {
			lang = langJScript
		}
		switch l := strings.ToLower(code); {
		case strings.HasPrefix(l, "javascript:"):
			code, lang = code[len("javascript:"):], langJScript
		case strings.HasPrefix(l, "jscript:"):
			code, lang = code[len("jscript:"):], langJScript
		case strings.HasPrefix(l, "vbscript:"):
			code, lang = code[len("vbscript:"):], langVBScript
		}
		if code != "" {
			run.blocks = append(run.blocks, scriptBlock{lang: lang, code: code})
		}
	}
	return run
}

// stripScriptWrappers removes the CDATA section and the HTML comment that
// hide a script from parsers that do not run it.
func stripScriptWrappers(body, lang string) string {
	t := strings.TrimSpace(body)
	if strings.HasPrefix(t, "<![CDATA[") {
		// Blank the markers in place so offsets and lines stay.
		body = strings.Replace(body, "<![CDATA[", "         ", 1)
		if i := strings.LastIndex(body, "]]>"); i >= 0 {
			body = body[:i] + "   " + body[i+3:]
		}
	}
	if lang == langVBScript {
		t = strings.TrimSpace(body)
		t = strings.TrimPrefix(t, "<!--")
		t = strings.TrimSuffix(strings.TrimSpace(t), "-->")
		t = strings.TrimSuffix(strings.TrimSpace(t), "//")
		return t
	}
	return body
}

// isScriptMarkup reports text whose scripts are in <script> elements.
func isScriptMarkup(ext, text string) bool {
	switch ext {
	case ".hta", ".wsf", ".wsc", ".sct", ".htm", ".html":
		return true
	}
	head := text
	if len(head) > 1<<16 {
		head = head[:1<<16]
	}
	low := strings.ToLower(head)
	if !strings.Contains(low, "<script") {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(low, "\xef\xbb\xbf \t\r\n"), "<") || strings.Contains(low, "<hta:application") ||
		strings.Contains(low, "<job") || strings.Contains(low, "<html") || strings.Contains(low, "<package")
}

// usesScriptHost reports script text that reaches for the objects only a
// Windows script host gives it; an ordinary web page does not.
func usesScriptHost(text string) bool {
	low := strings.ToLower(text)
	return strings.Contains(low, "activexobject") || strings.Contains(low, "wscript.") || strings.Contains(low, "getobject(")
}

// detectScriptRun recognises the files the JScript interpreter handles: a
// JScript file, a file with JScript <script> blocks, and Script Encoder
// text in either language. It returns nil for anything else (VBScript and
// VBA source keep the VBA pipeline).
func detectScriptRun(name, text string) *scriptRun {
	ext := fileExt(name)
	if isScriptEncoded(text) {
		dec, ok := decodeScriptEncoder(text)
		if !ok {
			return nil
		}
		lang := langVBScript
		if ext == ".jse" || ext == ".js" || ext != ".vbe" && ext != ".vbs" && looksLikeJScript(dec) {
			lang = langJScript
		}
		run := &scriptRun{blocks: []scriptBlock{{lang: lang, code: dec}}, decoded: dec, decodedLang: lang}
		if lang == langJScript {
			run.format = "jscript"
		}
		return run
	}
	switch ext {
	case ".js", ".jse":
		return &scriptRun{format: "jscript", blocks: []scriptBlock{{lang: langJScript, code: text}}}
	case ".vbs", ".vbe", ".bas", ".cls", ".frm", ".vba", ".vb":
		return nil
	}
	if isScriptMarkup(ext, text) {
		run := parseScriptMarkup(ext, text)
		if !run.hasJScript() {
			return nil
		}
		if run.format == "html" {
			all := ""
			for _, b := range run.blocks {
				all += b.code
			}
			if !usesScriptHost(all) {
				return nil // a web page: its scripts are not run by WSH or mshta
			}
		}
		return run
	}
	if looksLikeJScript(text) {
		return &scriptRun{format: "jscript", blocks: []scriptBlock{{lang: langJScript, code: text}}}
	}
	return nil
}

// scriptOptions are the limits of a script emulation: droppers decode the
// same payload dozens of times in decoy loops before the one call that
// matters (the wall-clock timeout still bounds the run), and their last
// step usually waits on run-time state, so those branches are explored.
func scriptOptions(opts Options) Options {
	if opts.RuntimeLimits.MaxSteps == runtime.DefaultLimits().MaxSteps {
		opts.RuntimeLimits.MaxSteps *= 10
	}
	opts.Speculative = true
	return opts
}

// AnalyzeJScript emulates a Windows Script Host JScript file (.js, .jse),
// or the script blocks of an HTML application (.hta) or Windows Script File
// (.wsf), with the JScript interpreter on the emulation host the VBScript
// emulation uses. Code built at run time and passed to eval or Function is
// followed under the same step budget. Nothing is executed on the host;
// every external action is simulated.
func AnalyzeJScript(ctx context.Context, text, name string, opts Options) *report.Report {
	opts.fill()
	opts = scriptOptions(opts)
	if ctx == nil {
		ctx = context.Background()
	}
	sum := sha256.Sum256([]byte(text))
	r := &report.Report{
		SchemaVersion: report.SchemaVersion,
		ToolVersion:   Version,
		File:          report.FileInfo{Path: name, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(text))},
		Format:        "jscript",
		Status:        "complete",
		Macros:        "absent",
	}
	run := detectScriptRun(name, text)
	if run == nil {
		if ext := fileExt(name); isScriptMarkup(ext, text) {
			run = parseScriptMarkup(ext, text)
		} else {
			run = &scriptRun{format: "jscript", blocks: []scriptBlock{{lang: langJScript, code: text}}}
		}
	}
	if run.format != "" {
		r.Format = run.format
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	runStage(r, "static", func() {
		if run.decoded == "" {
			for _, b := range run.blocks {
				if b.lang == langJScript {
					detectObfuscatorIO(r, "Script", b.code)
				}
			}
		}
		reportScriptDecoding(r, run)
		scriptSimilarity(r, run)
	})
	runStage(r, "emulation", func() { emulateScriptRun(ctx, r, run, name, text, opts) })
	if r.Status != "failed" && (len(r.Diagnostics) > 0 || len(r.LimitsHit) > 0) {
		r.Status = "partial"
	}
	if r.Status != "failed" && ctx.Err() != nil {
		r.Status = "timeout"
	}
	safeFinalize(r)
	return r
}

// reportScriptDecoding reports the source recovered from Script Encoder
// text as a decoded payload and searches it like the file's own text.
func reportScriptDecoding(r *report.Report, run *scriptRun) {
	if run.decoded == "" {
		return
	}
	lang, engine := "VBScript", "VBScript.Encode"
	if run.decodedLang == langJScript {
		lang, engine = "JScript", "JScript.Encode"
	}
	sum := sha256.Sum256([]byte(run.decoded))
	p := report.DecodedPayload{ID: fmt.Sprintf("payload-%d", len(r.DecodedPayloads)+1), Kind: lang + " decoded from Script Encoder text (" + engine + ")",
		Category: "script", Language: lang, Content: run.decoded, Raw: []byte(run.decoded), DerivedFrom: "module:Script",
		Encoding: []string{"Script Encoder"}, Depth: 1, Status: "decoded", Size: len(run.decoded), SHA256: hex.EncodeToString(sum[:])}
	r.DecodedPayloads = append(r.DecodedPayloads, p)
	scanEvidenceOpts(r, run.decoded, "decoded_payload", p.ID, report.Source{Module: "Script"}, true)
	if run.decodedLang == langJScript {
		detectObfuscatorIO(r, "Script", run.decoded)
	} else {
		detectCommentPayload(r, "Script", run.decoded)
	}
}

// emulateScriptRun runs the blocks of a script file on one emulation host:
// the VBScript blocks as a module of the VBA interpreter, the JScript
// blocks with the JScript interpreter.
func emulateScriptRun(ctx context.Context, r *report.Report, run *scriptRun, name, text string, opts Options) {
	res := &extractor.Result{Format: extractor.FormatVBA}
	if vbs := run.vbscript(); vbs != "" {
		res.Modules = []*extractor.Module{{Name: "Script", FileName: name, TypeName: "procedural",
			Code: runtime.SplitVBScriptStatements(vbs), CodeRaw: []byte(vbs)}}
	}
	opts.jscript = run
	if opts.Script == nil {
		// A script file can read its own source back (WScript.ScriptFullName).
		opts.Script = &emulation.ScriptContext{Files: map[string]string{emulation.DefaultScriptPath: text}}
	}
	runEmulation(ctx, res, r, opts)
}

// runJScript runs the JScript blocks on the emulation host, drawing steps
// from the budget the VBA modules use.
func runJScript(ctx context.Context, host *emulation.Host, pool *runtime.StepPool, r *report.Report, run *scriptRun, opts Options) {
	lim := opts.RuntimeLimits
	if lim.MaxCallDepth == runtime.DefaultLimits().MaxCallDepth {
		// JScript loaders recurse more than VBA macros do (decoders written
		// as recursive functions); the nesting limit still bounds the stack.
		lim.MaxCallDepth *= 5
	}
	rt := jscript.New(host, lim)
	rt.SetContext(ctx)
	rt.SetStepPool(pool)
	rt.SetModule("Script")
	rt.Speculative = opts.Speculative
	if run.dom {
		rt.EnableDOM()
	}
	ran := false
	for _, b := range run.blocks {
		if b.lang != langJScript || strings.TrimSpace(b.code) == "" {
			continue
		}
		for _, f := range indicators.ScanValue(b.code) {
			line, col := lineCol(b.code, strings.Index(b.code, f.Evidence))
			r.IOCs = append(r.IOCs, report.IOC{Type: f.Type, Value: f.Value, Discovery: "literal", Occurrences: []report.Occurrence{{Module: "Script", Line: line, Col: col, Evidence: f.Evidence}}})
		}
		if ctx.Err() != nil || rt.Halted() {
			continue
		}
		prog := jscript.Parse(b.code)
		r.Coverage.ParsedProcedures += len(prog.Funcs)
		rt.Run(prog)
		ran = true
	}
	if ran {
		r.Coverage.EmulatedProcedures++
	}
	for _, n := range rt.Notes() {
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "runtime", Module: "Script", Message: n})
	}
	r.LimitsHit = append(r.LimitsHit, rt.LimitsHit()...)
}

// scriptLanguage names the engine that runs a script carried by a document
// or an archive, from the kind of the file; empty when it is not emulated.
func scriptLanguage(kind, name, text string) string {
	ext := fileExt(name)
	if isScriptEncoded(text) {
		if run := detectScriptRun(name, text); run != nil {
			return run.decodedLang
		}
		return ""
	}
	switch kind {
	case "VBScript script":
		return langVBScript
	case "JScript script":
		return langJScript
	case "HTML application (HTA) script", "Windows Script File (WSF) script", "HTML with script":
		if ext == ".js" || ext == ".jse" || ext == ".vbs" || ext == ".vbe" {
			ext = "" // judged by its content
		}
		if run := detectScriptRun("file"+ext, text); run != nil && run.hasJScript() {
			return langJScript
		}
	case "VBScript/JScript script":
		if isVBScriptSource(kind, text) {
			return langVBScript
		}
		if looksLikeJScript(text) {
			return langJScript
		}
	}
	return ""
}

// analyzeScript emulates script text with the engine of its language.
func analyzeScript(ctx context.Context, lang, text, name string, opts Options) *report.Report {
	if lang == langJScript {
		return AnalyzeJScript(ctx, text, name, opts)
	}
	return AnalyzeVBScript(ctx, text, name, opts)
}

// stageLanguage names the engine of a script a previous stage wrote and
// launched: the one forced on the command line (//E:jscript), else by the
// file's extension, else by its content.
func stageLanguage(cr *report.Report, a report.Artifact) string {
	p := strings.ToLower(a.Path)
	base := p[strings.LastIndexAny(p, `\/`)+1:]
	for _, e := range cr.Events {
		switch e.Type {
		case "wscript_shell_run", "wscript_shell_exec", "shell", "shell_execute", "wmi_process_create":
		default:
			continue
		}
		l := strings.ToLower(strings.Join(e.Resolved, " "))
		if base == "" || !strings.Contains(l, base) {
			continue
		}
		switch {
		case strings.Contains(l, "//e:jscript"), strings.Contains(l, "//e:javascript"), strings.Contains(l, "//e:{f414c260-6ac0-11cf-b6d1-00aa00bbbb58}"):
			return langJScript
		case strings.Contains(l, "//e:vbscript"), strings.Contains(l, "//e:vbs"):
			return langVBScript
		}
	}
	text := scriptText(a.Raw)
	switch fileExt(base) {
	case ".js", ".jse":
		return langJScript
	case ".vbs", ".vbe":
		return langVBScript
	}
	if run := detectScriptRun(base, text); run != nil && (run.hasJScript() || run.decodedLang == langJScript) {
		return langJScript
	}
	return langVBScript
}
