// Package maldoctrace is the reusable public API: it runs the full pipeline
// (extraction, parse, static deobfuscation, emulation, IOC extraction) and
// returns a self-contained report. Steps are independent; a failure in a later
// step never discards evidence recovered by an earlier one.
package maldoctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/emulation"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/lnk"
	"github.com/debugactiveprocess/MaldocTrace/pdf"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Version is the tool version reported in output. Release builds set it
// from the git tag: -ldflags "-X maldoctrace.Version=1.2.3".
var Version = "1.1.0"

// Options configures an analysis run.
type Options struct {
	Limits        extractor.Limits
	RuntimeLimits runtime.Limits
	Timeout       time.Duration
	Speculative   bool
	Fixtures      emulation.Fixtures
	// DocumentText supplies the document body when analysing raw VBA text
	// (container inputs use the text extracted from the file).
	DocumentText string
	// PreferPCode analyses every module from the code rebuilt from its
	// compiled p-code instead of its source (stomped modules always are).
	PreferPCode bool
	// Script is the Windows Script Host context of a script stage launched
	// by a previous one: its path, its arguments and the files it can read.
	Script *emulation.ScriptContext
	// depth is the nesting level of an embedded file being analysed.
	depth int
	// afterExtract lets tests alter the extraction result (e.g. wipe module
	// sources to simulate VBA stomping) before the analysis stages.
	afterExtract func(*extractor.Result)
	// jscript is the script code the emulation runs with the JScript
	// interpreter (and, for mixed files, the VBScript beside it).
	jscript *scriptRun
}

func (o *Options) fill() {
	if o.Limits.MaxInputSize == 0 {
		o.Limits = extractor.DefaultLimits()
	}
	if o.RuntimeLimits.MaxSteps == 0 {
		o.RuntimeLimits = runtime.DefaultLimits()
	}
	if o.Timeout == 0 {
		o.Timeout = 120 * time.Second
	}
}

// AnalyzeFromBytes runs the full pipeline over an in-memory input.
func AnalyzeFromBytes(parent context.Context, data []byte, path string, opts Options) *report.Report {
	opts.fill()
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()

	sum := sha256.Sum256(data)
	name := path
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		name = path[i+1:]
	}
	r := &report.Report{
		SchemaVersion: report.SchemaVersion,
		ToolVersion:   Version,
		File:          report.FileInfo{Path: path, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))},
		Status:        "complete",
		Macros:        "absent",
	}
	start := time.Now()

	// File hashes above cover the bytes as given; the analysis reads
	// UTF-16 scripts as UTF-8 text.
	if text, ok := utf16Text(data); ok {
		data = text
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "info", Stage: "extract", Message: "UTF-16 text input decoded to UTF-8 for analysis"})
	}

	if lnk.IsLNK(data) {
		runStage(r, "shortcut", func() { analyzeShortcut(ctx, r, data, opts) })
		return finishReport(ctx, r, start)
	}
	// A PDF, unless it is also a document Office opens (a PDF/MHT
	// polyglot, "MalDoc in PDF", keeps the document analysis).
	if f := extractor.Detect(data); pdf.IsPDF(data) && extractor.DetectContainer(data) == "" && (f == extractor.FormatUnknown || f == extractor.FormatVBA) {
		runStage(r, "pdf", func() { analyzePDF(ctx, r, data, opts) })
		return finishReport(ctx, r, start)
	}

	if kind := extractor.DetectContainer(data); kind != "" {
		r.Format = kind
		runStage(r, kind, func() { analyzeContainer(ctx, kind, data, r, opts) })
		return finishReport(ctx, r, start)
	}

	var res *extractor.Result
	var extractErr error
	if !runStage(r, "extract", func() { res, extractErr = extractor.Extract(ctx, data, &opts.Limits) }) || res == nil {
		r.Macros = "unknown"
		if res == nil {
			res = &extractor.Result{}
		}
	}
	if extractErr != nil {
		r.Status = "partial"
		r.Macros = "unknown"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: extractErr.Error()})
	}
	if opts.afterExtract != nil {
		opts.afterExtract(res)
	}
	r.Format = res.Format.String()
	r.Encrypted = res.Encrypted
	if d := res.Decryption; d != nil {
		r.Decryption = &report.Decryption{Scheme: d.Scheme, Decrypted: d.Decrypted, Password: d.Password, Note: d.Note}
	}
	r.Projects = toReportProjects(res)

	if res.Unreadable() && (res.HasModules() || res.HasXLM()) {
		// VBA lives outside the encrypted stream (e.g. .xls), so it was
		// read, but the encrypted part (cells, macro sheets) was not.
		r.Macros = "present"
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "document is encrypted with an unknown password; content the macros read may be missing"})
	} else if res.Unreadable() {
		r.Macros = "unknown"
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "container is encrypted; macro presence is unknown"})
	} else if res.HasModules() || res.HasXLM() {
		r.Macros = "present"
	} else if res.Format == extractor.FormatUnknown {
		r.Macros = "unknown"
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "unrecognised input; no VBA extracted"})
	}

	for _, m := range res.Modules {
		r.Modules = append(r.Modules, report.Module{Name: m.Name, FileName: m.FileName, Type: m.TypeName, Codepage: m.Codepage, SourceFile: m.SourceFile, CodeLen: len(m.Code)})
	}
	for _, d := range res.Diagnostics {
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: d.Severity, Stage: d.Stage, Message: d.Message})
	}
	r.Checks = append(r.Checks, res.Checks...)
	for _, st := range res.StorageTimes {
		rs := report.StorageTime{Path: st.Path}
		if !st.Created.IsZero() {
			rs.Created = st.Created.Format(time.RFC3339)
		}
		if !st.Modified.IsZero() {
			rs.Modified = st.Modified.Format(time.RFC3339)
		}
		r.StorageTimes = append(r.StorageTimes, rs)
	}
	for _, l := range res.LimitsHit {
		r.LimitsHit = append(r.LimitsHit, l)
	}

	for _, s := range res.Sheets {
		if s.Kind == "macrosheet" {
			r.Modules = append(r.Modules, report.Module{Name: s.Name, Type: "xlm macrosheet (" + s.Visibility + ")", SourceFile: s.Source, CodeLen: len(s.Cells)})
		}
	}
	// A text file that is JScript, or carries JScript blocks (an HTML
	// application, a Windows Script File), or is Script Encoder text: its
	// code runs with the script engines instead of as one VBA module.
	var script *scriptRun
	if res.Format == extractor.FormatVBA && len(res.Modules) == 1 {
		if script = detectScriptRun(name, string(res.Modules[0].CodeRaw)); script != nil && script.format != "" {
			r.Format = script.format
		}
	}
	runStage(r, "static", func() { staticAnalysis(res, r) })
	runStage(r, "pcode", func() { rebuildFromPCode(res, r, opts) })
	runStage(r, "similarity", func() {
		if script != nil {
			scriptSimilarity(r, script)
			return
		}
		moduleSimilarity(res, r, "vba")
	})
	runStage(r, "embedded", func() { processChildren(ctx, r, embeddedFiles(res), opts) })
	if script != nil {
		runStage(r, "static", func() { reportScriptDecoding(r, script) })
		runStage(r, "emulation", func() {
			o := opts
			if script.hasJScript() {
				o = scriptOptions(o)
			}
			emulateScriptRun(ctx, r, script, name, string(res.Modules[0].CodeRaw), o)
		})
	} else if res.HasModules() || res.HasXLM() {
		runStage(r, "emulation", func() { runEmulation(ctx, res, r, opts) })
	}
	if res.Format == extractor.FormatVBA && len(res.Modules) == 1 {
		// A script file: follow the scripts it writes and launches.
		runStage(r, "script stages", func() { followScriptStages(ctx, r, string(res.Modules[0].CodeRaw), opts) })
	}

	return finishReport(ctx, r, start)
}

// finishReport settles the status, runs the post-processing and the
// verdict, and records the duration.
func finishReport(ctx context.Context, r *report.Report, start time.Time) *report.Report {
	if r.Status == "failed" {
		// keep failed: a recovered panic must stay visible in the status
	} else if ctx.Err() != nil {
		r.Status = "timeout"
	} else if r.Status == "complete" && (hasWarnings(r.Diagnostics) || len(r.LimitsHit) > 0) {
		r.Status = "partial"
	}
	safeFinalize(r)
	r.DurationMs = time.Since(start).Milliseconds()
	return r
}

func hasWarnings(ds []report.Diagnostic) bool {
	for _, d := range ds {
		if d.Severity == "warning" || d.Severity == "error" {
			return true
		}
	}
	return false
}

// AnalyzeVBA analyses raw VBA source text (for --input-format vba).
func AnalyzeVBA(text, name string, opts Options) *report.Report {
	opts.fill()
	sum := sha256.Sum256([]byte(text))
	r := &report.Report{
		SchemaVersion: report.SchemaVersion,
		ToolVersion:   Version,
		File:          report.FileInfo{Path: name, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(text))},
		Format:        "vba",
		Status:        "complete",
		Macros:        "present",
	}
	synthetic := &extractor.Result{
		Format:       extractor.FormatVBA,
		Modules:      []*extractor.Module{{Name: "Module1", FileName: "Module1.bas", TypeName: "procedural", Code: extractor.NormalizeNewlines(text), CodeRaw: []byte(text)}},
		DocumentText: opts.DocumentText,
	}
	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()
	runStage(r, "static", func() {
		for _, m := range synthetic.Modules {
			detectCodeModification(r, m.Name, m.Code, "module source")
		}
		moduleSimilarity(synthetic, r, "vba")
	})
	runStage(r, "emulation", func() { runEmulation(ctx, synthetic, r, opts) })
	if r.Status != "failed" && (len(r.Diagnostics) > 0 || len(r.LimitsHit) > 0) {
		r.Status = "partial"
	}
	if r.Status != "failed" && ctx.Err() != nil {
		r.Status = "timeout"
	}
	safeFinalize(r)
	return r
}

func toReportProjects(res *extractor.Result) []report.Project {
	var out []report.Project
	for _, p := range res.Projects {
		out = append(out, report.Project{Name: p.Name, DirStream: p.DirStream, SourceFile: p.SourceFile, Codepage: p.Codepage, SysKind: p.SysKind, LCID: p.LCID})
	}
	return out
}
