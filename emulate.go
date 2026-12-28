package maldoctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/deobfuscation"
	"github.com/debugactiveprocess/MaldocTrace/emulation"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/indicators"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
	"github.com/debugactiveprocess/MaldocTrace/vba/parser"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

type procDispatcher struct{ ints map[string]*runtime.Interp }

func (d *procDispatcher) CallProc(m, p string, args []runtime.Value) runtime.Value {
	it := d.ints[strings.ToLower(m)]
	if it == nil {
		return runtime.VUnknown
	}
	return it.CallProc(p, args)
}

func (d *procDispatcher) HasProc(m, p string) bool {
	it := d.ints[strings.ToLower(m)]
	return it != nil && it.HasProc(p)
}

type entryProc struct {
	module  string
	proc    string
	trigger string
}

type parsedMod struct {
	ext *extractor.Module
	mod *ast.Module
	src *emulation.CodeModule
}

func runEmulation(parent context.Context, res *extractor.Result, r *report.Report, opts Options) {
	// Emulation gets a share of the analysis timeout, not all of it: a macro
	// whose steps are expensive (huge string operations) would otherwise use
	// the whole timeout, and the file would end as "timeout" with its other
	// stages cancelled. When only this budget runs out the run is reported as
	// limited, like a step-budget stop.
	ctx, cancelEmu := context.WithTimeout(parent, emulationTimeBudget(opts.Timeout))
	defer cancelEmu()
	defer func() {
		if ctx.Err() != nil && parent.Err() == nil {
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "emulation",
				Message: fmt.Sprintf("%s (time budget of %s): the emulation stopped early, possibly inside a decoding loop; rerun with a larger --timeout", runtime.StepBudgetNote, emulationTimeBudget(opts.Timeout))})
		}
	}()
	d := &procDispatcher{ints: map[string]*runtime.Interp{}}
	host := emulation.NewHost(d)
	host.SetFixtures(opts.Fixtures)
	if res.DocumentText != "" {
		host.SetDocumentText(res.DocumentText)
	}
	host.SetWorkbook(res.Sheets, res.Names)
	host.SetProperties(res.Properties)
	if opts.Script != nil {
		host.SetScript(*opts.Script)
	} else if res.Format == extractor.FormatVBA && len(res.Modules) == 1 {
		// A script file can read its own source back (WScript.ScriptFullName).
		host.SetScript(emulation.ScriptContext{Files: map[string]string{emulation.DefaultScriptPath: string(res.Modules[0].CodeRaw)}})
	}
	for _, f := range res.Forms {
		host.RegisterForm(f.Module, f.Name, f.Properties, f.Stream, f.Offset)
		for _, value := range f.Properties {
			scanEvidence(r, value, "literal", "form:"+f.Stream, report.Source{Module: f.Module})
		}
	}

	var parsed []parsedMod
	for i := range res.Modules {
		m := res.Modules[i]
		am := parser.Parse(m.Code)
		parsed = append(parsed, parsedMod{ext: m, mod: am, src: host.RegisterModuleSource(m.Name, m.Code)})
		host.RegisterModule(m.Name)
		r.Coverage.ParsedProcedures += len(am.Procs)
		for _, e := range am.Errors {
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "parse", Module: m.Name, Line: e.Pos.Line, Message: e.Msg})
		}
	}

	for _, pm := range parsed {
		for _, ds := range deobfuscation.DecodeModule(pm.mod, pm.ext.Name) {
			r.Decoded = append(r.Decoded, report.DecodedStr{Value: ds.Value, Kind: "static", Method: ds.Method, Module: ds.Module, Proc: ds.Proc, Line: ds.Line, Col: ds.Col})
			scanEvidence(r, ds.Value, "static", fmt.Sprintf("static-%d", len(r.Decoded)), report.Source{Module: ds.Module, Proc: ds.Proc, Line: ds.Line, Col: ds.Col})
		}
	}

	for _, pm := range parsed {
		for _, f := range indicators.ScanValue(pm.ext.Code) {
			line, col := lineCol(pm.ext.Code, strings.Index(pm.ext.Code, f.Evidence))
			r.IOCs = append(r.IOCs, report.IOC{Type: f.Type, Value: f.Value, Discovery: "literal", Occurrences: []report.Occurrence{{Module: pm.ext.Name, Line: line, Col: col, Evidence: f.Evidence}}})
		}
	}

	// All modules share one step budget: the per-module limit alone would let a
	// project with many modules run for (modules x budget) steps.
	pool := &runtime.StepPool{Max: opts.RuntimeLimits.MaxSteps, Adaptive: !opts.RuntimeLimits.FixedSteps,
		Progress: func() int { return len(host.Events()) }}
	defer func() {
		if pool.Extended > 0 {
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "info", Stage: "emulation",
				Message: fmt.Sprintf("step budget extended %d time(s), to %d steps, because the run was still recording events or building larger strings", pool.Extended, pool.Max)})
		}
	}()
	for _, pm := range parsed {
		d.ints[strings.ToLower(pm.ext.Name)] = runtime.New(pm.mod, pm.ext.Name, host, opts.RuntimeLimits)
		d.ints[strings.ToLower(pm.ext.Name)].SetStepPool(pool)
		d.ints[strings.ToLower(pm.ext.Name)].SetContext(ctx)
		d.ints[strings.ToLower(pm.ext.Name)].SetSpeculative(opts.Speculative)
		d.ints[strings.ToLower(pm.ext.Name)].SetOptionExplicit(strings.Contains(strings.ToLower(pm.ext.Code), "option explicit"))
		d.ints[strings.ToLower(pm.ext.Name)].SetSource(pm.src)
	}

	// JScript blocks of a script file run on the same host and budget, in
	// the order the two languages first appear in the file.
	if js := opts.jscript; js != nil && js.jscriptFirst() {
		runJScript(ctx, host, pool, r, js, opts)
	}
	var entries []entryProc
	for _, pm := range parsed {
		it := d.ints[strings.ToLower(pm.ext.Name)]
		it.RunModule(pm.mod.Body)
		for _, p := range pm.mod.Procs {
			if trigger, ok := autoexecTrigger(p.Name); ok {
				entries = append(entries, entryProc{module: pm.ext.Name, proc: p.Name, trigger: trigger})
				r.EntryPoints = append(r.EntryPoints, report.EntryPoint{Module: pm.ext.Name, Proc: p.Name, Trigger: trigger, Line: p.Pos().Line})
			}
		}
	}
	for _, ep := range entries {
		if ctx.Err() != nil {
			break
		}
		if d.ints[strings.ToLower(ep.module)].WasCalled(ep.proc) {
			// Already executed as part of an earlier entry point (e.g. a
			// "Form_Close" helper called from Document_Close). Running it
			// again would replay side effects on an already-modified state.
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "info", Stage: "emulation", Module: ep.module,
				Message: "entry point " + ep.proc + " already executed via another entry point; not run again"})
			continue
		}
		d.ints[strings.ToLower(ep.module)].CallProc(ep.proc, nil)
		r.Coverage.EmulatedProcedures++
	}

	if js := opts.jscript; js != nil && !js.jscriptFirst() {
		runJScript(ctx, host, pool, r, js, opts)
	}

	for _, ep := range host.XLMEntries() {
		if ctx.Err() != nil {
			break
		}
		r.EntryPoints = append(r.EntryPoints, report.EntryPoint{Module: ep.Sheet, Proc: ep.Cell, Trigger: "XLM " + ep.Name})
		host.RunXLM(ctx, ep.Sheet, ep.Cell)
		r.Coverage.EmulatedProcedures++
	}
	for _, w := range host.XLMWrites() {
		r.Decoded = append(r.Decoded, report.DecodedStr{Value: w.Text, Kind: "observed", Method: "XLM " + w.Via + " → " + w.Sheet + "!" + w.Cell, Module: w.Sheet, Proc: w.Cell})
		scanEvidence(r, w.Text, "observed", "xlm-write:"+w.Sheet+"!"+w.Cell, report.Source{Module: w.Sheet, Proc: w.Cell})
	}

	reportCodeWrites(r, res, host)
	host.FlushTextFiles()
	for path, n := range host.SelfReads() {
		if t, ok := host.FileText(path); ok && n >= minMarkedLines {
			reportSelfRead(r, path, t, n)
		}
	}

	for i, e := range host.Events() {
		r.Events = append(r.Events, report.Event{
			Receiver: e.Receiver, Method: e.Method, Arguments: e.Arguments, CallChain: e.CallChain, LocationInherited: e.LocationInherited,
			ID: i + 1, Type: e.Type, Module: e.Module, Proc: e.Proc, Line: e.Line, Col: e.Col,
			Raw: e.Raw, Resolved: e.Resolved, Simulated: e.Simulated, Speculative: e.Speculative, Extra: e.Extra,
		})
		for _, v := range e.Resolved {
			for _, f := range indicators.ScanValue(v) {
				if f.Type == "command" && isScriptEvent(e.Type) {
					continue // script source is a payload, not a command line
				}
				r.IOCs = append(r.IOCs, report.IOC{Type: f.Type, Value: f.Value, Discovery: "observed", Occurrences: []report.Occurrence{{Module: e.Module, Proc: e.Proc, Line: e.Line, Evidence: f.Evidence, FromEvent: true}}})
			}
		}
		if e.Extra != nil && e.Extra["simulated_download"] == "true" {
			// The file the code downloads and writes: the write is real
			// behaviour, but its content was never fetched.
			r.Artifacts = append(r.Artifacts, report.Artifact{
				Path: firstOf(e.Resolved...), Discovery: "observed", Module: e.Module, Proc: e.Proc,
				FileType: report.FileTypeDownload,
				Facts:    []string{"downloaded from " + e.Extra["source_url"] + "; content not fetched (no network access)"},
			})
		}
		if e.Extra != nil && e.Extra["content_sha256"] != "" {
			content, _ := hex.DecodeString(e.Extra["content_hex"])
			r.Artifacts = append(r.Artifacts, report.Artifact{
				Raw:  content,
				Path: firstOf(e.Resolved...), SHA256: e.Extra["content_sha256"], Size: len(e.Extra["content_hex"]) / 2,
				Discovery: "observed", Module: e.Module, Proc: e.Proc,
			})
		}
	}

	for _, pm := range parsed {
		it := d.ints[strings.ToLower(pm.ext.Name)]
		for _, n := range it.Notes() {
			r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "runtime", Module: pm.ext.Name, Message: n})
		}
	}
	for _, n := range host.Notes() {
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "emulation", Message: n})
	}

	r.IOCs = dedupeIOCs(r.IOCs)
	r.Stats = report.Stats{EventsRecorded: len(r.Events), IOCCount: len(r.IOCs), DecodedStringCount: len(r.Decoded)}
	r.Coverage.FormatsSupported = []string{"doc", "docm", "dotm", "docx", "xls", "xlsm", "xlsb", "xlsx", "ppt", "pptm", "rtf", "vba text", "xlm (excel 4.0)", "word 2003 xml", "flat opc", "mht/activemime", "sylk", "iqy", "csv (dde)"}
	r.Coverage.SupportedFeatures = []string{
		"Sub/Function", "Dim/Const", "If/Select", "For/ForEach/Do/While",
		"Chr/ChrW/StrReverse/Replace/Split/Join/Mid/Left/Right/InStr",
		"CreateObject/Shell", "WScript.Shell", "FileSystemObject",
		"ADODB.Stream", "MSXML2.XMLHTTP/WinHttp",
	}
}

// reportCodeWrites turns VBA source written through the VBE at run time into
// evidence: lines that are not in any stored module (code a macro decrypted
// or generated) become decoded strings, are scanned for indicators, and are
// checked by the VBA-project-modification rule like stored source.
func reportCodeWrites(r *report.Report, res *extractor.Result, host *emulation.Host) {
	var original strings.Builder
	for _, m := range res.Modules {
		original.WriteString(m.Code)
		original.WriteByte('\n')
	}
	orig := original.String()
	seen := map[string]bool{}
	revealed := map[string][]string{}
	var order []string
	for _, w := range host.CodeWrites() {
		t := strings.TrimSpace(w.Text)
		if !emulation.IsRevealed(w.Text, orig) || seen[t] {
			continue
		}
		seen[t] = true
		method := fmt.Sprintf("%s%s → %s.%s", report.MethodVBEWrite, w.Method, w.Project, w.Module)
		r.Decoded = append(r.Decoded, report.DecodedStr{Value: w.Text, Kind: "observed", Method: method, Module: w.Module, Line: w.Line})
		scanEvidence(r, w.Text, "observed", fmt.Sprintf("vbe-write-%d", len(r.Decoded)), report.Source{Module: w.Module, Line: w.Line})
		if _, ok := revealed[w.Module]; !ok {
			order = append(order, w.Module)
		}
		revealed[w.Module] = append(revealed[w.Module], w.Text)
	}
	for _, mod := range order {
		detectCodeModification(r, mod, strings.Join(revealed[mod], "\r\n"), "code revealed during emulation")
	}
	for _, cm := range host.CodeModules() {
		if !cm.Reread() {
			continue
		}
		var ran []string
		for _, w := range host.CodeWrites() {
			if w.Project == cm.Project && w.Module == cm.Name && emulation.IsRevealed(w.Text, orig) {
				ran = append(ran, w.Text)
			}
		}
		if len(ran) > 0 {
			reportExecutedCode(r, cm.Name, cm.Project, ran)
		}
	}

	// Code blocks inserted into a module (a macro virus copying itself into
	// Normal.dotm) are files the macro writes: keep them whole, hashed, so
	// --dump-payloads saves them and variants can be grouped by hash.
	bySHA := map[string]string{}
	for _, ins := range host.CodeInserts() {
		sum := sha256.Sum256([]byte(ins.Text))
		sha := hex.EncodeToString(sum[:])
		id, dup := bySHA[sha]
		if !dup {
			id = fmt.Sprintf("artifact-%d", len(r.Artifacts)+1)
			bySHA[sha] = id
			target := "the VBA project"
			if ins.Project == emulation.ProjectNormal {
				target = "the global template (Normal.dotm)"
			}
			r.Artifacts = append(r.Artifacts, report.Artifact{
				Name: ins.Module + ".cls", Path: ins.Project + "/" + ins.Module, SHA256: sha, Size: len(ins.Text),
				Discovery: "observed", FileType: report.FileTypeVBASource,
				Facts: []string{
					fmt.Sprintf("written by CodeModule.%s at line %d (%d lines) into %s", ins.Method, ins.Line, ins.Lines, target),
				},
				Raw: []byte(ins.Text),
			})
		}
		if e := ins.Event; e != nil && e.Extra["artifact"] == "" {
			e.Extra["artifact"] = id
			e.Extra["sha256"] = sha
		}
	}

	// Each module that revealed code is also delivered decoded: its source
	// as it ran, with the decrypted lines in place. When that is exactly
	// the copy the macro wrote elsewhere, the existing artifact says so.
	for _, cm := range host.CodeModules() {
		text, n := cm.Decoded()
		if n == 0 {
			continue
		}
		sum := sha256.Sum256([]byte(text))
		sha := hex.EncodeToString(sum[:])
		fact := fmt.Sprintf("%s: %s.%s as it ran, with %d line(s) decrypted or generated at run time in place", report.FactDecodedModule, cm.Project, cm.Name, n)
		if id, ok := bySHA[sha]; ok {
			for i := range r.Artifacts {
				if fmt.Sprintf("artifact-%d", i+1) == id {
					r.Artifacts[i].Facts = append(r.Artifacts[i].Facts, fact)
				}
			}
			continue
		}
		bySHA[sha] = fmt.Sprintf("artifact-%d", len(r.Artifacts)+1)
		r.Artifacts = append(r.Artifacts, report.Artifact{
			Name: cm.Name + ".decoded.cls", Path: cm.Project + "/" + cm.Name + " (decoded)", SHA256: sha, Size: len(text),
			Discovery: "decoded", FileType: report.FileTypeVBASource, Facts: []string{fact}, Raw: []byte(text),
		})
	}
}

// emulationTimeBudget is the wall-clock share of the analysis timeout that one
// emulation run may use, so that a script looping past its step budget still
// leaves time for the rest of the analysis. It is half the timeout and not
// less: wall-clock time depends on the machine's load (a batch of files runs
// in parallel workers), and a tighter share cut loaders that finish in a few
// seconds when analysed alone.
func emulationTimeBudget(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	return timeout / 2
}
