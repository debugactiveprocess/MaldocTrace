package maldoctrace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/emulation"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/payload"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// maxScriptStages bounds the chain of scripts that write and launch the
// next script (OneNote .vbs droppers write a second .vbs or .hta, which
// rebuilds the final command with Execute).
const maxScriptStages = 3

// AnalyzeVBScript emulates a Windows Script Host .vbs file with the VBA
// interpreter: its top-level statements run as the module body, WScript is
// a global object, and Execute/ExecuteGlobal run the code they build.
// Nothing is executed on the host; every external action is simulated.
func AnalyzeVBScript(ctx context.Context, text, name string, opts Options) *report.Report {
	opts.fill()
	if opts.RuntimeLimits.MaxSteps == runtime.DefaultLimits().MaxSteps {
		// Script droppers decode the same payload dozens of times in
		// decoy loops before the one Execute that matters; the wall-clock
		// timeout still bounds the run.
		opts.RuntimeLimits.MaxSteps *= 10
	}
	// A dropper's last step usually waits on run-time state (the size of
	// the file it downloaded); explore those branches.
	opts.Speculative = true
	sum := sha256.Sum256([]byte(text))
	r := &report.Report{
		SchemaVersion: report.SchemaVersion,
		ToolVersion:   Version,
		File:          report.FileInfo{Path: name, Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(text))},
		Format:        "vbscript",
		Status:        "complete",
		Macros:        "absent",
	}
	decoded := ""
	if isScriptEncoded(text) {
		// A .vbe file: Script Encoder text, decoded before it runs.
		if dec, ok := decodeScriptEncoder(text); ok {
			decoded, text = dec, dec
		}
	}
	code := runtime.SplitVBScriptStatements(text)
	synthetic := &extractor.Result{
		Format:  extractor.FormatVBA,
		Modules: []*extractor.Module{{Name: "Script", FileName: name, TypeName: "procedural", Code: code, CodeRaw: []byte(text)}},
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	runStage(r, "static", func() {
		moduleSimilarity(synthetic, r, "vbscript")
		if decoded != "" {
			reportScriptDecoding(r, &scriptRun{decoded: decoded, decodedLang: langVBScript})
			return
		}
		detectCommentPayload(r, "Script", text)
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

// isVBScriptSource tells VBScript from JScript and encoded (.vbe) scripts,
// which the VBA interpreter cannot run.
func isVBScriptSource(kind, text string) bool {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "#@~^") {
		return false
	}
	switch kind {
	case "VBScript script":
		return true
	case "VBScript/JScript script":
		low := strings.ToLower(t)
		return !strings.Contains(low, "var ") && !strings.Contains(low, "function(") && !strings.Contains(t, "};")
	}
	return false
}

// emulateScript emulates an embedded VBScript or JScript and, stage by
// stage, the scripts it writes to disk and launches, attaching each
// emulation as a child report so its events, commands and indicators reach
// the verdict.
func emulateScript(ctx context.Context, r *report.Report, f childFile, kind, text string, opts Options) {
	lang := scriptLanguage(kind, f.name, text)
	if lang == "" {
		return
	}
	seen := map[string]bool{}
	var written []report.Artifact // files written by every stage so far
	parent, name, source := r, f.name, "script_emulation"
	for stage := 0; stage < maxScriptStages && text != "" && ctx.Err() == nil; stage++ {
		sum := sha256.Sum256([]byte(text))
		seen[hex.EncodeToString(sum[:])] = true
		cr := analyzeScript(ctx, lang, text, r.File.Path+"!"+f.location+"!"+name, opts)
		cr.File.Name = name
		parent.Children = append(parent.Children, report.Child{Source: source, Name: name, Report: cr})
		parent, source = cr, "script_stage"
		for _, a := range cr.Artifacts {
			if a.Discovery == "observed" && len(a.Raw) > 0 && !seen[a.SHA256] {
				written = append(written, a)
			}
		}
		text = ""
		if a, ok := nextScriptStage(cr, written, seen); ok {
			seen[a.SHA256] = true
			text, name, lang = scriptText(a.Raw), a.Path, stageLanguage(cr, a)
		}
	}
}

// nextScriptStage picks the written file the stage launches as a script:
// one named in a wscript/cscript or shell command (an .html or .txt run
// with //E:vbscript counts), else a written .vbs or .js file.
func nextScriptStage(cr *report.Report, written []report.Artifact, seen map[string]bool) (report.Artifact, bool) {
	var launched []string
	for _, e := range cr.Events {
		switch e.Type {
		case "wscript_shell_run", "wscript_shell_exec", "shell", "shell_execute", "wmi_process_create":
			launched = append(launched, strings.ToLower(strings.Join(e.Resolved, " ")))
		}
	}
	for _, a := range written {
		if seen[a.SHA256] || a.Path == "" {
			continue
		}
		p := strings.ToLower(a.Path)
		base := p[strings.LastIndexAny(p, `\/`)+1:]
		for _, l := range launched {
			if base != "" && strings.Contains(l, base) && (strings.Contains(l, "vbscript") || strings.HasSuffix(base, ".vbs") || strings.Contains(l, "wscript") || strings.Contains(l, "cscript") ||
				strings.Contains(l, "jscript") || strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".jse") || strings.HasSuffix(base, ".vbe") || strings.HasSuffix(base, ".wsf")) {
				return a, true
			}
		}
	}
	for _, a := range written {
		if p := strings.ToLower(a.Path); !seen[a.SHA256] && (strings.HasSuffix(p, ".vbs") || strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".jse")) {
			return a, true
		}
	}
	return report.Artifact{}, false
}

// followScriptStages follows, for a Windows Script Host file analysed on its
// own, the scripts it writes and launches with wscript/cscript: each stage is
// emulated as a child report, with WScript.ScriptFullName set to the path it
// was written to, WScript.Arguments taken from the launch command, and the
// previous stages' files readable (loaders pass their own path so the next
// stage can read the payload hidden in their comment lines).
func followScriptStages(ctx context.Context, r *report.Report, text string, opts Options) {
	files := map[string]string{emulation.DefaultScriptPath: text}
	if opts.Script != nil {
		for p, t := range opts.Script.Files {
			files[p] = t
		}
	}
	sum := sha256.Sum256([]byte(text))
	seen := map[string]bool{hex.EncodeToString(sum[:]): true}
	var written []report.Artifact
	cur := r
	for stage := 0; stage < maxScriptStages && ctx.Err() == nil; stage++ {
		for _, a := range cur.Artifacts {
			if a.Discovery == "observed" && len(a.Raw) > 0 && !seen[a.SHA256] {
				written = append(written, a)
				files[a.Path] = scriptText(a.Raw)
			}
		}
		a, ok := nextScriptStage(cur, written, seen)
		if !ok {
			return
		}
		seen[a.SHA256] = true
		next := scriptText(a.Raw)
		sc := &emulation.ScriptContext{Path: a.Path, Args: launchArgs(cur, a.Path), Files: map[string]string{}}
		for p, t := range files {
			sc.Files[p] = t
		}
		childOpts := opts
		childOpts.Script = sc
		cr := analyzeScript(ctx, stageLanguage(cur, a), next, r.File.Path+"!"+a.Path, childOpts)
		cr.File.Name = a.Path
		cur.Children = append(cur.Children, report.Child{Source: "script_stage", Name: a.Path, Report: cr})
		cur = cr
	}
}

// launchArgs returns the arguments given to the script at path in the
// command that launched it ("wscript //B stage2.vbs C:\...\stage1.vbs").
func launchArgs(r *report.Report, path string) []string {
	p := strings.ToLower(path)
	base := p[strings.LastIndexAny(p, `\/`)+1:]
	for _, e := range r.Events {
		switch e.Type {
		case "wscript_shell_run", "wscript_shell_exec", "shell", "shell_execute", "wmi_process_create":
		default:
			continue
		}
		if len(e.Resolved) == 0 {
			continue
		}
		argv, err := payload.SplitCommand(e.Resolved[0])
		if err != nil {
			continue
		}
		for i, tok := range argv {
			if base != "" && strings.HasSuffix(strings.ToLower(tok), base) {
				return argv[i+1:]
			}
		}
	}
	return nil
}
