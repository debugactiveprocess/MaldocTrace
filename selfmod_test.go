package maldoctrace

import (
	"context"
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

func TestNormalizeNewlines(t *testing.T) {
	for in, want := range map[string]string{
		"a\rb\r":     "a\r\nb\r\n",
		"a\r\nb\nc":  "a\r\nb\r\nc",
		"a\r\r\nb":   "a\r\n\r\nb",
		"no breaks":  "no breaks",
		"":           "",
		"x\n\r\n\ry": "x\r\n\r\n\r\ny",
	} {
		if got := extractor.NormalizeNewlines(in); got != want {
			t.Errorf("NormalizeNewlines(%q) = %q, want %q", in, got, want)
		}
	}
}

// A module stored with bare CR line breaks has procedures: it must not be
// reported as an empty source next to its p-code (false VBA stomping).
func TestStompingCROnlySource(t *testing.T) {
	code := "Attribute VB_Name = \"ThisDocument\"\rPrivate Sub Document_Open()\rMsgBox 1\rEnd Sub\r"
	res := &extractor.Result{Modules: []*extractor.Module{{Name: "ThisDocument", Code: code, PCode: make([]byte, 4096)}}}
	r := &report.Report{}
	staticAnalysis(res, r)
	if hasFinding(r, "vba_stomping") {
		t.Fatalf("CR-only source reported as stomped: %+v", r.StaticFindings)
	}
}

func TestCodeModificationRule(t *testing.T) {
	cases := []struct {
		name, code, want string
	}{
		{"replicator", "Sub AutoClose()\r\nSet n = NormalTemplate.VBProject.VBComponents(1).CodeModule\r\nn.InsertLines 1, ActiveDocument.VBProject.VBComponents(1).CodeModule.Lines(1, 40)\r\nOptions.VirusProtection = False\r\nEnd Sub\r\n", "vba_self_replication"},
		{"self-decrypting", "Sub AutoOpen()\r\nWith ThisDocument.VBProject.VBComponents(1).CodeModule\r\n.ReplaceLine 10, Decode(.Lines(20, 1))\r\nEnd With\r\nEnd Sub\r\n", "vba_code_modification"},
		{"reads only", "Sub X()\r\nMsgBox ThisDocument.VBProject.VBComponents(1).CodeModule.Lines(1, 1)\r\nEnd Sub\r\n", ""},
		{"no vbe", "Sub X()\r\nSelection.InsertLines 1\r\nEnd Sub\r\n", ""},
	}
	for _, c := range cases {
		r := &report.Report{}
		detectCodeModification(r, "M", c.code, "module source")
		got := ""
		if len(r.StaticFindings) > 0 {
			got = r.StaticFindings[0].Kind
		}
		if got != c.want || len(r.StaticFindings) > 1 {
			t.Errorf("%s: findings = %+v, want %q", c.name, r.StaticFindings, c.want)
		}
	}
}

// A synthetic polymorphic macro virus in the style of old Word viruses:
// its replication code is stored XOR-encrypted in comments, Document_Open
// decrypts it into the body of Payload() through the VBE, calls it, and
// the decrypted code copies the module into Normal.dotm.
func TestSelfDecryptingMacroVirus(t *testing.T) {
	plain := []string{
		"Options.VirusProtection = False",
		"Set Src = ActiveDocument.VBProject.VBComponents(1).CodeModule",
		"Set Dst = NormalTemplate.VBProject.VBComponents(1).CodeModule",
		"If Dst.CountOfLines = 0 Then: Dst.InsertLines 1, Src.Lines(1, Src.CountOfLines): Else: Exit Sub",
	}
	enc := func(s string) string {
		var b strings.Builder
		for _, c := range []byte(s) {
			b.WriteByte(c ^ 5)
		}
		return b.String()
	}
	lines := []string{
		"Attribute VB_Name = \"ThisDocument\"",
		"Private Function X(s, k)", // 1
		"Dim r: r = \"\": For i = 1 To Len(s): r = r + Chr(Asc(Mid$(s, i, 1)) Xor k): Next: X = r", // 2
		"End Function",                // 3
		"Private Sub Document_Open()", // 4
		"With ActiveDocument.VBProject.VBComponents(1).CodeModule",                      // 5
		"For n = 0 To 3: .ReplaceLine 15 + n, X(Mid$(.Lines(10 + n, 1), 2), 5): Next n", // 6
		"End With",     // 7
		"Call Payload", // 8
		"End Sub",      // 9
	}
	for _, p := range plain { // 10-13: encrypted copies
		lines = append(lines, "'"+enc(p))
	}
	lines = append(lines, "Private Sub Payload()") // 14
	for range plain {                              // 15-18: overwritten at run time
		lines = append(lines, "'")
	}
	lines = append(lines, "End Sub")
	code := strings.Join(lines, "\r") + "\r" // bare CR, as the old viruses store it

	res := &extractor.Result{Format: extractor.FormatCFB, Modules: []*extractor.Module{{
		Name: "ThisDocument", FileName: "ThisDocument.cls", TypeName: "document/class/designer",
		Code: extractor.NormalizeNewlines(code),
	}}}
	r := &report.Report{Status: "complete", Macros: "present"}
	opts := Options{}
	opts.fill()
	staticAnalysis(res, r)
	runEmulation(context.Background(), res, r, opts)
	finalizeReport(r)

	var infected *report.Event
	disabled := false
	for i, e := range r.Events {
		if e.Type == "vba_template_infection" && e.Extra["method"] == "InsertLines" {
			infected = &r.Events[i]
		}
		if e.Type == "security_setting_disabled" && e.Extra["setting"] == "Options.VirusProtection" {
			disabled = true
		}
	}
	if infected == nil || !disabled {
		t.Fatalf("infection=%v disabled=%v events=%+v diags=%+v", infected, disabled, r.Events, r.Diagnostics)
	}
	if infected.Extra["lines"] != "19" || !strings.Contains(infected.Resolved[0], "Private Function X") {
		t.Fatalf("infection event = %+v", infected)
	}
	revealed := map[string]bool{}
	for _, d := range r.Decoded {
		if strings.HasPrefix(d.Method, "VBE CodeModule.ReplaceLine") {
			revealed[d.Value] = true
		}
	}
	for _, p := range plain {
		if !revealed[p] {
			t.Errorf("decrypted line %q not reported; decoded=%+v", p, r.Decoded)
		}
	}
	if !hasFinding(r, "vba_self_replication") || !hasFinding(r, "vba_code_executed") || hasFinding(r, "vba_stomping") {
		t.Fatalf("findings = %+v", r.StaticFindings)
	}
	if r.Verdict != "malicious" {
		t.Fatalf("verdict = %s (%v)", r.Verdict, r.VerdictReasons)
	}

	// The copy written into Normal.dotm is kept whole as an artifact, and
	// the event points at it.
	if len(r.Artifacts) != 1 {
		t.Fatalf("artifacts = %+v", r.Artifacts)
	}
	a := r.Artifacts[0]
	if a.FileType != report.FileTypeVBASource || a.Path != "NormalTemplate/ThisDocument" || a.Size != len(a.Raw) ||
		strings.Count(string(a.Raw), "\r\n") != 19 || !strings.Contains(string(a.Raw), "Private Sub Payload()") {
		t.Fatalf("artifact = %+v\n%s", a, a.Raw)
	}
	if infected.Extra["artifact"] != "artifact-1" || infected.Extra["sha256"] != a.SHA256 {
		t.Fatalf("infection event extra = %+v, artifact sha %s", infected.Extra, a.SHA256)
	}

	// Text output: one-line summary of the write and the decrypted code.
	text := report.RenderText(r)
	for _, want := range []string{
		"InsertLines: inserted 19 line(s) in NormalTemplate.ThisDocument (lines 1-19) → artifact-1 sha256=" + a.SHA256,
		"-- Code revealed at run time (4 line(s) written through the VBE, absent from the stored source) --",
		"CodeModule.ReplaceLine → ActiveDocument.ThisDocument",
		"     15  Options.VirusProtection = False",
		// The module as it ran is the copy written into Normal.dotm: one
		// artifact, flagged as the decoded module.
		"  Decoded module: artifact-1 sha256=" + a.SHA256 + " (ActiveDocument.ThisDocument as it ran, with 4 line(s) decrypted or generated at run time in place",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output lacks %q:\n%s", want, text)
		}
	}
}
