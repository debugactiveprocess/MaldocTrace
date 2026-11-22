package maldoctrace

import (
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
