package maldoctrace

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/payload"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Macro code shipped as text inside an archive is analysed like
// --input-format vba, as a child report of the archive.
func TestPlainTextVBAInArchive(t *testing.T) {
	vba := "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\nDim c As String\r\nc = \"cmd /c \" & \"whoami\"\r\nShell c\r\nEnd Sub\r\n"
	data := zipOf(t, map[string]string{
		"macro.txt":   vba,
		"notes.txt":   "Sub-total for the quarter: see the attached sheet.\r\nEnd of notes.",
		"Module2.bas": "Sub Helper()\r\nx = 1\r\nEnd Sub\r\n",
	})
	r := AnalyzeFromBytes(context.Background(), data, "loader.zip", Options{})
	got := map[string]bool{}
	for _, c := range r.Children {
		if c.Report.Format != "vba" {
			continue
		}
		got[c.Name] = true
		if c.Name == "macro.txt" {
			if len(c.Report.Commands) != 1 || c.Report.Commands[0].CommandLine != "cmd /c whoami" {
				t.Fatalf("macro.txt commands=%+v", c.Report.Commands)
			}
		}
	}
	if !got["macro.txt"] || !got["Module2.bas"] || got["notes.txt"] {
		t.Fatalf("VBA children=%v", got)
	}
	for _, a := range r.Artifacts {
		if a.Name == "macro.txt" && a.FileType != payload.VBASourceKind {
			t.Fatalf("artifact type=%q", a.FileType)
		}
	}
	if r.Verdict == "clean" || r.Verdict == "" {
		t.Fatalf("verdict=%+v", r.Verdict)
	}
}

func TestVBASourceClassification(t *testing.T) {
	cases := []struct {
		name, text string
		want       bool
	}{
		{"a.txt", "Sub Document_Open()\nShell \"x\"\nEnd Sub", true},
		{"a.txt", "Private Function F(s As String) As String\nF = s\nEnd Function", true},
		{"m.bas", "Sub Go()\nEnd Sub", true},
		{"a.txt", "Sub Main()\nWScript.Echo 1\nEnd Sub", false},
		{"a.txt", "Sub-total 12\nEnd of file", false},
		{"a.vbs", "Sub AutoOpen()\nEnd Sub", false},
	}
	for _, c := range cases {
		kind, _ := payload.ClassifyFile(c.name, []byte(c.text))
		if (kind == payload.VBASourceKind) != c.want {
			t.Errorf("%s %q: kind=%q", c.name, c.text, kind)
		}
	}
}
