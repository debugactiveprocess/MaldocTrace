package maldoctrace

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

// pdfDoc assembles a PDF from object bodies (object i+1 = objs[i]).
func pdfDoc(objs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	for i, o := range objs {
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	b.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return b.Bytes()
}

func pdfStream(dict, data string) string {
	return fmt.Sprintf("<<%s /Length %d>>\nstream\n%s\nendstream", dict, len(data), data)
}

func TestPDFLaunchCommand(t *testing.T) {
	b := pdfDoc("<< /Type /Catalog /OpenAction 2 0 R >>",
		"<< /S /Launch /Win << /F (cmd.exe) /P (/c powershell -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA=) >> >>")
	r := AnalyzeFromBytes(context.Background(), b, "inv.pdf", Options{})
	if r.Format != "PDF document" || r.Verdict != "malicious" || !findingKinds(r)["pdf_launch"] {
		t.Fatalf("format %q verdict %s findings %v", r.Format, r.Verdict, findingKinds(r))
	}
	if !hasCommand(r, "cmd.exe /c powershell -nop -w hidden -enc") || r.Commands[0].Discovery != "pdf_action" {
		t.Fatalf("commands %+v", r.Commands)
	}
	decoded := false
	for _, p := range r.DecodedPayloads {
		decoded = decoded || strings.Contains(p.Content, "Write-Host hi")
	}
	if !decoded {
		t.Fatalf("EncodedCommand not decoded: %+v", r.DecodedPayloads)
	}
}

func TestPDFJavaScriptExploit(t *testing.T) {
	// A heap spray and util.printf, with shellcode in %u escapes and a
	// URL hidden with String.fromCharCode.
	sc := strings.Repeat("%ue8fc%u0089%u0000%u8960%u31e5", 4)
	url := "https://stage.example.invalid/p.exe"
	var codes []string
	for _, c := range url {
		codes = append(codes, fmt.Sprint(int(c)))
	}
	js := "var sc = unescape(\"" + sc + "\"); var fill = unescape(\"%u0c0c%u0c0c\"); while (fill.length < 0x40000) fill += fill;" +
		" var u = String.fromCharCode(" + strings.Join(codes, ",") + "); util.printf(\"%45000.45000f\", 0);"
	b := pdfDoc("<< /Type /Catalog /Names << /JavaScript 2 0 R >> >>", "<< /Names [(x) 3 0 R] >>", "<< /S /JavaScript /JS 4 0 R >>", pdfStream("", js))
	r := AnalyzeFromBytes(context.Background(), b, "x.pdf", Options{})
	if !findingKinds(r)["pdf_js_exploit"] || r.Verdict != "malicious" {
		t.Fatalf("verdict %s findings %v", r.Verdict, findingKinds(r))
	}
	shell := false
	for _, a := range r.Artifacts {
		shell = shell || a.Name == "shellcode.bin" && a.Size == 40
	}
	if !shell {
		t.Fatalf("no shellcode artifact: %+v", r.Artifacts)
	}
	found := false
	for _, ioc := range r.Indicators {
		found = found || ioc.Type == "url" && strings.Contains(ioc.Value, "stage.example.invalid/p.exe")
	}
	if !found {
		t.Fatalf("fromCharCode URL not found: %+v", r.Indicators)
	}
}

func TestPDFAttachmentAnalysed(t *testing.T) {
	vbs := "CreateObject(\"WScript.Shell\").Run \"cmd /c whoami\", 0\r\n"
	b := pdfDoc("<< /Type /Catalog /Names << /EmbeddedFiles 2 0 R >> /OpenAction 4 0 R >>",
		"<< /Names [(r.vbs) 3 0 R] >>",
		"<< /Type /Filespec /F (r.vbs) /UF (r.vbs) /EF << /F 5 0 R >> >>",
		"<< /S /JavaScript /JS (this.exportDataObject\\({cName: \"r.vbs\", nLaunch: 2}\\);) >>",
		pdfStream("/Type /EmbeddedFile", vbs))
	r := AnalyzeFromBytes(context.Background(), b, "a.pdf", Options{})
	if !findingKinds(r)["pdf_embedded_file"] || !findingKinds(r)["pdf_javascript"] {
		t.Fatalf("findings %v", findingKinds(r))
	}
	if !hasCommand(r, "cmd /c whoami") {
		t.Fatalf("attachment not analysed: commands %v", allCommands(r))
	}
}

func TestPDFPlainIsUnknown(t *testing.T) {
	b := pdfDoc("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>", pdfStream("", "BT /F1 12 Tf (Hello) Tj ET"))
	r := AnalyzeFromBytes(context.Background(), b, "plain.pdf", Options{})
	if r.Verdict != "unknown" || len(r.StaticFindings) != 0 || r.PDF == nil || r.PDF.Pages != 1 {
		t.Fatalf("verdict %s findings %v pdf %+v", r.Verdict, findingKinds(r), r.PDF)
	}
}

func TestPDFChildWithoutActiveContentKeepsParent(t *testing.T) {
	// An archive holding only a plain PDF is not made unknown by it.
	b := pdfDoc("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [] /Count 0 >>")
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("report.pdf")
	w.Write(b)
	zw.Close()
	r := AnalyzeFromBytes(context.Background(), zb.Bytes(), "docs.zip", Options{})
	if len(r.Children) != 1 || r.Children[0].Report.PDF == nil || r.Verdict == "unknown" {
		t.Fatalf("verdict %s children %d", r.Verdict, len(r.Children))
	}
}

func TestPDFPayloadLink(t *testing.T) {
	for _, u := range []string{"http://192.0.2.10:8080/Invoice.zip", "https://cdn.example.invalid/view/setup.msi?x=1", "http://198.51.100.7/"} {
		b := pdfDoc("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /Annots [ << /Subtype /Link /Rect [10 10 50 30] /A << /S /URI /URI ("+u+") >> >> ] >>")
		r := AnalyzeFromBytes(context.Background(), b, "p.pdf", Options{})
		if !findingKinds(r)["pdf_payload_link"] || r.Verdict != "suspicious" {
			t.Errorf("%s: verdict %s findings %v", u, r.Verdict, findingKinds(r))
		}
	}
	b := pdfDoc("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Annots [ << /Subtype /Link /Rect [10 10 50 30] /A << /S /URI /URI (https://www.example.org/about.html) >> >> ] >>")
	if r := AnalyzeFromBytes(context.Background(), b, "p.pdf", Options{}); findingKinds(r)["pdf_payload_link"] {
		t.Errorf("ordinary link flagged: %v", findingKinds(r))
	}
}
