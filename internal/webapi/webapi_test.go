package webapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

var vbs = []byte("Dim s\r\ns = \"powershell -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA=\"\r\nCreateObject(\"WScript.Shell\").Run s, 0\r\n")

func TestAnalyzeAllFormats(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	res, err := Analyze(context.Background(), vbs, "loader.vbs", Options{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Report.Verdict != "malicious" {
		t.Fatalf("verdict %s", res.Report.Verdict)
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(res.JSON), &j); err != nil || j["verdict"] != "malicious" {
		t.Fatalf("json: %v %v", err, j["verdict"])
	}
	if !strings.Contains(res.Text, "Verdict: MALICIOUS") || !strings.Contains(res.Text, "ATT&CK:") {
		t.Fatalf("text: %s", res.Text[:200])
	}
	var stix, misp map[string]any
	if json.Unmarshal([]byte(res.STIX), &stix) != nil || stix["type"] != "bundle" {
		t.Fatal("stix")
	}
	if json.Unmarshal([]byte(res.MISP), &misp) != nil || misp["Event"] == nil {
		t.Fatal("misp")
	}
	if len(res.Files) == 0 {
		t.Fatal("no recovered files (the decoded EncodedCommand)")
	}
}

func TestAnalyzeLimitsAndOptions(t *testing.T) {
	if _, err := Analyze(context.Background(), make([]byte, MaxInputSize+1), "big.bin", Options{}, time.Now()); err == nil {
		t.Fatal("no error for a file over the browser limit")
	}
	if _, err := Analyze(context.Background(), vbs, "a", Options{InputFormat: "pdf"}, time.Now()); err == nil {
		t.Fatal("no error for an unknown input format")
	}
	res, err := Analyze(context.Background(), []byte("Sub AutoOpen()\r\nShell \"cmd /c calc\"\r\nEnd Sub\r\n"), "m.bas", Options{InputFormat: "vba", MaxSteps: 1000, TimeoutSec: 5}, time.Now())
	if err != nil || len(res.Report.Commands) == 0 {
		t.Fatalf("vba input: %v %+v", err, res)
	}
}

func TestHashes(t *testing.T) {
	h := HashesOf([]byte("abc"))
	if h.MD5 != "900150983cd24fb0d6963f7d28e17f72" || h.SHA1 != "a9993e364706816aba3e25717850c26c9cd0d89d" ||
		h.SHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%+v", h)
	}
}

// decryptEntry reverses the traditional ZIP encryption of a stored entry.
func decryptEntry(t *testing.T, f *zip.File, z []byte, password string) []byte {
	t.Helper()
	off, err := f.DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	enc := z[off : off+int64(f.CompressedSize64)]
	k := newKeys(password)
	out := make([]byte, 0, len(enc))
	for _, c := range enc {
		t := uint16(k.k2) | 2
		p := c ^ byte((uint32(t)*uint32(t^1))>>8)
		k.update(p)
		out = append(out, p)
	}
	if out[11] != byte(f.CRC32>>24) {
		t.Fatalf("%s: password check byte %#x, want %#x", f.Name, out[11], byte(f.CRC32>>24))
	}
	return out[12:]
}

func TestZip(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	res, err := Analyze(context.Background(), vbs, "loader.vbs", Options{}, now)
	if err != nil {
		t.Fatal(err)
	}
	z, err := Zip(res.Report, now)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string][]byte{}
	for _, f := range zr.File {
		if f.Flags&1 == 0 {
			t.Fatalf("%s is not encrypted", f.Name)
		}
		data := decryptEntry(t, f, z, ZipPassword)
		if crc32.ChecksumIEEE(data) != f.CRC32 {
			t.Fatalf("%s: CRC mismatch after decryption", f.Name)
		}
		names[f.Name] = data
	}
	prefix := res.Report.File.SHA256 + "/"
	m, ok := names[prefix+"manifest.json"]
	if !ok || !bytes.Contains(m, []byte("live malware")) {
		t.Fatalf("manifest missing: %v", keys(names))
	}
	found := false
	for n, d := range names {
		if strings.HasPrefix(n, prefix+"payload-") && bytes.Contains(d, []byte("Write-Host hi")) {
			found = true
		}
	}
	if !found {
		t.Fatalf("decoded payload not in the ZIP: %v", keys(names))
	}
	if p := os.Getenv("WEBAPI_ZIP_OUT"); p != "" {
		// Lets a developer check the archive with an external tool.
		os.WriteFile(p, z, 0o644)
	}
	_ = io.Discard
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
