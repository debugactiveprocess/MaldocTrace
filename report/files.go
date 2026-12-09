package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// DumpEntry describes one recovered file in a dump manifest.
type DumpEntry struct {
	File        string   `json:"file"`
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Category    string   `json:"category,omitempty"`
	FileType    string   `json:"file_type,omitempty"`
	Status      string   `json:"status,omitempty"`
	OriginPath  string   `json:"origin_path,omitempty"` // path the macro wrote (artifacts)
	DerivedFrom string   `json:"derived_from,omitempty"`
	ReportSHA   string   `json:"report_sha256,omitempty"` // as listed in the report
	FileSHA256  string   `json:"file_sha256"`             // of the bytes in the file
	Size        int      `json:"size"`
	Details     []string `json:"details,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// DumpManifest lists the recovered files of one report.
type DumpManifest struct {
	Input     string      `json:"input"`
	SHA256    string      `json:"input_sha256"`
	Warning   string      `json:"warning"`
	Generated []DumpEntry `json:"files"`
}

// DumpWarning is the warning written into every dump manifest.
const DumpWarning = "Files may be live malware. They are written with a neutral .bin/.txt extension and must only be handled in an isolated analysis environment."

// RecoveredFile is a decoded payload or an artifact of a report, with the
// file name it gets in a dump (neutral extension: .bin, or .txt for
// scripts and VBA code).
type RecoveredFile struct {
	Name  string
	Data  []byte
	Entry DumpEntry
}

// RecoveredFiles returns the decoded payloads and artifacts of one report
// (not its children) that have content.
func RecoveredFiles(r *Report) []RecoveredFile {
	var out []RecoveredFile
	for _, p := range r.DecodedPayloads {
		if len(p.Raw) == 0 {
			continue
		}
		ext := ".bin"
		if p.Category == "script" || p.Category == "encoded_command" {
			ext = ".txt"
		}
		out = append(out, RecoveredFile{p.ID + ext, p.Raw, DumpEntry{
			ID: p.ID, Kind: p.Kind, Category: p.Category, FileType: p.FileType, Status: p.Status,
			DerivedFrom: p.DerivedFrom, ReportSHA: p.SHA256, Details: p.Details,
		}})
	}
	for i, a := range r.Artifacts {
		if len(a.Raw) == 0 {
			continue
		}
		id := fmt.Sprintf("artifact-%d", i+1)
		ext, kind := ".bin", ArtifactKind(a.Discovery)
		if a.FileType == FileTypeVBASource {
			ext, kind = ".txt", "VBA code written into a VBA project by the macro"
			if a.Discovery == "decoded" {
				kind = "VBA module decoded: its source as it ran, decrypted code in place"
			}
		}
		out = append(out, RecoveredFile{id + ext, a.Raw, DumpEntry{
			ID: id, Kind: kind, FileType: a.FileType, OriginPath: a.Path, ReportSHA: a.SHA256,
		}})
	}
	for i := range out {
		e := &out[i].Entry
		sum := sha256.Sum256(out[i].Data)
		e.File, e.FileSHA256, e.Size = out[i].Name, hex.EncodeToString(sum[:]), len(out[i].Data)
		if e.ReportSHA != "" && e.ReportSHA != e.FileSHA256 {
			if e.Category == "encoded_command" {
				e.Note = "report_sha256 covers the decoded UTF-16LE bytes; this file is the same script as UTF-8 text"
			} else {
				e.Note = "file content differs from the bytes hashed in the report"
			}
		}
	}
	return out
}

// Manifest returns the dump manifest of a report's recovered files.
func Manifest(r *Report, files []RecoveredFile) DumpManifest {
	m := DumpManifest{Input: r.File.Path, SHA256: r.File.SHA256, Warning: DumpWarning}
	for _, f := range files {
		m.Generated = append(m.Generated, f.Entry)
	}
	return m
}

// ArtifactKind describes where an artifact came from, so that an object
// embedded in the document is not labelled as something a macro wrote.
func ArtifactKind(discovery string) string {
	switch discovery {
	case "embedded_object":
		return "object embedded in the document"
	case "archive_member":
		return "member of the archive"
	case "email_attachment":
		return "email attachment"
	case "onenote_file":
		return "file embedded in the OneNote section"
	case "pdf_attachment":
		return "file embedded in the PDF"
	case "lnk_overlay":
		return "data appended to the shortcut"
	case "virtual_file":
		return "file written by the macro or script"
	case "decoded", "decoded_payload":
		return "decoded payload"
	case "":
		return "file written by the macro or script"
	}
	return "artifact (" + discovery + ")"
}
