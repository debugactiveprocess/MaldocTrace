// Package webapi is what the browser version of MaldocTrace calls: it runs
// the same analysis, renderers and exports as the CLI over a file the page
// holds in memory, and packs the recovered files into a password ZIP. It
// has no browser dependency, so it is tested like the rest of the engine;
// cmd/maldoctrace-wasm only converts its values to and from JavaScript.
package webapi

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	maldoctrace "github.com/debugactiveprocess/MaldocTrace"
	"github.com/debugactiveprocess/MaldocTrace/export"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Browser limits: a tab has far less memory than a command-line process.
const (
	MaxInputSize   = 64 << 20
	DefaultTimeout = 60 * time.Second
	MaxTimeout     = 10 * time.Minute
	ZipPassword    = "infected"
)

// Options are the settings the page exposes.
type Options struct {
	Passwords   []string `json:"passwords"`
	MaxSteps    int      `json:"max_steps"`
	TimeoutSec  int      `json:"timeout_sec"`
	InputFormat string   `json:"input_format"` // "" (auto) or "vba"
	MaxDepth    int      `json:"max_depth"`
}

// File describes a recovered file the page can offer for download.
type File struct {
	Report   string `json:"report"` // the input or embedded file it comes from
	Name     string `json:"name"`
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	FileType string `json:"file_type,omitempty"`
	SHA256   string `json:"sha256"`
	Size     int    `json:"size"`
}

// Result is one analysis, in every format the page shows or downloads.
type Result struct {
	Report *report.Report `json:"-"`
	JSON   string         `json:"json"`
	Text   string         `json:"text"`
	STIX   string         `json:"stix"`
	MISP   string         `json:"misp"`
	Files  []File         `json:"files"`
}

// Hashes are the digests shown as soon as a file is dropped.
type Hashes struct {
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// HashesOf computes MD5, SHA-1 and SHA-256 (the browser has no MD5).
func HashesOf(data []byte) Hashes {
	m := md5.Sum(data)
	s1 := sha1.Sum(data)
	s2 := sha256.Sum256(data)
	return Hashes{hex.EncodeToString(m[:]), hex.EncodeToString(s1[:]), hex.EncodeToString(s2[:])}
}

// Version returns the engine version and the commit it was built from.
func Version() (version, commit string) {
	version = maldoctrace.Version
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				commit = s.Value
			}
		}
	}
	return version, commit
}

func (o Options) analysis() (maldoctrace.Options, error) {
	lim := extractor.DefaultLimits()
	lim.MaxInputSize = MaxInputSize
	lim.MaxDecompressed = MaxInputSize
	lim.MaxModuleSize = 16 << 20
	for _, p := range o.Passwords {
		if p = strings.TrimSpace(p); p != "" {
			lim.Passwords = append(lim.Passwords, p)
		}
	}
	if o.MaxDepth > 0 {
		lim.MaxNestedDepth = min(o.MaxDepth, 16)
	}
	rl := runtime.DefaultLimits()
	if o.MaxSteps > 0 {
		rl.MaxSteps = o.MaxSteps
		rl.FixedSteps = true
	}
	timeout := DefaultTimeout
	if o.TimeoutSec > 0 {
		timeout = min(time.Duration(o.TimeoutSec)*time.Second, MaxTimeout)
	}
	switch o.InputFormat {
	case "", "auto", "vba":
	default:
		return maldoctrace.Options{}, fmt.Errorf("unknown input format %q", o.InputFormat)
	}
	return maldoctrace.Options{Limits: lim, RuntimeLimits: rl, Timeout: timeout}, nil
}

// Analyze runs the analysis of one file and renders it in every format.
func Analyze(ctx context.Context, data []byte, name string, o Options, now time.Time) (*Result, error) {
	if len(data) > MaxInputSize {
		return nil, fmt.Errorf("the file is %d MB; the browser version accepts up to %d MB (use the command-line tool for larger files)", len(data)>>20, MaxInputSize>>20)
	}
	opts, err := o.analysis()
	if err != nil {
		return nil, err
	}
	var r *report.Report
	if o.InputFormat == "vba" {
		r = maldoctrace.AnalyzeVBA(string(data), name, opts)
	} else {
		r = maldoctrace.AnalyzeFromBytes(ctx, data, name, opts)
	}
	res := &Result{Report: r, Text: report.RenderTextWith(r, report.TextOptions{}), Files: []File{}}
	if res.JSON, err = encode(r); err != nil {
		return nil, err
	}
	if res.STIX, err = encode(export.STIX(r, now)); err != nil {
		return nil, err
	}
	if res.MISP, err = encode(export.MISP(r, now)); err != nil {
		return nil, err
	}
	walk(r, func(rr *report.Report) {
		for _, f := range report.RecoveredFiles(rr) {
			res.Files = append(res.Files, File{Report: rr.File.Name, Name: f.Name, ID: f.Entry.ID, Kind: f.Entry.Kind,
				FileType: f.Entry.FileType, SHA256: f.Entry.FileSHA256, Size: f.Entry.Size})
		}
	})
	return res, nil
}

func encode(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	return string(b), err
}

func walk(r *report.Report, fn func(*report.Report)) {
	fn(r)
	for _, c := range r.Children {
		if c.Report != nil {
			walk(c.Report, fn)
		}
	}
}

// Zip packs the recovered files of a report tree, with one manifest per
// report, into a ZIP encrypted with the password "infected". Files go in a
// folder named after the SHA-256 of the report they come from, as with
// --dump-payloads.
func Zip(r *report.Report, now time.Time) ([]byte, error) {
	var entries []zipEntry
	walk(r, func(rr *report.Report) {
		files := report.RecoveredFiles(rr)
		if len(files) == 0 {
			return
		}
		dir := rr.File.SHA256 + "/"
		for _, f := range files {
			entries = append(entries, zipEntry{dir + f.Name, f.Data})
		}
		m, _ := json.MarshalIndent(report.Manifest(rr, files), "", "  ")
		entries = append(entries, zipEntry{dir + "manifest.json", append(m, '\n')})
	})
	if len(entries) == 0 {
		return nil, fmt.Errorf("no recovered files")
	}
	salt := make([]byte, 64)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return writeEncryptedZip(entries, ZipPassword, salt, now), nil
}
