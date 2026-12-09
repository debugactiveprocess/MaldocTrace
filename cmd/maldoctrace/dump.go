package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

type dumpManifest = report.DumpManifest

func artifactKind(discovery string) string { return report.ArtifactKind(discovery) }

// dumpTree dumps a report and the reports of the files found inside it.
func dumpTree(r *report.Report, dir string) ([]string, error) {
	written, err := dumpPayloads(r, dir)
	for _, c := range r.Children {
		if c.Report == nil {
			continue
		}
		w, cerr := dumpTree(c.Report, dir)
		written = append(written, w...)
		if err == nil {
			err = cerr
		}
	}
	return written, err
}

// dumpPayloads writes every decoded payload and reconstructed artifact of a
// report to <dir>/<input sha256>/ together with manifest.json. Extensions are
// neutral (.bin, or .txt for scripts) so nothing is executable by
// double-click. Existing files are never overwritten.
func dumpPayloads(r *report.Report, dir string) ([]string, error) {
	files := report.RecoveredFiles(r)
	if len(files) == 0 {
		return nil, nil
	}
	sub := filepath.Join(dir, r.File.SHA256)
	if err := os.MkdirAll(sub, 0o755); err != nil {
		return nil, err
	}
	paths := []string{filepath.Join(sub, "manifest.json")}
	for _, f := range files {
		paths = append(paths, filepath.Join(sub, f.Name))
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return nil, fmt.Errorf("refusing to overwrite %s", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	var written []string
	for _, f := range files {
		dest := filepath.Join(sub, f.Name)
		if err := writeNew(dest, f.Data); err != nil {
			return written, err
		}
		written = append(written, dest)
	}
	b, err := json.MarshalIndent(report.Manifest(r, files), "", "  ")
	if err != nil {
		return written, err
	}
	dest := filepath.Join(sub, "manifest.json")
	if err := writeNew(dest, append(b, '\n')); err != nil {
		return written, err
	}
	return append(written, dest), nil
}

// writeNew creates a file that must not already exist.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
