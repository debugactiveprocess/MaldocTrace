package maldoctrace

// Golden-file regression corpus (#40).
//
// testdata/regression holds synthetic inputs, one per technique the engine
// handles. Each input has a sibling "<input>.golden.json" with the fields this
// test compares: verdict, risk score, status, format, macro state, static
// finding kinds, commands, decoded payloads (with their content), files
// written or embedded, the indicator list, and the same fields for every file
// found inside (child reports).
//
// A change in behaviour shows up as a diff of that JSON. Refresh the goldens
// with:
//
//	go test -run TestRegressionCorpus -update .
//
// Real samples never go in here: every input is written by hand.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

var updateCorpusGolden = flag.Bool("update", false, "rewrite the regression corpus golden files")

const corpusDir = "testdata/regression"

// corpusGolden is the part of a report the corpus pins. Anything timing
// dependent (duration, storage times) stays out.
type corpusGolden struct {
	Verdict        string   `json:"verdict"`
	RiskScore      int      `json:"risk_score"`
	Status         string   `json:"status"`
	Format         string   `json:"format"`
	Macros         string   `json:"macros"`
	StaticFindings []string `json:"static_findings"`
	Commands       []string `json:"commands"`
	// DecodedPayloads and Artifacts keep the order of the report: payload
	// and artifact numbers are part of what it shows.
	DecodedPayloads []corpusPayload  `json:"decoded_payloads"`
	Artifacts       []corpusArtifact `json:"artifacts"`
	Indicators      []string         `json:"indicators"`
	Children        []corpusChild    `json:"children"`
}

// corpusPayload pins a decoded payload by its content, so a decoder that
// still runs but returns something else shows up.
type corpusPayload struct {
	Kind string `json:"kind"`
	// Content is the text as reported; long content is pinned by its
	// SHA-256 instead.
	Content string `json:"content"`
}

type corpusArtifact struct {
	Path     string `json:"path"`
	FileType string `json:"file_type"`
	SHA256   string `json:"sha256"`
}

type corpusChild struct {
	Source string       `json:"source"`
	Name   string       `json:"name"`
	Report corpusGolden `json:"report"`
}

// corpusMaxContent is the longest payload content written out in a golden.
const corpusMaxContent = 2048

func corpusContent(p report.DecodedPayload) string {
	text := p.Content
	if p.NormalizedContent != "" {
		text = p.NormalizedContent
	}
	if len(text) > corpusMaxContent {
		return fmt.Sprintf("sha256:%x (%d bytes)", sha256.Sum256([]byte(text)), len(text))
	}
	return text
}

func corpusGoldenOf(r *report.Report) corpusGolden {
	g := corpusGolden{
		Verdict:         r.Verdict,
		RiskScore:       r.RiskScore,
		Status:          r.Status,
		Format:          r.Format,
		Macros:          r.Macros,
		StaticFindings:  []string{},
		Commands:        []string{},
		DecodedPayloads: []corpusPayload{},
		Artifacts:       []corpusArtifact{},
		Indicators:      []string{},
		Children:        []corpusChild{},
	}
	for _, f := range r.StaticFindings {
		g.StaticFindings = append(g.StaticFindings, f.Kind)
	}
	for _, c := range r.Commands {
		g.Commands = append(g.Commands, c.CommandLine)
	}
	for _, i := range r.Indicators {
		g.Indicators = append(g.Indicators, i.Type+" "+i.Value)
	}
	for _, p := range r.DecodedPayloads {
		g.DecodedPayloads = append(g.DecodedPayloads, corpusPayload{Kind: p.Kind, Content: corpusContent(p)})
	}
	for _, a := range r.Artifacts {
		g.Artifacts = append(g.Artifacts, corpusArtifact{Path: a.Path, FileType: a.FileType, SHA256: a.SHA256})
	}
	for _, c := range r.Children {
		if c.Report != nil {
			g.Children = append(g.Children, corpusChild{Source: c.Source, Name: c.Name, Report: corpusGoldenOf(c.Report)})
		}
	}
	sort.Strings(g.StaticFindings)
	sort.Strings(g.Commands)
	sort.Strings(g.Indicators)
	return g
}

// TestRegressionCorpus runs every input in testdata/regression and diffs the
// result against its golden file.
func TestRegressionCorpus(t *testing.T) {
	entries, err := os.ReadDir(corpusDir)
	if err != nil {
		t.Fatalf("corpus directory %s: %v", corpusDir, err)
	}

	inputs := 0
	for _, e := range entries {
		name := e.Name()
		// A golden left behind by a renamed or deleted input tests nothing.
		if input, ok := strings.CutSuffix(name, ".golden.json"); ok {
			if _, err := os.Stat(filepath.Join(corpusDir, input)); err != nil {
				t.Errorf("golden file %s has no input: delete it", name)
			}
		}
		// Golden files and the directory README are not inputs.
		if e.IsDir() || filepath.Ext(name) == ".json" || filepath.Ext(name) == ".md" {
			continue
		}
		inputs++
		path := filepath.Join(corpusDir, name)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read input: %v", err)
			}

			got := corpusGoldenOf(AnalyzeFromBytes(context.Background(), data, path, Options{}))

			goldenPath := path + ".golden.json"
			if *updateCorpusGolden {
				b, err := json.MarshalIndent(got, "", "  ")
				if err != nil {
					t.Fatalf("encode golden: %v", err)
				}
				if err := os.WriteFile(goldenPath, append(b, '\n'), 0o644); err != nil {
					t.Fatalf("write golden: %v", err)
				}
				return
			}

			b, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("no golden file %s: run `go test -run TestRegressionCorpus -update .` and review the diff", goldenPath)
			}
			var want corpusGolden
			if err := json.Unmarshal(b, &want); err != nil {
				t.Fatalf("decode %s: %v", goldenPath, err)
			}
			if !reflect.DeepEqual(got, want) {
				gotJSON, _ := json.MarshalIndent(got, "", "  ")
				t.Fatalf("report changed for %s\nwant: %s\ngot:  %s\nif the new behaviour is intended, refresh with `go test -run TestRegressionCorpus -update .`", name, b, gotJSON)
			}
		})
	}

	if inputs == 0 {
		t.Fatalf("no inputs in %s", corpusDir)
	}
}
