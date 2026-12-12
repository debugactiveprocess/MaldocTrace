package maldoctrace

// Golden-file regression corpus (#40).
//
// testdata/regression holds synthetic inputs, one per technique the engine
// handles. Each input has a sibling "<input>.golden.json" with the fields this
// test compares: verdict, risk score, status, format, macro state, static
// finding kinds, commands, decoded payload count and the indicator list.
//
// A change in behaviour shows up as a diff of that JSON. Refresh the goldens
// with:
//
//	go test -run TestRegressionCorpus -update .
//
// Real samples never go in here: every input is written by hand.

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

var updateCorpusGolden = flag.Bool("update", false, "rewrite the regression corpus golden files")

const corpusDir = "testdata/regression"

// corpusGolden is the part of a report the corpus pins. Anything timing
// dependent (duration, storage times) stays out.
type corpusGolden struct {
	Verdict         string   `json:"verdict"`
	RiskScore       int      `json:"risk_score"`
	Status          string   `json:"status"`
	Format          string   `json:"format"`
	Macros          string   `json:"macros"`
	StaticFindings  []string `json:"static_findings"`
	Commands        []string `json:"commands"`
	DecodedPayloads int      `json:"decoded_payloads"`
	Indicators      []string `json:"indicators"`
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
		DecodedPayloads: len(r.DecodedPayloads),
		Indicators:      []string{},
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
				t.Fatalf("verdict changed for %s\nwant: %s\ngot:  %s\nif the new behaviour is intended, refresh with `go test -run TestRegressionCorpus -update .`", name, b, gotJSON)
			}
		})
	}

	if inputs == 0 {
		t.Fatalf("no inputs in %s", corpusDir)
	}
}
