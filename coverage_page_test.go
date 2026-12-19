//go:build !js

package maldoctrace

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// writeCoveragePage rewrites docs/coverage.md from the catalogue:
//
//	go test -run TestCoveragePage -coverage-page .
var writeCoveragePage = flag.Bool("coverage-page", false, "rewrite docs/coverage.md from testdata/coverage/techniques.json")

const (
	coverageCatalogue = "testdata/coverage/techniques.json"
	coveragePage      = "docs/coverage.md"
	regressionDir     = "testdata/regression"
	// nextRelease is the release the Unreleased section of the changelog
	// becomes; techniques added since the last release carry it.
	nextRelease = "1.2.0"
	// maxUntested is the number of catalogued techniques with no test yet.
	maxUntested = 6
)

// coverageRow is one supported technique: the release that added it and
// the tests (and regression corpus inputs) that cover it.
type coverageRow struct {
	Category  string   `json:"category"`
	Technique string   `json:"technique"`
	Since     string   `json:"since"`
	Tests     []string `json:"tests"`            // "<package dir>:<TestName>"
	Corpus    []string `json:"corpus,omitempty"` // file names under testdata/regression
}

var coverageCategories = []struct{ key, title, intro string }{
	{"format", "Formats and containers", "What can be opened, and what is looked for inside it."},
	{"delivery", "Delivery and execution", "How a document reaches code execution."},
	{"evasion", "Evasion", "Tricks that hide the code from analysis tools."},
	{"obfuscation", "Obfuscation", "Encodings and constructions that are undone."},
	{"payload", "Payloads", "What is recovered at the end of the chain."},
	{"output", "Reports and integrations", "What comes out."},
}

// TestCoveragePage keeps docs/coverage.md true: every technique names a
// release and at least one test, every test named exists, every corpus
// input exists, and the page is what the catalogue generates.
func TestCoveragePage(t *testing.T) {
	raw, err := os.ReadFile(coverageCatalogue)
	if err != nil {
		t.Fatal(err)
	}
	var rows []coverageRow
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		t.Fatalf("%s: %v", coverageCatalogue, err)
	}
	tests := repoTests(t)
	known := map[string]bool{}
	for _, c := range coverageCategories {
		known[c.key] = true
	}
	version := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	changelog, err := os.ReadFile("CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	untested := 0
	for _, r := range rows {
		id := fmt.Sprintf("%q", r.Technique)
		switch {
		case !known[r.Category]:
			t.Errorf("%s: unknown category %q", id, r.Category)
		case strings.TrimSpace(r.Technique) == "" || strings.Contains(r.Technique, "\n"):
			t.Errorf("%s: technique must be one line", id)
		case seen[r.Technique]:
			t.Errorf("%s: listed twice", id)
		case !version.MatchString(r.Since):
			t.Errorf("%s: since %q is not a release", id, r.Since)
		case !bytes.Contains(changelog, []byte("## ["+r.Since+"]")) && r.Since != Version &&
			!(r.Since == nextRelease && bytes.Contains(changelog, []byte("## [Unreleased]"))):
			t.Errorf("%s: release %s is not in CHANGELOG.md", id, r.Since)
		case len(r.Tests) == 0:
			// Allowed, and shown on the page as not tested yet.
			untested++
		}
		seen[r.Technique] = true
		for _, name := range r.Tests {
			if !tests[name] {
				t.Errorf("%s: test %s does not exist", id, name)
			}
		}
		for _, name := range r.Corpus {
			if _, err := os.Stat(filepath.Join(regressionDir, name)); err != nil {
				t.Errorf("%s: corpus input %s: %v", id, name, err)
			}
		}
	}
	if t.Failed() {
		return
	}
	// The untested rows may only go down: a new technique comes with a test.
	if untested > maxUntested {
		t.Errorf("%d techniques have no test, more than the %d allowed: add a test with the technique", untested, maxUntested)
	}
	page := renderCoveragePage(rows)
	if *writeCoveragePage {
		if err := os.WriteFile(coveragePage, page, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	have, err := os.ReadFile(coveragePage)
	if err != nil {
		t.Fatalf("%v (generate it with: go test -run TestCoveragePage -coverage-page .)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), page) {
		t.Errorf("%s is not what %s generates; run: go test -run TestCoveragePage -coverage-page .", coveragePage, coverageCatalogue)
	}
}

// repoTests returns the top-level test functions of the repository as
// "<package dir>:<name>" ("." for the root, "./extractor"...).
func repoTests(t *testing.T) map[string]bool {
	out := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch name := d.Name(); {
			case path == ".":
			case strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "samples" || name == "testdata" || name == "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		dir := "./" + filepath.ToSlash(filepath.Dir(path))
		if dir == "./." {
			dir = "."
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				out[dir+":"+fn.Name.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func renderCoveragePage(rows []coverageRow) []byte {
	var b bytes.Buffer
	b.WriteString("# Coverage\n\n")
	b.WriteString("<!-- Generated from testdata/coverage/techniques.json by TestCoveragePage. Do not edit: change the catalogue and run\n     go test -run TestCoveragePage -coverage-page . -->\n\n")
	untested := 0
	for _, r := range rows {
		if len(r.Tests) == 0 {
			untested++
		}
	}
	fmt.Fprintf(&b, "The %d techniques MaldocTrace handles, the release that added each one and the tests that cover it. ", len(rows))
	b.WriteString("The page is generated from a catalogue that the test suite checks: a test that no longer exists, a release that is not in the changelog or a page that differs from the catalogue fails the build.")
	if untested > 0 {
		fmt.Fprintf(&b, " %d techniques have no test yet and say so; that number may only go down.", untested)
	}
	b.WriteString("\n\nA test listed here exercises the technique; it does not prove every variant of it. Some tests need the private sample set and are skipped without it.\n\n")
	b.WriteString("Tests are named as `package: TestName`; `.` is the root package. Inputs of the [regression corpus](../testdata/regression) are listed where one covers the technique.\n")
	for _, c := range coverageCategories {
		n := 0
		for _, r := range rows {
			if r.Category != c.key {
				continue
			}
			if n == 0 {
				fmt.Fprintf(&b, "\n## %s\n\n%s\n\n| Technique | Since | Covered by |\n|---|---|---|\n", c.title, c.intro)
			}
			n++
			var by []string
			for _, name := range r.Tests {
				dir, fn, _ := strings.Cut(name, ":")
				by = append(by, "`"+strings.TrimPrefix(dir, "./")+": "+fn+"`")
			}
			for _, name := range r.Corpus {
				by = append(by, "corpus `"+name+"`")
			}
			if len(by) == 0 {
				by = []string{"**no test yet**"}
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", strings.ReplaceAll(r.Technique, "|", `\|`), r.Since, strings.Join(by, "<br>"))
		}
	}
	return b.Bytes()
}
