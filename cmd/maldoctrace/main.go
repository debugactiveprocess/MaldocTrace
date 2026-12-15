// Command maldocTrace is the command-line interface for the MaldocTrace VBA
// analysis library. JSON goes to stdout; diagnostics/logs go to stderr.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/debugactiveprocess/MaldocTrace"
)

const usageText = `MaldocTrace - defensive VBA macro analysis for Office documents
(also reads ZIP/7z archives in memory, trying the passwords infected, malware, virus,
.eml/.msg emails and OneNote sections, analysing every attachment or embedded file)

Usage:
  maldocTrace inspect <file>
  maldocTrace extract <file> --out <dir> [--force]
  maldocTrace analyze <file> [--format text|json|jsonl|stix|misp] [--timeout 30s] [--max-steps N] [--input-format vba] [--show-strings] [--dump-payloads DIR] [--password PW]... [--fail-on suspicious|malicious] [--pcode]
  maldocTrace analyze <dir> --recursive [--format jsonl] [--workers N] [--fail-on suspicious|malicious]
  maldocTrace cluster <reports.json|reports.jsonl|->... [--distance N] [--payloads] [--format text|json]
  maldocTrace serve [--listen 127.0.0.1:8080] [--timeout 120s] [--max-size 64] [--workers N] [--queue N]
  maldocTrace version

Exit codes:
  0  success (even when suspicious indicators are found)
  1  analysis/internal error
  2  usage error
  3  --fail-on threshold met (a file's verdict is at least the given level)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version", "--version", "-V":
		fmt.Printf("MaldocTrace %s\n", maldoctrace.Version)
		os.Exit(0)
	case "inspect":
		err = runInspect(os.Args[2:])
	case "extract":
		err = runExtract(os.Args[2:])
	case "analyze":
		err = runAnalyze(os.Args[2:])
	case "cluster":
		err = runCluster(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "help", "-h", "--help":
		fmt.Print(usageText)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		var fe failOnErr
		if errors.As(err, &fe) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(3)
		}
		if isUsage(err) {
			fmt.Fprintf(os.Stderr, "usage error: %v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// failOnErr reports that --fail-on matched (exit code 3).
type failOnErr struct {
	verdict string
	files   int
}

func (f failOnErr) Error() string {
	return fmt.Sprintf("--fail-on: %d file(s) with verdict %s or worse", f.files, f.verdict)
}

type usageErr struct{ msg string }

func (u *usageErr) Error() string { return u.msg }

func usagef(format string, a ...interface{}) error {
	return &usageErr{msg: fmt.Sprintf(format, a...)}
}
func isUsage(err error) bool {
	_, ok := err.(*usageErr)
	return ok
}

var _ = flag.CommandLine
