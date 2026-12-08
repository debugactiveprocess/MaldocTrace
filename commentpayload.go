package maldoctrace

import (
	"fmt"
	"sort"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// Script loaders hide their next stage in fake comment lines that share a
// short marker ('ht, 'nc, 'pp...): a later stage opens the file (its own,
// or the launcher passed as WScript.Arguments(0)), keeps the lines with the
// marker, joins them and decrypts the result.

// minMarkedLines is the number of marked comment lines that makes a hidden
// payload rather than ordinary comments.
const minMarkedLines = 50

type commentPayload struct {
	marker string // e.g. "'ht"
	lines  int
	bytes  int
}

// findCommentPayload returns the most frequent marker of comment lines whose
// body looks encoded (long and without spaces).
func findCommentPayload(text string) (commentPayload, bool) {
	type acc struct{ lines, bytes int }
	groups := map[string]*acc{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 24 || line[0] != '\'' || !isLetter(line[1]) || !isLetter(line[2]) {
			continue
		}
		body := line[3:]
		if strings.Count(body, " ")*20 > len(body) {
			continue // prose comment
		}
		key := line[:3]
		a := groups[key]
		if a == nil {
			a = &acc{}
			groups[key] = a
		}
		a.lines++
		a.bytes += len(body)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return groups[keys[i]].lines > groups[keys[j]].lines || groups[keys[i]].lines == groups[keys[j]].lines && keys[i] < keys[j]
	})
	if len(keys) == 0 || groups[keys[0]].lines < minMarkedLines {
		return commentPayload{}, false
	}
	g := groups[keys[0]]
	return commentPayload{marker: keys[0], lines: g.lines, bytes: g.bytes}, true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// detectCommentPayload reports a payload hidden in the comment lines of a
// script or module (the carrier).
func detectCommentPayload(r *report.Report, module, code string) {
	p, ok := findCommentPayload(code)
	if !ok {
		return
	}
	addFinding(r, report.StaticFinding{Kind: "self_read_payload", Severity: "medium", Location: "module " + module, Target: p.marker,
		Detail: fmt.Sprintf("%d comment lines start with the marker %s and carry %d bytes of encoded data: a payload hidden in comment lines, which a later stage reads back from this file, filters by the marker, joins and decrypts", p.lines, p.marker, p.bytes)})
}

// reportSelfRead reports a script that read back a file carrying a payload
// in marked comment lines (its own file or the script that launched it).
func reportSelfRead(r *report.Report, path, text string, linesRead int) {
	p, ok := findCommentPayload(text)
	if !ok {
		return
	}
	addFinding(r, report.StaticFinding{Kind: "self_read_payload", Severity: "medium", Location: "file " + path, Target: p.marker,
		Detail: fmt.Sprintf("script reads back %s line by line (%d lines read), a file whose %d comment lines start with the marker %s (%d bytes of encoded data): the payload hidden in those lines is rebuilt at run time", path, linesRead, p.lines, p.marker, p.bytes)})
}
