package maldoctrace

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// maxLayerFindings and maxLayerIndicators bound the per-layer summaries; the
// full lists stay in the report each layer points to.
const (
	maxLayerFindings   = 8
	maxLayerIndicators = 20
	// maxLayerCommands bounds the command layers of one report (a script
	// can hold dozens of command lines); all stay in its commands section.
	maxLayerCommands = 20
)

// buildChain returns the execution chain of a top-level report: the input
// file and every layer reached from it, in one tree. Child reports keep
// their own sections but get no chain of their own.
func buildChain(r *report.Report) *report.Layer {
	root := reportLayer(r, "", "input", "")
	root.Name = r.File.Name
	root.Location = ""
	number(root, "1")
	clearChains(r)
	return root
}

func clearChains(r *report.Report) {
	for _, c := range r.Children {
		if c.Report != nil {
			c.Report.Chain = nil
			clearChains(c.Report)
		}
	}
}

func number(l *report.Layer, id string) {
	l.ID = id
	for i, c := range l.Children {
		number(c, id+"."+strconv.Itoa(i+1))
	}
}

// reportLayer builds the layer of an analysed file and its sub-layers.
// path locates r among the children of the top-level report.
func reportLayer(r *report.Report, path, reachedBy, location string) *report.Layer {
	l := &report.Layer{Type: r.Format, Name: r.File.Name, SHA256: r.File.SHA256, Size: r.File.Size,
		ReachedBy: reachedBy, Location: location, Report: path, Verdict: r.Verdict}
	for _, f := range r.StaticFindings {
		l.Findings = appendLimited(l.Findings, f.Kind, maxLayerFindings)
	}
	for _, c := range r.Commands {
		if launched(r, c) {
			l.Findings = appendLimited(l.Findings, c.Kind, maxLayerFindings)
		}
	}

	// Indicators found in a decoded payload belong to that payload's layer.
	byEvidence := map[string][]string{}
	var own []string
	for _, i := range r.Indicators {
		if !networkIndicator(i.Type) {
			continue
		}
		placed := false
		for _, o := range i.Occurrences {
			if strings.HasPrefix(o.EvidenceID, "payload-") {
				byEvidence[o.EvidenceID] = appendLimited(byEvidence[o.EvidenceID], i.Value, maxLayerIndicators)
				placed = true
			}
		}
		if !placed {
			own = appendLimited(own, i.Value, maxLayerIndicators)
		}
	}
	l.Indicators = own

	// A child imported through a structural feature (an altChunk) is
	// reached through that feature rather than as a generic embedded object.
	via := map[string]string{}
	for _, f := range r.StaticFindings {
		if f.Kind == "altchunk" && f.Target != "" {
			via[f.Target] = f.Kind
		}
	}

	// Child reports, matched to the artifact that describes the same file.
	covered := map[string]bool{}
	for i, c := range r.Children {
		if c.Report == nil {
			continue
		}
		cp := strconv.Itoa(i)
		if path != "" {
			cp = path + "." + cp
		}
		reached := c.Source
		if v := via[c.Name]; v != "" {
			reached = v
		}
		cl := reportLayer(c.Report, cp, reached, c.Name)
		for j, a := range r.Artifacts {
			if a.SHA256 == c.Report.File.SHA256 && !covered[a.SHA256] {
				cl.Ref = fmt.Sprintf("artifact-%d", j+1)
				if a.FileType != "" {
					cl.Type = a.FileType
				}
				break
			}
		}
		covered[c.Report.File.SHA256] = true
		l.Children = append(l.Children, cl)
	}

	// Decoded payloads, nested along derived_from; a payload decoded from
	// a command hangs under that command's layer.
	payloads := map[string]*report.Layer{}
	commands := map[string]*report.Layer{}
	for _, c := range r.Commands {
		if len(commands) == maxLayerCommands {
			break
		}
		if !launched(r, c) {
			continue
		}
		cl := commandLayer(r, c.ID, path)
		commands[c.ID] = cl
		l.Children = append(l.Children, cl)
	}
	for _, p := range r.DecodedPayloads {
		pl := &report.Layer{Type: payloadType(p), Name: p.Kind, SHA256: p.SHA256, Size: int64(p.Size),
			ReachedBy: "decoded_payload", Ref: p.ID, Report: path, Indicators: byEvidence[p.ID]}
		payloads[p.ID] = pl
		if p.SHA256 != "" {
			covered[p.SHA256] = true
		}
	}
	for _, p := range r.DecodedPayloads {
		pl := payloads[p.ID]
		switch {
		case payloads[p.DerivedFrom] != nil && p.DerivedFrom != p.ID:
			parent := payloads[p.DerivedFrom]
			parent.Children = append(parent.Children, pl)
		case strings.HasPrefix(p.DerivedFrom, "command-"):
			cl := commands[p.DerivedFrom]
			if cl == nil {
				cl = commandLayer(r, p.DerivedFrom, path)
				commands[p.DerivedFrom] = cl
				l.Children = append(l.Children, cl)
			}
			cl.Children = append(cl.Children, pl)
		default:
			l.Children = append(l.Children, pl)
		}
	}

	// Other artifacts: files written by the code, objects that are not
	// documents (executables, shortcuts), decoded files.
	for j, a := range r.Artifacts {
		key := a.SHA256
		if key == "" {
			key = "path:" + a.Path // content not available (simulated download)
		}
		if covered[key] {
			continue
		}
		covered[key] = true
		typ := a.FileType
		if typ == "" {
			typ = "data"
		}
		l.Children = append(l.Children, &report.Layer{Type: typ, Name: a.Name, SHA256: a.SHA256, Size: int64(a.Size),
			ReachedBy: artifactReach(a.Discovery), Location: a.Path, Ref: fmt.Sprintf("artifact-%d", j+1), Report: path})
	}
	return l
}

// launched reports whether a command was run (emulated) or produced a
// payload; lines of a script that only mention a launcher are not launches.
func launched(r *report.Report, c report.Command) bool {
	return !strings.HasPrefix(c.Execution, "not executed") || derives(r, c.ID)
}

// derives reports whether a decoded payload comes from the entry id.
func derives(r *report.Report, id string) bool {
	for _, p := range r.DecodedPayloads {
		if p.DerivedFrom == id {
			return true
		}
	}
	return false
}

func commandLayer(r *report.Report, id, path string) *report.Layer {
	l := &report.Layer{Type: "command", ReachedBy: "command", Ref: id, Report: path}
	for _, c := range r.Commands {
		if c.ID == id {
			l.Name = c.Kind
			l.Location = c.CommandLine
		}
	}
	return l
}

func payloadType(p report.DecodedPayload) string {
	switch {
	case p.FileType != "":
		return p.FileType
	case p.Language != "":
		return p.Language
	}
	return p.Category
}

// artifactReach names how an artifact was reached, in chain terms.
func artifactReach(discovery string) string {
	switch discovery {
	case "virtual_file", "observed", "":
		return "written_file"
	case "decoded", "decoded_payload", "shellcode_profile":
		return "decoded_payload"
	}
	return discovery
}

func networkIndicator(t string) bool {
	return t == "url" || t == "domain" || t == "ipv4"
}

func appendLimited(s []string, v string, n int) []string {
	if v == "" || len(s) >= n {
		return s
	}
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
