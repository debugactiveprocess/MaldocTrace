package export

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// stixTime formats a timestamp as STIX requires (UTC, millisecond precision).
func stixTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// canonical renders a value as compact JSON without HTML escaping, the form
// used to derive deterministic SCO IDs.
func canonical(v any) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

func scoID(typ string, contributing any) string {
	return typ + "--" + uuid5(stixNS, canonical(contributing))
}

// stixString quotes a value for a STIX pattern.
func stixString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

type obj = map[string]any

// STIX returns the report as a STIX 2.1 bundle: a malware-analysis object
// for the run, file observables for the input and every layer of the
// execution chain, process observables for launched commands, URL, domain
// and IPv4 observables, indicators with patterns, and relationships that
// follow the chain. now is the export time.
func STIX(r *report.Report, now time.Time) map[string]any {
	ts := stixTime(now)
	var objects []obj
	seen := map[string]bool{}
	add := func(o obj) string {
		id := o["id"].(string)
		if !seen[id] {
			seen[id] = true
			objects = append(objects, o)
		}
		return id
	}
	// SDOs and SROs get random (v4) IDs, as STIX recommends; keyed so that
	// one indicator or relationship is emitted once.
	sdoIDs := map[string]string{}
	sdoID := func(typ, key string) (string, bool) {
		if id, ok := sdoIDs[typ+" "+key]; ok {
			return id, false
		}
		id := typ + "--" + uuid4()
		sdoIDs[typ+" "+key] = id
		return id, true
	}
	var scoRefs []string
	addSCO := func(o obj) string {
		id := add(o)
		if !contains(scoRefs, id) {
			scoRefs = append(scoRefs, id)
		}
		return id
	}
	// Links between observables use the generic related-to type (STIX
	// suggests no specific type between SCOs); the description carries
	// the meaning: contains, drops, executes, derived-from.
	relate := func(src, typ, dst, description string) {
		if src == "" || dst == "" || src == dst {
			return
		}
		id, fresh := sdoID("relationship", src+" "+typ+" "+dst)
		if !fresh {
			return
		}
		add(obj{"type": "relationship", "spec_version": "2.1", "id": id,
			"created": ts, "modified": ts, "relationship_type": "related-to", "source_ref": src, "target_ref": dst,
			"description": typ + ": " + description})
	}
	byID := map[string]obj{}
	malicious := r.Verdict == "malicious" || r.Verdict == "suspicious"
	indicator := func(name, pattern string, confidence int, types []string, description string) {
		id, fresh := sdoID("indicator", pattern)
		if !fresh {
			return
		}
		o := obj{"type": "indicator", "spec_version": "2.1", "id": id,
			"created": ts, "modified": ts, "name": name, "pattern": pattern, "pattern_type": "stix",
			"valid_from": ts, "indicator_types": types, "confidence": confidence}
		if description != "" {
			o["description"] = description
		}
		add(o)
	}

	// The chain: files (by SHA-256) and commands (process command lines).
	all, parent := layers(r.Chain)
	ids := map[*report.Layer]string{}
	for _, l := range all {
		switch {
		case l.SHA256 != "":
			o := obj{"type": "file", "spec_version": "2.1", "id": scoID("file", obj{"hashes": obj{"SHA-256": l.SHA256}}),
				"hashes": obj{"SHA-256": l.SHA256}}
			if l.Size > 0 {
				o["size"] = l.Size
			}
			if isFileName(l) {
				o["name"] = l.Name
			}
			ids[l] = addSCO(o)
			if byID[ids[l]] == nil {
				byID[ids[l]] = o
			}
			if malicious {
				conf := 50
				if l.Verdict == "malicious" || l.Verdict == "" && r.Verdict == "malicious" {
					conf = 85
				}
				indicator(firstNonEmpty(nameIf(l), l.Type)+" ("+l.Type+")", "[file:hashes.'SHA-256' = "+stixString(l.SHA256)+"]",
					conf, []string{"malicious-activity"}, "layer "+l.ID+" of the execution chain, reached by "+l.ReachedBy)
			}
		case l.ReachedBy == "command" && l.Location != "":
			// Process IDs must be random (UUIDv4); one per command line.
			id, _ := sdoID("process", l.Location)
			ids[l] = addSCO(obj{"type": "process", "spec_version": "2.1", "id": id, "command_line": l.Location})
		}
	}
	for _, l := range all {
		p := parent[l]
		if p == nil {
			continue
		}
		src, dst := ids[p], ids[l]
		if src == "" {
			// A payload decoded from a command hangs under the command;
			// link it to the nearest ancestor with an object.
			for q := parent[p]; q != nil && src == ""; q = parent[q] {
				src = ids[q]
			}
		}
		desc := "layer " + l.ID + " reached by " + l.ReachedBy
		if l.Location != "" && l.ReachedBy != "command" {
			desc += " at " + l.Location
		}
		switch typ := relation(l.ReachedBy); typ {
		case "derived-from":
			relate(dst, typ, src, desc)
		case "contains":
			relate(src, typ, dst, desc)
			if p := byID[src]; p != nil && p["type"] == "file" && strings.HasPrefix(dst, "file--") {
				refs, _ := p["contains_refs"].([]string)
				if !contains(refs, dst) {
					p["contains_refs"] = append(refs, dst)
				}
			}
		default:
			relate(src, typ, dst, desc)
		}
	}

	// Network indicators.
	for _, n := range networkIOCs(r) {
		var sco obj
		var pattern string
		switch n.Type {
		case "url":
			sco = obj{"type": "url", "spec_version": "2.1", "id": scoID("url", obj{"value": n.Value}), "value": n.Value}
			pattern = "[url:value = " + stixString(n.Value) + "]"
		case "domain":
			sco = obj{"type": "domain-name", "spec_version": "2.1", "id": scoID("domain-name", obj{"value": n.Value}), "value": n.Value}
			pattern = "[domain-name:value = " + stixString(n.Value) + "]"
		case "ipv4":
			sco = obj{"type": "ipv4-addr", "spec_version": "2.1", "id": scoID("ipv4-addr", obj{"value": n.Value}), "value": n.Value}
			pattern = "[ipv4-addr:value = " + stixString(n.Value) + "]"
		}
		addSCO(sco)
		conf, types := 30, []string{"anomalous-activity"}
		if n.Behavioral {
			conf, types = 85, []string{"malicious-activity"}
		}
		indicator(n.Type+" "+n.Value, pattern, conf, types, "found by "+strings.Join(n.Discoveries, ", "))
	}

	// The analysis itself.
	kinds, cves := findingsAndCVEs(r)
	result := map[string]string{"malicious": "malicious", "suspicious": "suspicious", "clean": "benign"}[r.Verdict]
	if result == "" {
		result = "unknown"
	}
	ma := obj{"type": "malware-analysis", "spec_version": "2.1", "id": "malware-analysis--" + uuid4(),
		"created": ts, "modified": ts, "product": "maldoctrace", "version": r.ToolVersion, "result": result,
		"analysis_started": stixTime(now.Add(-time.Duration(r.DurationMs) * time.Millisecond)), "analysis_ended": ts,
		"analysis_sco_refs": scoRefs}
	if root := ids[r.Chain]; root != "" {
		ma["sample_ref"] = root
	}
	if len(kinds) > 0 {
		ma["labels"] = kinds
	}
	var refs []obj
	for _, c := range cves {
		refs = append(refs, obj{"source_name": "cve", "external_id": c})
	}
	if len(refs) > 0 {
		ma["external_references"] = refs
	}
	objects = append([]obj{ma}, objects...)

	list := make([]any, len(objects))
	for i, o := range objects {
		list[i] = o
	}
	return map[string]any{"type": "bundle", "id": "bundle--" + uuid4(), "objects": list}
}

func nameIf(l *report.Layer) string {
	if isFileName(l) {
		return l.Name
	}
	return ""
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
