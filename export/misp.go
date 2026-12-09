package export

import (
	"strconv"
	"strings"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// MISP object templates (github.com/MISP/misp-objects).
const (
	mispFileTemplate       = "688c46fb-5edb-40a3-8273-1af7923e2215"
	mispFileTemplateVer    = "25"
	mispProcessTemplate    = "02aeef94-ac23-455c-addb-731757ceafb5"
	mispProcessTemplateVer = "10"
)

// MISP returns the report as a MISP event (the JSON accepted by the event
// import): a file object per layer of the execution chain (linked with
// contains, drops, derived-from and executes references), a process object
// per launched command, attributes for URLs, domains and IPv4 addresses, a
// vulnerability attribute per CVE, and tags for the verdict, the findings
// and the CVEs. now is the export time.
func MISP(r *report.Report, now time.Time) map[string]any {
	event := obj{
		"uuid":            uuid4(),
		"info":            "MaldocTrace " + r.ToolVersion + ": " + r.Verdict + " - " + r.File.Name,
		"date":            now.UTC().Format("2006-01-02"),
		"timestamp":       strconv.FormatInt(now.Unix(), 10),
		"threat_level_id": map[string]string{"malicious": "1", "suspicious": "2", "clean": "3"}[r.Verdict],
		"analysis":        "2",
		"distribution":    "0",
		"published":       false,
	}
	if event["threat_level_id"] == "" {
		event["threat_level_id"] = "4"
	}

	attr := func(typ, category, relation, value string, toIDs bool, comment string) obj {
		a := obj{"uuid": uuid4(), "type": typ, "category": category, "value": value, "to_ids": toIDs, "distribution": "5"}
		if relation != "" {
			a["object_relation"] = relation
		}
		if comment != "" {
			a["comment"] = comment
		}
		return a
	}

	// The chain: one file object per distinct file, one process object per
	// command, references along the chain.
	all, parent := layers(r.Chain)
	objUUID := map[*report.Layer]string{}
	bySHA := map[string]string{}
	var objects []obj
	byUUID := map[string]obj{}
	malicious := r.Verdict == "malicious" || r.Verdict == "suspicious"
	for _, l := range all {
		switch {
		case l.SHA256 != "":
			if u := bySHA[l.SHA256]; u != "" {
				objUUID[l] = u
				continue
			}
			category := "Payload delivery"
			switch l.ReachedBy {
			case "written_file", "decoded_payload":
				category = "Artifacts dropped"
			}
			var attrs []any
			if isFileName(l) {
				attrs = append(attrs, attr("filename", category, "filename", l.Name, false, ""))
			}
			attrs = append(attrs, attr("sha256", category, "sha256", l.SHA256, malicious, ""))
			if l.Size > 0 {
				attrs = append(attrs, attr("size-in-bytes", "Other", "size-in-bytes", strconv.FormatInt(l.Size, 10), false, ""))
			}
			if l.ReachedBy == "written_file" && l.Location != "" {
				attrs = append(attrs, attr("text", "Other", "fullpath", l.Location, false, ""))
			}
			o := obj{"uuid": uuid4(), "name": "file", "meta-category": "file", "template_uuid": mispFileTemplate,
				"template_version": mispFileTemplateVer, "distribution": "5",
				"comment": layerComment(l), "Attribute": attrs}
			objUUID[l] = o["uuid"].(string)
			bySHA[l.SHA256] = objUUID[l]
			byUUID[objUUID[l]] = o
			objects = append(objects, o)
		case l.ReachedBy == "command" && l.Location != "":
			o := obj{"uuid": uuid4(), "name": "process", "meta-category": "misc", "template_uuid": mispProcessTemplate,
				"template_version": mispProcessTemplateVer, "distribution": "5", "comment": layerComment(l),
				"Attribute": []any{attr("text", "Other", "command-line", l.Location, false, "")}}
			objUUID[l] = o["uuid"].(string)
			byUUID[objUUID[l]] = o
			objects = append(objects, o)
		}
	}
	for _, l := range all {
		p := parent[l]
		if p == nil || objUUID[l] == "" {
			continue
		}
		src := objUUID[p]
		for q := parent[p]; src == "" && q != nil; q = parent[q] {
			src = objUUID[q]
		}
		dst := objUUID[l]
		typ := relation(l.ReachedBy)
		if typ == "derived-from" {
			src, dst = dst, src
		}
		if src == "" || dst == "" || src == dst {
			continue
		}
		o := byUUID[src]
		refs, _ := o["ObjectReference"].([]any)
		o["ObjectReference"] = append(refs, obj{"uuid": uuid4(), "referenced_uuid": dst, "relationship_type": typ})
	}
	list := make([]any, len(objects))
	for i, o := range objects {
		list[i] = o
	}
	event["Object"] = list

	// Network indicators and CVEs as attributes.
	var attrs []any
	for _, n := range networkIOCs(r) {
		typ := map[string]string{"url": "url", "domain": "domain", "ipv4": "ip-dst"}[n.Type]
		attrs = append(attrs, attr(typ, "Network activity", "", n.Value, n.Behavioral, "found by "+strings.Join(n.Discoveries, ", ")))
	}
	kinds, cves := findingsAndCVEs(r)
	for _, c := range cves {
		attrs = append(attrs, attr("vulnerability", "External analysis", "", c, false, "named by a finding"))
	}
	event["Attribute"] = attrs

	tags := []any{obj{"name": `maldoctrace:verdict="` + r.Verdict + `"`}}
	for _, k := range kinds {
		tags = append(tags, obj{"name": `maldoctrace:finding="` + k + `"`})
	}
	for _, c := range cves {
		tags = append(tags, obj{"name": c})
	}
	event["Tag"] = tags
	return map[string]any{"Event": event}
}

func layerComment(l *report.Layer) string {
	c := "layer " + l.ID + " (" + l.Type + "), reached by " + l.ReachedBy
	if l.Verdict != "" {
		c += ", verdict " + l.Verdict
	}
	return c
}
