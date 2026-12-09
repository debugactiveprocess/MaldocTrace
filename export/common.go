// Package export converts an analysis report to threat-intelligence formats
// (STIX 2.1 bundles and MISP events) for import into MISP, OpenCTI,
// TheHive/Cortex and similar platforms. It only formats the report: nothing
// is sent anywhere, and values are kept raw (not defanged), as the formats
// expect.
package export

import (
	"crypto/rand"
	"crypto/sha1"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// uuid5 returns a name-based (SHA-1) UUID, so that the same file, URL or
// indicator gets the same ID in every export.
func uuid5(ns [16]byte, name string) string {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	var u [16]byte
	copy(u[:], h.Sum(nil))
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	return format(u)
}

// uuid4 returns a random UUID.
func uuid4() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	return format(u)
}

func format(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func parseUUID(s string) [16]byte {
	var u [16]byte
	s = strings.ReplaceAll(s, "-", "")
	for i := 0; i < 16; i++ {
		fmt.Sscanf(s[2*i:2*i+2], "%02x", &u[i])
	}
	return u
}

// stixNS is the namespace STIX 2.1 defines for deterministic SCO IDs.
var stixNS = parseUUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

// toolNS namespaces the other deterministic IDs of this tool.
var toolNS = parseUUID("6d1c7a6e-2f3b-5e1a-9c4d-6d616c646f63")

// netIOC is a network indicator gathered from every report of the tree.
type netIOC struct {
	Type, Value string
	// Behavioral is set when the value was observed in emulated behaviour
	// or a decoded payload, not only as a string in the file.
	Behavioral  bool
	Discoveries []string
}

// behavioral discoveries are values the code used or produced at run time.
var behavioral = map[string]bool{"observed": true, "emulated_call": true, "decoded_payload": true,
	"virtual_file": true, "script_payload": true, "decoded": true}

// networkIOCs returns the URLs, domains and IPv4 addresses of the report
// and its children, deduplicated, in first-seen order.
func networkIOCs(r *report.Report) []*netIOC {
	var out []*netIOC
	seen := map[string]*netIOC{}
	var walk func(*report.Report)
	walk = func(r *report.Report) {
		for _, i := range r.Indicators {
			if i.Type != "url" && i.Type != "domain" && i.Type != "ipv4" {
				continue
			}
			k := i.Type + "\x00" + i.Value
			n := seen[k]
			if n == nil {
				n = &netIOC{Type: i.Type, Value: i.Value}
				seen[k] = n
				out = append(out, n)
			}
			ds := []string{i.Discovery}
			for _, o := range i.Occurrences {
				ds = append(ds, o.Discovery)
			}
			for _, d := range ds {
				if d == "" {
					continue
				}
				if behavioral[d] {
					n.Behavioral = true
				}
				if !contains(n.Discoveries, d) {
					n.Discoveries = append(n.Discoveries, d)
				}
			}
		}
		for _, c := range r.Children {
			if c.Report != nil {
				walk(c.Report)
			}
		}
	}
	walk(r)
	return out
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// findingsAndCVEs returns the finding kinds and the CVE identifiers named by
// the findings of the report tree, sorted.
func findingsAndCVEs(r *report.Report) (kinds, cves []string) {
	var walk func(*report.Report)
	walk = func(r *report.Report) {
		for _, f := range r.StaticFindings {
			if !contains(kinds, f.Kind) {
				kinds = append(kinds, f.Kind)
			}
			for _, c := range cveRe.FindAllString(f.Detail+" "+f.Target, -1) {
				if !contains(cves, c) {
					cves = append(cves, c)
				}
			}
		}
		for _, c := range r.Children {
			if c.Report != nil {
				walk(c.Report)
			}
		}
	}
	walk(r)
	sort.Strings(kinds)
	sort.Strings(cves)
	return kinds, cves
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// relation names the link from a parent layer to a child layer.
func relation(reachedBy string) string {
	switch reachedBy {
	case "written_file":
		return "drops"
	case "decoded_payload":
		return "derived-from"
	case "command":
		return "executes"
	}
	return "contains"
}

// isFileName reports whether a layer's Name is a file name (decoded
// payloads are named by their kind instead).
func isFileName(l *report.Layer) bool {
	return l.Name != "" && l.ReachedBy != "decoded_payload" && l.ReachedBy != "command"
}

// layers returns the chain in depth-first order with each layer's parent.
func layers(root *report.Layer) (all []*report.Layer, parent map[*report.Layer]*report.Layer) {
	parent = map[*report.Layer]*report.Layer{}
	var walk func(*report.Layer)
	walk = func(l *report.Layer) {
		all = append(all, l)
		for _, c := range l.Children {
			parent[c] = l
			walk(c)
		}
	}
	if root != nil {
		walk(root)
	}
	return all, parent
}
