package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/similarity"
)

// clusterItem is one piece of hashed code: the code of a report, of a file
// found inside it, or of a script recovered from it.
type clusterItem struct {
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
	Part    string `json:"part,omitempty"` // child name or payload ID; empty for the file's own code
	Verdict string `json:"verdict,omitempty"`
	Hash    string `json:"hash"`
	SimHash string `json:"simhash"`
	Tokens  int    `json:"tokens"`
	sim     uint64
	root    string // SHA-256 of the top-level input
}

// cluster is a group of items with the same or near code.
type cluster struct {
	ID int `json:"id"`
	// Exact is set when every item has the same hash.
	Exact bool `json:"exact"`
	// Files is the number of distinct inputs in the group.
	Files int           `json:"files"`
	Items []clusterItem `json:"items"`
}

// runCluster groups analysed samples by code similarity. It reads the JSON
// or JSONL that analyze wrote; nothing is analysed again.
func runCluster(args []string) error {
	fs := flagSet("cluster")
	distance := fs.Int("distance", 6, "largest simhash distance (differing bits, 0-64) that still joins two pieces of code; 0 groups equal hashes only")
	payloads := fs.Bool("payloads", false, "also group the scripts recovered from the samples (decoded payloads), not only their own code")
	format := fs.String("format", "text", "output format: text or json")
	if _, err := parse(fs, args); err != nil {
		if err == flag.ErrHelp {
			return err
		}
		return usagef("%v", err)
	}
	if fs.NArg() == 0 {
		return usagef("cluster requires report files written by analyze --format json or jsonl (- for stdin)")
	}
	if *distance < 0 || *distance > 64 {
		return usagef("--distance must be between 0 and 64")
	}
	if *format != "text" && *format != "json" {
		return usagef("unknown --format %q", *format)
	}
	var items []clusterItem
	reports := 0
	for _, path := range fs.Args() {
		var in io.Reader = os.Stdin
		if path != "-" {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		// A JSON document or one per line: the decoder reads both.
		dec := json.NewDecoder(bufio.NewReaderSize(in, 1<<20))
		for {
			var r report.Report
			if err := dec.Decode(&r); err == io.EOF {
				break
			} else if err != nil {
				return fmt.Errorf("%s: not a MaldocTrace JSON report: %v", path, err)
			}
			reports++
			collectItems(&items, &r, &r, "", *payloads)
		}
	}
	clusters := clusterItems(items, *distance)
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Algorithm string    `json:"algorithm"`
			Distance  int       `json:"distance"`
			Reports   int       `json:"reports"`
			Hashed    int       `json:"hashed"`
			Clusters  []cluster `json:"clusters"`
		}{similarity.Algorithm, *distance, reports, len(items), clusters})
	}
	fmt.Printf("%d report(s), %d piece(s) of code hashed, %d cluster(s) with more than one file (simhash distance <= %d)\n", reports, len(items), len(clusters), *distance)
	for _, c := range clusters {
		kind := "near"
		if c.Exact {
			kind = "same code"
		}
		fmt.Printf("\nCluster %d: %d files (%s)\n", c.ID, c.Files, kind)
		for _, it := range c.Items {
			part := ""
			if it.Part != "" {
				part = " [" + it.Part + "]"
			}
			fmt.Printf("  %s  %s  %-10s %s%s\n", it.Hash[:16], it.SimHash, it.Verdict, it.SHA256, part)
		}
	}
	return nil
}

// collectItems gathers the hashed code of a report, of the reports of the
// files inside it and, when asked, of its recovered scripts.
func collectItems(items *[]clusterItem, top, r *report.Report, part string, payloads bool) {
	add := func(s *report.CodeSimilarity, part string) {
		if s == nil || s.Algorithm != similarity.Algorithm {
			return
		}
		sim, err := similarity.ParseSimHash(s.SimHash)
		if err != nil {
			return
		}
		*items = append(*items, clusterItem{File: top.File.Name, SHA256: top.File.SHA256, Part: part, Verdict: top.Verdict,
			Hash: s.Hash, SimHash: s.SimHash, Tokens: s.Tokens, sim: sim, root: top.File.SHA256})
	}
	add(r.CodeSimilarity, part)
	if payloads {
		for _, p := range r.DecodedPayloads {
			label := p.ID
			if part != "" {
				label = part + " " + p.ID
			}
			add(p.Similarity, label)
		}
	}
	for _, c := range r.Children {
		if c.Report == nil {
			continue
		}
		name := c.Name
		if part != "" {
			name = part + " > " + c.Name
		}
		collectItems(items, top, c.Report, name, payloads)
	}
}

// clusterItems joins items whose hashes are equal or whose simhashes are
// within the distance (single linkage), and returns the groups that span
// more than one input file, largest first.
func clusterItems(items []clusterItem, distance int) []cluster {
	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	byHash := map[string]int{}
	var reps []int // one item per distinct hash
	for i, it := range items {
		if j, ok := byHash[it.Hash]; ok {
			parent[find(i)] = find(j)
			continue
		}
		byHash[it.Hash] = i
		reps = append(reps, i)
	}
	if distance > 0 {
		for a := 0; a < len(reps); a++ {
			for b := a + 1; b < len(reps); b++ {
				// Code of very different sizes is not a near copy, whatever
				// the simhash says.
				x, y := items[reps[a]], items[reps[b]]
				if x.Tokens > 2*y.Tokens || y.Tokens > 2*x.Tokens {
					continue
				}
				if similarity.Distance(x.sim, y.sim) <= distance {
					parent[find(reps[a])] = find(reps[b])
				}
			}
		}
	}
	groups := map[int][]clusterItem{}
	for i, it := range items {
		groups[find(i)] = append(groups[find(i)], it)
	}
	var out []cluster
	for _, g := range groups {
		files := map[string]bool{}
		exact := true
		for _, it := range g {
			files[it.root] = true
			exact = exact && it.Hash == g[0].Hash
		}
		if len(files) < 2 {
			continue
		}
		sort.SliceStable(g, func(i, j int) bool {
			if g[i].Hash != g[j].Hash {
				return g[i].Hash < g[j].Hash
			}
			if g[i].SHA256 != g[j].SHA256 {
				return g[i].SHA256 < g[j].SHA256
			}
			return g[i].Part < g[j].Part
		})
		out = append(out, cluster{Exact: exact, Files: len(files), Items: g})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Files != out[j].Files {
			return out[i].Files > out[j].Files
		}
		return out[i].Items[0].Hash < out[j].Items[0].Hash
	})
	for i := range out {
		out[i].ID = i + 1
	}
	return out
}
