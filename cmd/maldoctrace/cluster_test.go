package main

import "testing"

func TestClusterItems(t *testing.T) {
	it := func(file, hash string, sim uint64, tokens int) clusterItem {
		return clusterItem{File: file, SHA256: file, Hash: hash, sim: sim, Tokens: tokens, root: file}
	}
	items := []clusterItem{
		it("a", "h1", 0x00ff, 100),
		it("b", "h1", 0x00ff, 100),  // same code as a
		it("c", "h2", 0x00fe, 110),  // one bit from a
		it("d", "h3", 0xff00, 100),  // unrelated
		it("e", "h4", 0x00ff, 5000), // same simhash, 50 times the code
		it("a", "h5", 0xf0f0, 100),  // second piece of a: alone
	}
	cs := clusterItems(items, 6)
	if len(cs) != 1 || cs[0].Files != 3 || cs[0].Exact || len(cs[0].Items) != 3 {
		t.Fatalf("clusters: %+v", cs)
	}
	cs = clusterItems(items, 0)
	if len(cs) != 1 || cs[0].Files != 2 || !cs[0].Exact {
		t.Fatalf("exact clusters: %+v", cs)
	}
}
