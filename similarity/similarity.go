// Package similarity computes a hash of code after normalisation, so that
// two samples produced by one builder or campaign hash alike even though
// each carries its own random identifiers, split strings and junk code.
//
// The code is tokenised, comments and whitespace are dropped, string and
// number literals become placeholders, constant expressions (Chr(104) & "t",
// 3 + 4) are folded into one literal, user-chosen identifiers are renamed,
// declarations and never-read literal assignments are removed, and the code
// is cut into blocks (procedures) whose order does not matter.
//
// Two values come out: Hash, which is equal only when the normalised code is
// the same, and SimHash, a 64-bit locality-sensitive hash whose Hamming
// distance (see Distance) is small for code that differs in a few statements.
package similarity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"math/bits"
	"sort"
	"strconv"
	"strings"
)

// Algorithm names the normalisation; it changes when hashes stop being
// comparable with those of an earlier release.
const Algorithm = "mdt-code-1"

// MinTokens is the least normalised code worth hashing: below it, unrelated
// samples collide.
const MinTokens = 16

// Lang selects the tokeniser and the normalisation rules.
type Lang int

const (
	VBA        Lang = iota // VBA and VBScript
	JScript                // JScript and JavaScript
	PowerShell             // PowerShell
	XLM                    // Excel 4.0 macro formulas, one per line
)

// LangOf maps a language or format name used in reports to a Lang.
func LangOf(name string) (Lang, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "vba", "vbscript", "vbs":
		return VBA, true
	case "jscript", "javascript", "js":
		return JScript, true
	case "powershell", "ps1":
		return PowerShell, true
	case "xlm":
		return XLM, true
	}
	return 0, false
}

// Result is the similarity hash of one unit of code or of a Set.
type Result struct {
	// Hash is the SHA-256 (hex) of the normalised code, or "" when there
	// are fewer than MinTokens tokens.
	Hash string
	// SimHash is the locality-sensitive hash; meaningful when Hash is set.
	SimHash uint64
	// Tokens and Blocks count what was hashed.
	Tokens int
	Blocks int
}

// OK reports whether there was enough code to hash.
func (r Result) OK() bool { return r.Hash != "" }

// SimHashHex is SimHash as 16 hex digits.
func (r Result) SimHashHex() string { return fmt.Sprintf("%016x", r.SimHash) }

// Distance is the number of differing bits between two SimHash values:
// 0 for the same normalised code, a few bits for near copies, around 32
// for unrelated code.
func Distance(a, b uint64) int { return bits.OnesCount64(a ^ b) }

// ParseSimHash reads the hex form written by SimHashHex.
func ParseSimHash(s string) (uint64, error) { return strconv.ParseUint(s, 16, 64) }

// Code hashes one unit of code (a module, a script, a macro sheet).
func Code(lang Lang, src string) Result {
	var s Set
	return s.Add(lang, src)
}

// Set accumulates the blocks of several units (the modules of a project) so
// that the result does not depend on how the code is spread over them.
type Set struct {
	blocks []block
}

// block is one normalised procedure: its exact form, and the statements
// used as SimHash features.
type block struct {
	exact    string
	features []string
	tokens   int
}

// Add normalises a unit, adds its blocks to the set and returns the hash of
// that unit alone.
func (s *Set) Add(lang Lang, src string) Result {
	bs := normalise(lang, src)
	s.blocks = append(s.blocks, bs...)
	return hashBlocks(bs)
}

// Result is the hash of every block added so far.
func (s *Set) Result() Result { return hashBlocks(s.blocks) }

func hashBlocks(bs []block) Result {
	var r Result
	hashes := make([]string, 0, len(bs))
	var weights [64]int
	for _, b := range bs {
		r.Tokens += b.tokens
		sum := sha256.Sum256([]byte(b.exact))
		hashes = append(hashes, hex.EncodeToString(sum[:]))
		for _, f := range b.features {
			h := fnv.New64a()
			h.Write([]byte(f))
			v := h.Sum64()
			for i := 0; i < 64; i++ {
				if v&(1<<uint(i)) != 0 {
					weights[i]++
				} else {
					weights[i]--
				}
			}
		}
	}
	r.Blocks = len(bs)
	if r.Tokens < MinTokens {
		return Result{Tokens: r.Tokens, Blocks: r.Blocks}
	}
	sort.Strings(hashes)
	sum := sha256.Sum256([]byte(Algorithm + "\n" + strings.Join(hashes, "\n")))
	r.Hash = hex.EncodeToString(sum[:])
	for i, w := range weights {
		if w > 0 {
			r.SimHash |= 1 << uint(i)
		}
	}
	return r
}

// --- tokens ----------------------------------------------------------------

// Token kinds. A user identifier is kind tkUser until the last step, which
// renames it; kept names (keywords, builtins, members) are tkWord.
const (
	tkWord = iota
	tkUser
	tkStr
	tkNum
	tkOp
	tkSep // statement separator
)

type token struct {
	kind int
	text string
}

func (t token) is(kind int, text string) bool { return t.kind == kind && t.text == text }

// operand reports whether the token can end an expression.
func (t token) operand() bool {
	return t.kind == tkStr || t.kind == tkNum || t.kind == tkUser || t.kind == tkWord || t.is(tkOp, ")") || t.is(tkOp, "]")
}

// statements splits a token stream at the separators, dropping empty ones.
func statements(ts []token) [][]token {
	var out [][]token
	var cur []token
	for _, t := range ts {
		if t.kind == tkSep {
			if len(cur) > 0 {
				out = append(out, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// uses counts the occurrences of each user identifier.
func uses(ts []token) map[string]int {
	n := map[string]int{}
	for _, t := range ts {
		if t.kind == tkUser {
			n[t.text]++
		}
	}
	return n
}

// literalOnly reports whether the tokens are literals and operators only: an
// expression with no call and no variable.
func literalOnly(ts []token) bool {
	if len(ts) == 0 {
		return false
	}
	for _, t := range ts {
		if t.kind != tkStr && t.kind != tkNum && !(t.kind == tkOp && t.text != ".") {
			return false
		}
	}
	return true
}

// render builds the two forms of a block: the exact one, where each user
// identifier is numbered by first use (so data flow counts), and the
// features, one per statement and per pair of adjacent statements, where
// every user identifier is the same placeholder.
func render(stmts [][]token) block {
	var b block
	names := map[string]int{}
	var exact strings.Builder
	plain := make([]string, 0, len(stmts))
	prev := ""
	for _, st := range stmts {
		var p strings.Builder
		for i, t := range st {
			if i > 0 {
				exact.WriteByte(' ')
				p.WriteByte(' ')
			}
			switch t.kind {
			case tkUser:
				id, ok := names[t.text]
				if !ok {
					id = len(names) + 1
					names[t.text] = id
				}
				exact.WriteString("I" + strconv.Itoa(id))
				p.WriteString("I")
			case tkStr:
				exact.WriteString("S")
				p.WriteString("S")
			case tkNum:
				exact.WriteString("N")
				p.WriteString("N")
			default:
				exact.WriteString(t.text)
				p.WriteString(t.text)
			}
		}
		exact.WriteByte('\n')
		line := p.String()
		if line == prev {
			// A statement repeated in a row adds no feature.
			continue
		}
		plain = append(plain, line)
		prev = line
		b.tokens += len(st)
	}
	b.exact = exact.String()
	for i, l := range plain {
		b.features = append(b.features, l)
		if i > 0 {
			b.features = append(b.features, plain[i-1]+"\n"+l)
		}
	}
	return b
}

// dedupe removes a statement that repeats the one before it.
func dedupe(stmts [][]token) [][]token {
	var out [][]token
	for _, st := range stmts {
		if n := len(out); n > 0 && sameTokens(out[n-1], st) {
			continue
		}
		out = append(out, st)
	}
	return out
}

func sameTokens(a, b []token) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func normalise(lang Lang, src string) []block {
	var groups [][][]token
	switch lang {
	case VBA:
		groups = normaliseVBA(src)
	case JScript:
		groups = normaliseJS(src)
	case PowerShell:
		groups = normalisePS(src)
	case XLM:
		groups = normaliseXLM(src)
	}
	var out []block
	for _, g := range groups {
		g = dedupe(g)
		if len(g) == 0 {
			continue
		}
		if b := render(g); b.tokens > 0 {
			out = append(out, b)
		}
	}
	return out
}

// --- shared lexing helpers -------------------------------------------------

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}
func isAlnum(c byte) bool { return isAlpha(c) || isDigit(c) }

// maxSource bounds the code normalised for one unit; builders that pad a
// module with megabytes of junk do not need all of it hashed.
const maxSource = 4 << 20

func clip(src string) string {
	if len(src) > maxSource {
		return src[:maxSource]
	}
	return src
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func sortStrings(s []string) { sort.Strings(s) }
