package runtime

import (
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/vba/lexer"
)

var zeroPos lexer.Pos

// The in-place character helpers must give what []rune slicing gave, for ASCII
// (cached path), non-ASCII and invalid UTF-8 text.
func TestStringBuiltinsMatchRuneSlicing(t *testing.T) {
	rt := &Interp{}
	inputs := []string{
		"", "abc", strings.Repeat("QUJD", 200),
		"ação €uro ü", strings.Repeat("ção", 120), "a\xffb\xfec",
	}
	for _, s := range inputs {
		rr := []rune(s)
		if got := builtinLen(rt, []Value{VString(s)}, zeroPos).Int; got != int64(len(rr)) {
			t.Fatalf("Len(%q) = %d, want %d", s, got, len(rr))
		}
		for start := int64(0); start <= int64(len(rr))+2; start++ {
			for ln := int64(-1); ln <= 4; ln++ {
				args := []Value{VString(s), VInt(start)}
				if ln >= 0 {
					args = append(args, VInt(ln))
				}
				st := max(start, 1) - 1
				want := ""
				if st < int64(len(rr)) {
					end := int64(len(rr))
					if ln >= 0 && st+ln < end {
						end = st + ln
					}
					want = string(rr[st:end])
				}
				if got := builtinMid(rt, args, zeroPos).Str; got != want {
					t.Fatalf("Mid(%q,%d,%d) = %q, want %q", s, start, ln, got, want)
				}
			}
			n := min(start, int64(len(rr)))
			if got := builtinLeft(rt, []Value{VString(s), VInt(start)}, zeroPos).Str; got != string(rr[:n]) {
				t.Fatalf("Left(%q,%d) = %q", s, start, got)
			}
			if got := builtinRight(rt, []Value{VString(s), VInt(start)}, zeroPos).Str; got != string(rr[int64(len(rr))-n:]) {
				t.Fatalf("Right(%q,%d) = %q", s, start, got)
			}
		}
	}
	if got := builtinInStr(rt, []Value{VInt(3), VString("ação ação"), VString("ção")}, zeroPos).Int; got != 7 {
		t.Fatalf("InStr = %d", got)
	}
}

// In-place appends must never change a string that is already visible.
func TestConcatKeepsEarlierStrings(t *testing.T) {
	rt := &Interp{}
	s := strings.Repeat("a", 300)
	var snaps []string
	for i := 0; i < 2000; i++ {
		s = rt.concat(s, string(rune('b'+i%20)))
		if i%97 == 0 {
			snaps = append(snaps, s)
		}
	}
	branch := rt.concat(snaps[3], "X") // appends after an older snapshot
	again := rt.concat(snaps[3], "Y")
	if branch[len(branch)-1] != 'X' || again[len(again)-1] != 'Y' || len(branch) != len(snaps[3])+1 {
		t.Fatalf("branch %q / %q", branch[len(branch)-3:], again[len(again)-3:])
	}
	ref := strings.Repeat("a", 300)
	for i := 0; i < 2000; i++ {
		ref += string(rune('b' + i%20))
		if i%97 == 0 && snaps[0] != "" {
			if snaps[i/97] != ref {
				t.Fatalf("snapshot %d changed", i/97)
			}
		}
	}
	if s != ref {
		t.Fatal("final string differs")
	}
}
