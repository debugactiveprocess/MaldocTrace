package maldoctrace

import (
	"strings"
	"testing"
)

func vbaCommands(code string) []string {
	r := AnalyzeVBA(code, "jump.bas", Options{})
	var out []string
	for _, c := range r.Commands {
		out = append(out, c.CommandLine)
	}
	return out
}

// Obfuscators shuffle a procedure into blocks chained by GoTo; the commands
// must come out in execution order, and code after an unconditional GoTo is
// skipped.
func TestGoToFollowsLabels(t *testing.T) {
	code := `Sub AutoOpen()
GoTo L2
L1:
Shell "cmd /c second"
GoTo Done
L2:
Shell "cmd /c first"
GoTo L1
Shell "cmd /c never"
Done:
End Sub`
	got := strings.Join(vbaCommands(code), "|")
	if got != "cmd /c first|cmd /c second" {
		t.Fatalf("commands=%q", got)
	}
}

// A GoTo inside an If or a loop leaves the block for a label of the
// enclosing procedure body; line numbers are labels too.
func TestGoToOutOfNestedBlocksAndLineNumbers(t *testing.T) {
	code := `Sub AutoOpen()
10 i = 0
20 i = i + 1
If i < 3 Then GoTo 20
For j = 1 To 10
If j = 2 Then
GoTo 40
End If
Next
30 Shell "cmd /c never"
40 Shell "cmd /c n=" & i & " j=" & j
End Sub`
	got := strings.Join(vbaCommands(code), "|")
	if got != "cmd /c n=3 j=2" {
		t.Fatalf("commands=%q", got)
	}
}

// An endless GoTo loop is bounded like any other loop.
func TestGoToLoopIsBounded(t *testing.T) {
	code := "Sub AutoOpen()\nTop:\nx = x + 1\nGoTo Top\nEnd Sub"
	r := AnalyzeVBA(code, "loop.bas", Options{})
	found := false
	for _, n := range r.Diagnostics {
		if strings.Contains(n.Message, "loop iteration limit") {
			found = true
		}
	}
	if !found {
		t.Fatalf("diagnostics=%+v", r.Diagnostics)
	}
}

// Err.Raise reaches the "On Error GoTo" handler, where some droppers hide
// the payload so that an emulator ignoring errors never sees it.
func TestErrRaiseJumpsToHandler(t *testing.T) {
	code := `Sub AutoOpen()
On Error GoTo Handler
Err.Raise 13
Shell "cmd /c skipped"
Exit Sub
Handler:
Shell "cmd /c from handler"
Resume Done
Done:
Shell "cmd /c after resume"
End Sub
Sub Other()
Err.Raise 5
End Sub`
	got := strings.Join(vbaCommands(code), "|")
	if got != "cmd /c from handler|cmd /c after resume" {
		t.Fatalf("commands=%q", got)
	}
}

// The handler of a procedure does not catch Err.Raise after On Error GoTo 0,
// and a GoTo to a missing label stops the procedure with a note.
func TestOnErrorGoToZeroAndMissingLabel(t *testing.T) {
	code := `Sub AutoOpen()
On Error GoTo H
On Error GoTo 0
Err.Raise 1
Shell "cmd /c continues"
GoTo Nowhere
Shell "cmd /c never"
Exit Sub
H:
Shell "cmd /c handler"
End Sub`
	r := AnalyzeVBA(code, "zero.bas", Options{})
	var got []string
	for _, c := range r.Commands {
		got = append(got, c.CommandLine)
	}
	if strings.Join(got, "|") != "cmd /c continues" {
		t.Fatalf("commands=%q", got)
	}
	found := false
	for _, n := range r.Diagnostics {
		if strings.Contains(n.Message, "GoTo target label not found: Nowhere") {
			found = true
		}
	}
	if !found {
		t.Fatalf("diagnostics=%+v", r.Diagnostics)
	}
}
