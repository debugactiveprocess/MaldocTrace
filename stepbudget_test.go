package maldoctrace

import (
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

func stepLimits(steps int, fixed bool) Options {
	return Options{RuntimeLimits: runtime.Limits{MaxSteps: steps, MaxLoopIterations: 100_000, MaxCallDepth: 200, FixedSteps: fixed}}
}

func hasDiag(diags []string, s string) bool {
	for _, d := range diags {
		if strings.Contains(d, s) {
			return true
		}
	}
	return false
}

// A decoder that is still building its payload when the budget runs out
// gets more steps, so the command at the end is reached; an explicit
// --max-steps stays a hard limit.
func TestAdaptiveStepBudgetExtendsProgressingRun(t *testing.T) {
	code := `Sub AutoOpen()
For i = 1 To 6000
s = s & Chr(65 + (i Mod 26))
Next
Shell "cmd /c echo " & Len(s)
End Sub`
	r := AnalyzeVBA(code, "decoder.bas", stepLimits(20_000, false))
	if len(r.Commands) != 1 || r.Commands[0].CommandLine != "cmd /c echo 6000" {
		t.Fatalf("adaptive: commands=%+v diags=%v", r.Commands, diagMessages(r))
	}
	if !hasDiag(diagMessages(r), "step budget extended") {
		t.Fatalf("missing extension note: %v", diagMessages(r))
	}
	r = AnalyzeVBA(code, "decoder.bas", stepLimits(20_000, true))
	if len(r.Commands) != 0 || !hasDiag(diagMessages(r), runtime.StepBudgetNote) {
		t.Fatalf("fixed: commands=%+v diags=%v", r.Commands, diagMessages(r))
	}
}

// A run that only loops, producing nothing new, stops at the base budget.
func TestAdaptiveStepBudgetStopsIdleLoop(t *testing.T) {
	code := `Sub AutoOpen()
For a = 1 To 1000
For b = 1 To 1000
x = a * b
Next
Next
Shell "cmd /c done"
End Sub`
	r := AnalyzeVBA(code, "spin.bas", stepLimits(20_000, false))
	if len(r.Commands) != 0 || hasDiag(diagMessages(r), "step budget extended") || !hasDiag(diagMessages(r), runtime.StepBudgetNote) {
		t.Fatalf("commands=%+v diags=%v", r.Commands, diagMessages(r))
	}
}

func diagMessages(r *report.Report) []string {
	var out []string
	for _, d := range r.Diagnostics {
		out = append(out, d.Message)
	}
	return out
}
