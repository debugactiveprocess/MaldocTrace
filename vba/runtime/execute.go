package runtime

import (
	"regexp"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
	"github.com/debugactiveprocess/MaldocTrace/vba/parser"
)

// maxExecuteDepth bounds nested Execute calls (code that executes code
// that executes code ...).
const maxExecuteDepth = 8

// SplitVBScriptStatements returns VBScript source with the statements that
// share a line (a : b : c) on separate lines. VBScript has no line labels,
// so "name:" at the start of a line is a call followed by a separator, not
// a label as it would be in VBA. Colons inside string literals and comments
// are kept.
func SplitVBScriptStatements(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	inStr, comment := false, false
	keep := singleLineIf(code, 0)
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '\n' || c == '\r':
			inStr, comment = false, false
			keep = singleLineIf(code, i+1)
		case keep:
			// "If c Then a : b : Exit Function": the statements after Then
			// all belong to the If, and the parser handles that line.
		case comment:
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '\'':
			comment = true
		case c == ':' && (i+1 >= len(code) || code[i+1] != '='):
			b.WriteByte('\n')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

var reSingleLineIf = regexp.MustCompile(`(?i)^[ \t]*(?:else)?if\b[^\r\n]*?\bthen[ \t]*[^ \t\r\n']`)

// singleLineIf reports whether the line starting at i is a single-line If
// (statements after Then on the same line).
func singleLineIf(code string, i int) bool {
	if i >= len(code) {
		return false
	}
	end := strings.IndexAny(code[i:], "\r\n")
	if end < 0 {
		end = len(code) - i
	}
	return reSingleLineIf.MatchString(code[i : i+end])
}

// isExecute reports a call to VBScript's Execute / ExecuteGlobal statement
// that the module does not define itself.
func (rt *Interp) isExecute(name string) bool {
	return (name == "execute" || name == "executeglobal") && rt.procs[name] == nil
}

// isEval reports a call to VBScript's Eval function that the module does
// not define itself.
func (rt *Interp) isEval(name string) bool {
	return name == "eval" && rt.procs[name] == nil
}

// evalString runs VBScript's Eval: the argument is parsed as one expression
// and evaluated in the current scope, so Eval("Step1") calls the Step1
// function and Eval("a = b") compares a with b.
func (rt *Interp) evalString(c *ast.Call, args []Value) Value {
	e, done := rt.callContext(c, args, "VBScript", "Eval")
	defer done()
	e.Type = "script_eval"
	e.Simulated = true
	e.Extra = map[string]string{"language": "VBScript"}
	rt.event(e)
	if len(args) != 1 || args[0].IsUnknown() {
		rt.note("Eval of an unresolved string not emulated")
		return NewUnknown("Eval of an unresolved string")
	}
	if rt.execDepth >= maxExecuteDepth {
		rt.note("Eval nesting limit reached")
		return NewUnknown("Eval nesting limit")
	}
	src := strings.TrimSpace(args[0].CoerceString())
	if src == "" || strings.ContainsAny(src, "\r\n") {
		return NewUnknown("Eval of a multi-line or empty string")
	}
	mod := parser.Parse("eval__result = " + src)
	if len(mod.Body) != 1 {
		return NewUnknown("Eval expression not parsed")
	}
	a, ok := mod.Body[0].(*ast.Assign)
	if !ok || a.RHS == nil {
		return NewUnknown("Eval expression not parsed")
	}
	rt.execDepth++
	defer func() { rt.execDepth-- }()
	return rt.eval(a.RHS)
}

// execute runs VBScript source built at run time, as Execute and
// ExecuteGlobal do: its procedures join the module and its statements run
// in the current scope (ExecuteGlobal: the global one).
func (rt *Interp) execute(name string, c *ast.Call, args []Value) Value {
	e, done := rt.callContext(c, args, "VBScript", name)
	defer done()
	e.Type = "script_execute_statement"
	e.Simulated = true
	e.Extra = map[string]string{"language": "VBScript"}
	rt.event(e)
	if len(args) != 1 || args[0].IsUnknown() {
		rt.note(name + " of an unresolved string not emulated")
		return VEmpty
	}
	if rt.execDepth >= maxExecuteDepth {
		rt.note(name + " nesting limit reached")
		return VEmpty
	}
	mod := parser.Parse(SplitVBScriptStatements(args[0].CoerceString()))
	for _, p := range mod.Procs {
		rt.procs[strings.ToLower(p.Name)] = p
	}
	for _, d := range mod.Decls {
		rt.decls[strings.ToLower(d.Name)] = d
	}
	rt.execDepth++
	defer func() { rt.execDepth-- }()
	scopes := rt.scopes
	if name == "executeglobal" {
		rt.scopes = nil
	}
	for _, s := range mod.Body {
		if rt.halted || rt.exited {
			break
		}
		rt.exec(s)
	}
	rt.scopes = scopes
	return VEmpty
}
