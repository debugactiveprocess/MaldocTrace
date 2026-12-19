package runtime

import (
	"context"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
	"github.com/debugactiveprocess/MaldocTrace/vba/lexer"
)

// Event records a simulated external action or an observed operation.
type Event struct {
	Receiver          string            `json:"receiver,omitempty"`
	Method            string            `json:"method,omitempty"`
	Arguments         []Argument        `json:"arguments,omitempty"`
	CallChain         []string          `json:"call_chain,omitempty"`
	LocationInherited bool              `json:"location_inherited,omitempty"`
	Type              string            `json:"type"`
	Module            string            `json:"module,omitempty"`
	Proc              string            `json:"proc,omitempty"`
	Line              int               `json:"line,omitempty"`
	Col               int               `json:"col,omitempty"`
	Raw               []string          `json:"raw,omitempty"`
	Resolved          []string          `json:"resolved,omitempty"`
	Simulated         bool              `json:"simulated"`
	Speculative       bool              `json:"speculative"`
	Extra             map[string]string `json:"extra,omitempty"`
}

// NamedCaller is implemented by simulated objects that understand named
// arguments (Name:=Value). names[i] is "" for a positional argument.
type NamedCaller interface {
	CallNamed(name string, args []Value, names []string) Value
}

// MethodModeler is implemented by simulated objects whose methods are
// recorded by the host but return a deliberately unknown value (for example
// ScriptControl.Run, whose result would require executing script code). Such
// calls are not reported as unsupported.
type MethodModeler interface{ ModelsMethod(name string) bool }

// IndexSetter is implemented by objects whose default member can be assigned
// with arguments: d(key) = value on a Scripting.Dictionary.
type IndexSetter interface{ SetIndexed(args []Value, v Value) }

// Host is the boundary between the interpreter and the virtual outside world.
// Implementations must not perform real effects.
type Host interface {
	CreateObject(progID string) Value
	GetObject(name string) Value
	Record(e *Event)
	Note(msg string)
}

// Limits bounds interpreter execution.
type Limits struct {
	MaxSteps          int
	MaxLoopIterations int
	MaxCallDepth      int
	// FixedSteps keeps MaxSteps as a hard limit (an explicit --max-steps);
	// otherwise the budget adapts to a run that is still progressing.
	FixedSteps bool
}

// DefaultLimits returns interpreter limits for interactive use. The step
// budget is generous on purpose: script loaders decode their next stage one
// character at a time (Mid/Asc/concatenation over hundreds of KB of Base64),
// which takes several million steps; the wall-clock timeout is the real bound.
func DefaultLimits() Limits {
	return Limits{MaxSteps: 10_000_000, MaxLoopIterations: 100_000, MaxCallDepth: 200}
}

// StepBudgetNote is the diagnostic recorded when the step budget runs out.
const StepBudgetNote = "max step budget reached"

type arrayData struct {
	lower int64
	elems []Value
}

// Interp is a per-module interpreter instance.
type Interp struct {
	ctx            context.Context
	halted         bool
	optionExplicit bool
	host           Host
	procs          map[string]*ast.Proc
	decls          map[string]*ast.Declare
	globals        map[string]Value
	arrays         map[string]*arrayData
	pointers       map[int64]pointerRef
	called         map[string]bool
	scopes         []map[string]Value
	withStack      []Value
	lim            Limits
	steps          int
	pool           *StepPool
	depth          int
	curModule      string
	curProc        string
	speculate      bool
	onErr          bool
	exited         bool
	// exitWhat is the block an Exit statement leaves ("for", "do",
	// "function", "sub", "property"; "" for End).
	exitWhat string
	// jumpLabel is the target of a pending GoTo (exitWhat "goto").
	jumpLabel string
	// errHandler is the label of the active "On Error GoTo" handler of the
	// current procedure; inHandler is set while it runs.
	errHandler string
	inHandler  bool
	classes    map[string]*classInfo
	clock      int // simulated seconds elapsed (Timer, Now)
	me         []*ClassInstance
	execDepth  int
	// speculateUnknown explores If branches with unresolved conditions.
	speculateUnknown bool
	notes            []string
	source           SourceProvider
	sourceVer        int
	reloads          int
	// isASCII cache for the last large string (see builtins_str.go).
	asciiPtr *byte
	asciiLen int
	asciiOK  bool
	// Append buffers of large concatenation results (see concat).
	concatBufs map[*byte][]byte
}

// New creates an interpreter for one module's parsed AST.
func New(mod *ast.Module, moduleName string, host Host, lim Limits) *Interp {
	defaults := DefaultLimits()
	if lim.MaxSteps <= 0 {
		lim.MaxSteps = defaults.MaxSteps
	}
	if lim.MaxLoopIterations <= 0 {
		lim.MaxLoopIterations = defaults.MaxLoopIterations
	}
	if lim.MaxCallDepth <= 0 {
		lim.MaxCallDepth = defaults.MaxCallDepth
	}
	rt := &Interp{
		host:      host,
		procs:     map[string]*ast.Proc{},
		decls:     map[string]*ast.Declare{},
		globals:   map[string]Value{},
		arrays:    map[string]*arrayData{},
		lim:       lim,
		curModule: moduleName,
	}
	for _, p := range mod.Procs {
		rt.procs[strings.ToLower(p.Name)] = p
	}
	for _, d := range mod.Decls {
		rt.decls[strings.ToLower(d.Name)] = d
	}
	for _, c := range mod.Classes {
		if rt.classes == nil {
			rt.classes = map[string]*classInfo{}
		}
		rt.classes[strings.ToLower(c.Name)] = newClassInfo(c)
	}
	return rt
}

// SetSpeculative makes If statements whose condition cannot be resolved
// run their first such branch, with its events marked speculative.
func (rt *Interp) SetSpeculative(on bool) { rt.speculateUnknown = on }

// StepExceeded reports whether the instruction budget is exhausted.
func (rt *Interp) StepExceeded() bool {
	if rt.pool != nil {
		return rt.pool.Used >= rt.pool.Max
	}
	return rt.steps >= rt.lim.MaxSteps
}

// StepPool is a step budget shared by every interpreter of one analysis (one
// per VBA module), so that a project with many modules cannot multiply the
// per-module budget into an unbounded run.
//
// An adaptive pool extends its budget when it runs out while the run is
// still making progress (new events recorded, larger strings or arrays
// built), up to maxStepExtensions times; a run that only loops stops at the
// base budget.
type StepPool struct {
	Used, Max int
	// Adaptive enables the extensions; Progress counts the events recorded
	// so far (nil: only string and array growth is measured).
	Adaptive bool
	Progress func() int
	// Extended is the number of extensions granted.
	Extended int

	base, growth     int
	nextCheck, lastP int
	recent           bool
}

// maxStepExtensions bounds an adaptive budget to five times its base.
const maxStepExtensions = 4

// stepWindows is the number of progress checkpoints per base budget.
const stepWindows = 10

func (p *StepPool) progress() int {
	n := p.growth
	if p.Progress != nil {
		n += p.Progress()
	}
	return n
}

// grew records the size of a string or array built by the program.
func (p *StepPool) grew(n int) {
	if p != nil && n > p.growth {
		p.growth = n
	}
}

// checkpoint notes, every window of steps, whether the run progressed in it.
func (p *StepPool) checkpoint() {
	if p.base == 0 {
		p.base = p.Max
		p.nextCheck = max(p.base/stepWindows, 1)
	}
	if p.Used < p.nextCheck {
		return
	}
	p.nextCheck += max(p.base/stepWindows, 1)
	cur := p.progress()
	p.recent = cur != p.lastP
	p.lastP = cur
}

// extend grants another base budget when the run is still progressing.
func (p *StepPool) extend() bool {
	if !p.Adaptive || p.Extended >= maxStepExtensions || p.base == 0 {
		return false
	}
	if !p.recent && p.progress() == p.lastP {
		return false
	}
	p.Extended++
	p.Max += p.base
	return true
}

// Take draws one step from the pool, extending an adaptive budget that
// ran out while the run was still progressing. It returns false when the
// budget is spent. It lets another interpreter (JScript) share the budget
// and its rules.
func (p *StepPool) Take() bool {
	p.checkpoint()
	if p.Used >= p.Max && !p.extend() {
		return false
	}
	p.Used++
	return true
}

// Grew records the size of a string or array built by the program, which
// counts as progress for an adaptive budget.
func (p *StepPool) Grew(n int) { p.grew(n) }

// SetStepPool makes the interpreter draw its steps from pool as well.
func (rt *Interp) SetStepPool(pool *StepPool) { rt.pool = pool }

// Steps returns the number of executed statements/expressions.
func (rt *Interp) Steps() int { return rt.steps }

// Notes returns accumulated uncertainty diagnostics.
func (rt *Interp) Notes() []string { return rt.notes }

func (rt *Interp) note(msg string) { rt.notes = appendUnique(rt.notes, msg) }

// RunModule executes module-level statements.
func (rt *Interp) RunModule(body []ast.Stmt) {
	rt.execBlock(body)
	rt.endBody()
}

// WasCalled reports whether a procedure of this module has already run.
func (rt *Interp) WasCalled(name string) bool { return rt.called[strings.ToLower(name)] }

// HasProc reports whether the module defines a procedure of that name.
func (rt *Interp) HasProc(name string) bool { return rt.lookupProc(name) != nil }

// CallProc invokes a named procedure with arguments.
func (rt *Interp) CallProc(name string, args []Value) Value {
	proc := rt.lookupProc(name)
	if proc == nil {
		return VUnknown
	}
	return rt.callProc(proc, args)
}

func (rt *Interp) setVar(name string, v Value) {
	name = strings.ToLower(name)
	for i := len(rt.scopes) - 1; i >= 0; i-- {
		if _, ok := rt.scopes[i][name]; ok {
			rt.scopes[i][name] = v
			return
		}
	}
	if _, ok := rt.globals[name]; ok || len(rt.scopes) == 0 {
		// A module-level (Dim/Public/Private) variable assigned inside a
		// procedure keeps its value after the procedure returns.
		rt.globals[name] = v
		return
	}
	rt.scopes[len(rt.scopes)-1][name] = v
}

func (rt *Interp) getVar(name string) (Value, bool) {
	name = strings.ToLower(name)
	for i := len(rt.scopes) - 1; i >= 0; i-- {
		if v, ok := rt.scopes[i][name]; ok {
			return v, true
		}
	}
	if v, ok := rt.globals[name]; ok {
		return v, true
	}
	return Value{}, false
}

func (rt *Interp) getArray(name string) (*arrayData, bool) {
	a, ok := rt.arrays[strings.ToLower(name)]
	return a, ok
}

func (rt *Interp) callProc(proc *ast.Proc, args []Value) Value {
	return rt.callProcRef(proc, args, nil)
}

// callProcRef invokes a procedure. argExprs, when given, are the caller's
// argument expressions: parameters not declared ByVal are ByRef in VBA, so a
// value assigned to such a parameter is written back to a plain variable
// passed in that position (e.g. "Set p = CreateObject(...)" in a helper Sub).
func (rt *Interp) callProcRef(proc *ast.Proc, args []Value, argExprs []ast.Expr) Value {
	if rt.halted {
		return NewUnknown("execution halted")
	}
	if rt.depth >= rt.lim.MaxCallDepth {
		rt.note("max call depth reached")
		return VUnknown
	}
	rt.depth++
	if rt.called == nil {
		rt.called = map[string]bool{}
	}
	rt.called[strings.ToLower(proc.Name)] = true
	savedProc := rt.curProc
	rt.curProc = proc.Name
	scope := map[string]Value{}
	scope[strings.ToLower(proc.Name)] = VEmpty
	for i, p := range proc.Params {
		if i < len(args) {
			scope[strings.ToLower(p.Name)] = args[i]
		} else {
			scope[strings.ToLower(p.Name)] = VEmpty
		}
	}
	rt.scopes = append(rt.scopes, scope)
	savedHandler, savedIn := rt.errHandler, rt.inHandler
	rt.errHandler, rt.inHandler = "", false
	rt.execBlock(proc.Body)
	rt.endBody()
	rt.exited = false
	rt.exitWhat = ""
	rt.errHandler, rt.inHandler = savedHandler, savedIn
	ret := VEmpty
	if proc.Kind == ast.ProcFunction || proc.Kind == ast.ProcProperty && proc.PropKind != "let" && proc.PropKind != "set" {
		if v, ok := scope[strings.ToLower(proc.Name)]; ok {
			ret = v
		}
	}
	rt.scopes = rt.scopes[:len(rt.scopes)-1]
	for i, p := range proc.Params {
		if p.ByVal || p.ParamArray || i >= len(argExprs) {
			continue
		}
		id, ok := argExprs[i].(*ast.Ident)
		if !ok {
			continue
		}
		low := strings.ToLower(id.Name)
		if rt.procs[low] != nil || rt.arrays[low] != nil {
			continue
		}
		if v, ok := scope[strings.ToLower(p.Name)]; ok {
			rt.setVar(id.Name, v)
		}
	}
	rt.curProc = savedProc
	rt.depth--
	return ret
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func (rt *Interp) event(e *Event) {
	e.Module = rt.curModule
	e.Proc = rt.curProc
	e.Speculative = rt.speculate
	if rt.host != nil {
		rt.host.Record(e)
	}
}

func (rt *Interp) posOf(e ast.Expr) lexer.Pos { return e.Pos() }

// __INTERP_EXEC__
