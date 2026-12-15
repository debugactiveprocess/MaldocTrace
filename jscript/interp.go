package jscript

import (
	"context"
	"fmt"
	goruntime "runtime"
	"sort"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Limits on what one script may build, so that hostile input cannot
// exhaust memory. They are far above what loaders need.
const (
	// maxStringLen bounds the length of one string, in code units.
	maxStringLen = 1 << 26
	// maxNest bounds the recursion of the evaluator (nested expressions,
	// statements and calls together).
	maxNest = 6000
	// maxQuitCalls is how many WScript.Quit calls are ignored.
	maxQuitCalls = 3
	// maxHostData bounds the string data passed to simulated objects.
	maxHostData = 32 << 20
	// maxEvalSource bounds the source text eval and Function parse.
	maxEvalSource = 8 << 20
	// maxEvalRecorded bounds the evaluated code kept in events.
	maxEvalRecorded = 32 << 20
	// workSteps is the step cost of one megabyte handled by a native
	// operation.
	workSteps = 16
	// memCheckEvery is the allocation volume between two checks of the
	// process heap.
	memCheckEvery = 128 << 20
	// maxHeapGrowth is how far the live heap may grow during one run.
	maxHeapGrowth = 1 << 30
	// maxEvalDepth bounds eval/Function code that evaluates code.
	maxEvalDepth = 32
	// maxEvalRecords bounds the evaluated sources kept for the report.
	maxEvalRecords = 64
	// maxNotes bounds the diagnostics of one run.
	maxNotes = 200
)

// EvalRecord is code the script ran through eval, the Function
// constructor, setTimeout with a string or document.write.
type EvalRecord struct {
	Code string
	Via  string // eval | Function | setTimeout | document.write | execScript
	Line int
}

type scope struct {
	vars   map[string]Value
	parent *scope
	// obj is the object of a with statement or the global object.
	obj    *Object
	isFunc bool
	arrow  bool // an arrow function: this comes from the enclosing function
	this   Value
}

type (
	throwSig struct{ v Value }
	haltSig  struct{}
)

type ctl uint8

const (
	ctlNone ctl = iota
	ctlBreak
	ctlContinue
	ctlReturn
)

// Interp runs JScript programs over a simulated host.
type Interp struct {
	host   runtime.Host
	lim    runtime.Limits
	pool   *runtime.StepPool
	ctx    context.Context
	steps  int
	halted bool

	global      *Object
	globalScope *scope
	scope       *scope

	objectProto, functionProto, arrayProto, stringProto *Object
	numberProto, booleanProto, dateProto, regexpProto   *Object
	errorProtos                                         map[string]*Object

	// Control flow state of the statement being executed.
	label string
	ret   Value

	callDepth int
	nest      int
	tryDepth  int
	evalDepth int

	module  string
	curFn   string
	prog    *Program
	lines   map[*Program][]int
	evalPos [2]int // line and column of the outermost eval call

	notes     []string
	noteSeen  map[string]bool
	limits    []string
	evals     []EvalRecord
	evalSeen  map[string]bool
	speculate bool
	// Speculative makes an if whose condition is unknown run its branch,
	// with the events recorded there marked speculative.
	Speculative bool

	allocated int
	worked    int
	hostBytes int
	quits     int
	missing   map[string]int // caught references to undefined names
	evalBytes int
	lastCheck int
	heapBase  uint64
	clock     float64 // simulated milliseconds since the start (Date, Sleep)
	rnd       uint64

	// pos and spans locate the call being made, for the events and
	// notes of native functions.
	pos   int
	spans [][2]int

	evalFn     *Object
	evalLang   string // language of recorded code that is not JScript
	regexpCtor *Object
	reCache    map[string]*regex
	reInW      *wstr
	reInS      string
	reInText   string
	reInOffs   []int
	onloadRan  bool

	concatBufs map[*byte][]byte
	comCache   map[runtime.Object]*Object
	timers     []timer
	inTimers   bool
	document   *domDocument
}

// New creates an interpreter bound to an emulation host.
func New(host runtime.Host, lim runtime.Limits) *Interp {
	def := runtime.DefaultLimits()
	if lim.MaxSteps <= 0 {
		lim.MaxSteps = def.MaxSteps
	}
	if lim.MaxCallDepth <= 0 {
		lim.MaxCallDepth = def.MaxCallDepth
	}
	rt := &Interp{host: host, lim: lim, module: "Script", lines: map[*Program][]int{}, rnd: 0x2545F4914F6CDD1D}
	rt.setupGlobals()
	return rt
}

// SetContext makes the run stop when ctx is cancelled.
func (rt *Interp) SetContext(ctx context.Context) { rt.ctx = ctx }

// SetStepPool makes the interpreter draw its steps from a shared budget.
func (rt *Interp) SetStepPool(p *runtime.StepPool) { rt.pool = p }

// SetModule names the script in recorded events.
func (rt *Interp) SetModule(name string) { rt.module = name }

// Notes returns the diagnostics of the run.
func (rt *Interp) Notes() []string { return rt.notes }

// LimitsHit names the resource limits the run reached.
func (rt *Interp) LimitsHit() []string { return rt.limits }

// Evals returns the code the script evaluated at run time.
func (rt *Interp) Evals() []EvalRecord { return rt.evals }

// Steps returns the number of steps executed.
func (rt *Interp) Steps() int { return rt.steps }

// Halted reports whether the run stopped at a limit or a cancellation.
func (rt *Interp) Halted() bool { return rt.halted }

func (rt *Interp) note(msg string) {
	if rt.noteSeen == nil {
		rt.noteSeen = map[string]bool{}
	}
	if rt.noteSeen[msg] || len(rt.notes) >= maxNotes {
		return
	}
	rt.noteSeen[msg] = true
	rt.notes = append(rt.notes, msg)
}

// limit records a resource limit.
func (rt *Interp) limit(name, msg string) {
	for _, l := range rt.limits {
		if l == name {
			return
		}
	}
	rt.limits = append(rt.limits, name)
	rt.note(msg)
}

func (rt *Interp) halt(msg string) {
	rt.note(msg)
	rt.halted = true
	panic(haltSig{})
}

// tick draws one step from the budget and stops the run when it is spent.
func (rt *Interp) tick() {
	if rt.halted {
		panic(haltSig{})
	}
	rt.steps++
	if rt.steps&0xFF == 0 && rt.ctx != nil && rt.ctx.Err() != nil {
		rt.halt("execution cancelled: " + rt.ctx.Err().Error())
	}
	if rt.pool != nil {
		if !rt.pool.Take() {
			rt.halt(fmt.Sprintf("%s (%d steps): the emulation stopped early, possibly inside a decoding loop; rerun with a larger --max-steps", runtime.StepBudgetNote, rt.pool.Max))
		}
		return
	}
	if rt.steps >= rt.lim.MaxSteps {
		rt.halt(fmt.Sprintf("%s (%d steps): the emulation stopped early, possibly inside a decoding loop; rerun with a larger --max-steps", runtime.StepBudgetNote, rt.lim.MaxSteps))
	}
}

// grew reports the size of a value the script built, which counts as
// progress for an adaptive step budget.
func (rt *Interp) grew(n int) {
	if rt.pool != nil {
		rt.pool.Grew(n)
	}
}

// work accounts for n bytes a native operation read or wrote. A statement
// costs one step whatever it does, so operations over large strings and
// arrays (a search in a 30 MB string, a sort) pay here: every megabyte
// costs workSteps steps and checks for cancellation, which keeps a script
// that spends its steps on huge values inside the time budget.
func (rt *Interp) work(n int) {
	rt.worked += n
	if rt.worked < 1<<20 {
		return
	}
	mb := rt.worked >> 20
	rt.worked &= 1<<20 - 1
	if rt.ctx != nil && rt.ctx.Err() != nil {
		rt.halt("execution cancelled: " + rt.ctx.Err().Error())
	}
	for i := min(mb, 1<<16) * workSteps; i > 0; i-- {
		rt.tick()
	}
}

// charge accounts for n bytes of memory the script allocated and, every
// memCheckEvery bytes, checks that the heap has not grown past the limit.
func (rt *Interp) charge(n int) {
	rt.work(n)
	rt.allocated += n
	if rt.allocated-rt.lastCheck < memCheckEvery {
		return
	}
	rt.lastCheck = rt.allocated
	var ms goruntime.MemStats
	goruntime.ReadMemStats(&ms)
	if rt.heapBase == 0 || ms.HeapAlloc < rt.heapBase {
		rt.heapBase = ms.HeapAlloc
		return
	}
	if ms.HeapAlloc-rt.heapBase > maxHeapGrowth {
		goruntime.GC()
		goruntime.ReadMemStats(&ms)
		if ms.HeapAlloc > rt.heapBase && ms.HeapAlloc-rt.heapBase > maxHeapGrowth {
			rt.limit("JScriptMemory", "memory limit reached: the script keeps too much data")
			rt.halt("the emulation stopped at the memory limit")
		}
	}
}

// checkLen rejects a string longer than the limit.
func (rt *Interp) checkLen(n int) {
	if n > maxStringLen {
		rt.limit("JScriptMemory", "string length limit reached")
		rt.throwError("Error", "Out of string space")
	}
}

// line returns the 1-based line and column of an offset in the running
// program.
func (rt *Interp) lineCol(pos int) (int, int) {
	if rt.evalDepth > 0 && rt.evalPos[0] > 0 {
		return rt.evalPos[0], rt.evalPos[1]
	}
	p := rt.prog
	if p == nil {
		return 0, 0
	}
	idx, ok := rt.lines[p]
	if !ok {
		idx = []int{0}
		for i := 0; i < len(p.Source); i++ {
			if p.Source[i] == '\n' {
				idx = append(idx, i+1)
			}
		}
		rt.lines[p] = idx
	}
	l := sort.SearchInts(idx, pos+1) - 1
	if l < 0 {
		l = 0
	}
	return l + 1, pos - idx[l] + 1
}

// Run executes a program in the global scope. It returns the value of the
// last expression statement. A limit, a cancellation or an uncaught
// exception ends the run with a note; Run never panics on script errors.
func (rt *Interp) Run(prog *Program) (result Value) {
	result = Undefined
	if rt.halted {
		return
	}
	for _, e := range prog.Errors {
		rt.prog = prog
		l, c := rt.lineCol(e.Pos)
		rt.note(fmt.Sprintf("syntax error at line %d, column %d: %s", l, c, e.Msg))
	}
	saved := rt.save()
	defer func() {
		if r := recover(); r != nil {
			rt.restore(saved)
			switch sig := r.(type) {
			case haltSig:
			case *throwSig:
				rt.note("uncaught exception: " + rt.errorText(sig.v))
			default:
				panic(r)
			}
		}
	}()
	rt.prog = prog
	rt.scope = rt.globalScope
	rt.hoist(rt.globalScope, prog.Vars, prog.Funcs, prog)
	result = rt.runBody(prog.Body)
	rt.runTimers()
	return
}

// runBody executes statements and returns the last expression value.
func (rt *Interp) runBody(body []Stmt) Value {
	var last Value = Undefined
	for _, s := range body {
		if es, ok := s.(*ExprStmt); ok {
			rt.tick()
			last = rt.eval(es.X)
			continue
		}
		if c := rt.exec(s); c != ctlNone {
			if c == ctlReturn {
				last = rt.ret
			}
			break
		}
	}
	rt.label, rt.ret = "", nil
	return last
}

type savedState struct {
	scope                                *scope
	callDepth, nest, tryDepth, evalDepth int
	curFn                                string
	prog                                 *Program
	evalPos                              [2]int
	speculate, inTimers                  bool
}

func (rt *Interp) save() savedState {
	return savedState{rt.scope, rt.callDepth, rt.nest, rt.tryDepth, rt.evalDepth, rt.curFn, rt.prog, rt.evalPos, rt.speculate, rt.inTimers}
}

func (rt *Interp) restore(s savedState) {
	rt.scope, rt.callDepth, rt.nest, rt.tryDepth, rt.evalDepth = s.scope, s.callDepth, s.nest, s.tryDepth, s.evalDepth
	rt.curFn, rt.prog, rt.evalPos, rt.speculate, rt.inTimers = s.curFn, s.prog, s.evalPos, s.speculate, s.inTimers
	rt.label, rt.ret = "", nil
}

// hoist declares the variables and functions of a body in its scope.
func (rt *Interp) hoist(sc *scope, vars []string, funcs []*FuncLit, prog *Program) {
	for _, name := range vars {
		if sc.obj != nil {
			if !sc.obj.has(name) {
				rt.put(sc.obj, name, Undefined)
			}
		} else if _, ok := sc.vars[name]; !ok {
			sc.vars[name] = Undefined
		}
	}
	for _, f := range funcs {
		fn := rt.closure(f, sc, prog)
		if sc.obj != nil {
			rt.put(sc.obj, f.Name, fn)
		} else {
			sc.vars[f.Name] = fn
		}
	}
}

func (rt *Interp) closure(f *FuncLit, sc *scope, prog *Program) *Object {
	return &Object{class: "Function", proto: rt.functionProto, fn: &funcData{name: f.Name, lit: f, scope: sc, prog: prog, nparams: len(f.Params)}}
}

// lookup finds the scope that holds a variable.
func (rt *Interp) lookup(name string) (Value, bool) {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj != nil {
			if sc.obj.com != nil {
				// A COM object in a with statement cannot list its
				// members: names declared further out win, the rest
				// belong to the object.
				saved := rt.scope
				rt.scope = sc.parent
				v, ok := rt.lookup(name)
				rt.scope = saved
				if ok {
					return v, true
				}
				return rt.comGet(sc.obj, name), true
			}
			if sc.obj.has(name) {
				return rt.objGet(sc.obj, name), true
			}
			continue
		}
		if v, ok := sc.vars[name]; ok {
			return v, true
		}
	}
	return nil, false
}

// assign stores into an existing variable or creates a global.
func (rt *Interp) assign(name string, v Value) {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj != nil {
			if sc.obj.com != nil {
				continue
			}
			if sc.obj.has(name) || sc.parent == nil {
				rt.put(sc.obj, name, v)
				return
			}
			continue
		}
		if _, ok := sc.vars[name]; ok {
			sc.vars[name] = v
			return
		}
	}
}

// declare sets a var-declared name in the nearest function scope.
func (rt *Interp) declare(name string, v Value) {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj != nil && sc.parent != nil {
			if sc.obj.com == nil && sc.obj.has(name) {
				rt.put(sc.obj, name, v) // var x = 1 inside with (o) where o.x exists
				return
			}
			continue
		}
		if sc.obj != nil {
			rt.put(sc.obj, name, v)
			return
		}
		if _, ok := sc.vars[name]; ok || sc.isFunc {
			sc.vars[name] = v
			return
		}
	}
}

// thisValue returns the this of the running function.
func (rt *Interp) thisValue() Value {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.isFunc && !sc.arrow || sc.parent == nil {
			if sc.this == nil {
				return rt.global
			}
			return sc.this
		}
	}
	return rt.global
}
