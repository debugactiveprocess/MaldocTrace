package runtime

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
)

func (rt *Interp) exec(s ast.Stmt) {
	if rt.exited || !rt.tick() {
		return
	}
	switch st := s.(type) {
	case *ast.Assign:
		rt.assign(st.LHS, rt.eval(st.RHS))
	case *ast.Set:
		rt.assign(st.LHS, rt.eval(st.RHS))
	case *ast.CallStmt:
		rt.eval(st.CallExpr)
		if isErrRaise(st.CallExpr) {
			rt.raiseError()
		}
	case *ast.Dim:
		for d := st; d != nil; d = d.Next {
			rt.execDim(d)
		}
	case *ast.Const:
		rt.execConst(st)
	case *ast.If:
		for _, b := range st.Branches {
			if rt.speculateUnknown {
				// Speculative mode: a branch whose condition cannot be
				// resolved (the size of a downloaded file, a registry
				// value) is explored, and its events are marked
				// speculative, instead of being skipped.
				if v := rt.eval(b.Cond); v.IsUnknown() {
					rt.note("conditional expression unresolved, branch explored speculatively: " + v.Unknown)
					prev := rt.speculate
					rt.speculate = true
					rt.execBlock(b.Body)
					rt.speculate = prev
					return
				} else if v.Truthy() {
					rt.execBlock(b.Body)
					return
				}
				continue
			}
			if rt.condTruth(b.Cond) {
				rt.execBlock(b.Body)
				return
			}
		}
		rt.execBlock(st.Else)
	case *ast.Select:
		rt.execSelect(st)
	case *ast.For:
		rt.execFor(st)
	case *ast.ForEach:
		rt.execForEach(st)
	case *ast.While:
		rt.execWhile(st)
	case *ast.DoLoop:
		rt.execDo(st)
	case *ast.Exit:
		rt.exited = true
		rt.exitWhat = st.What
	case *ast.OnError:
		rt.onErr = st.ResumeNext
		switch {
		case st.GotoLabel != "":
			rt.errHandler = strings.ToLower(st.GotoLabel)
		case st.GotoZero, st.ResumeNext:
			rt.errHandler = ""
		}
	case *ast.With:
		rt.withStack = append(rt.withStack, rt.eval(st.Obj))
		rt.execBlock(st.Body)
		rt.withStack = rt.withStack[:len(rt.withStack)-1]
	case *ast.End:
		rt.exited = true
		rt.exitWhat = "end"
	case *ast.Goto:
		rt.jump(st.Label)
	case *ast.Resume:
		rt.inHandler = false
		if st.Label != "" && st.Label != "0" {
			rt.jump(st.Label)
		} else {
			// The statement that raised the error is not tracked: execution
			// continues after the handler's Resume instead of returning there.
			rt.note("Resume without a label continues after the error handler")
		}
	case *ast.Label:
	case *ast.Stop:
	case *ast.Noop:
		rt.note("unsupported statement encountered")
	}
}

func (rt *Interp) condTruth(e ast.Expr) bool {
	v := rt.eval(e)
	if v.IsUnknown() {
		rt.note("conditional expression unresolved: " + v.Unknown)
		return false
	}
	return v.Truthy()
}

func (rt *Interp) execDim(d *ast.Dim) {
	if d.ReDim && len(d.Bounds) == 0 {
		return
	}
	name := strings.ToLower(d.Name)
	if len(d.Bounds) > 0 {
		lower := int64(0)
		upper := int64(0)
		if len(d.Bounds) == 2 {
			if lv, ok := rt.eval(d.Bounds[0]).CoerceInt(); ok {
				lower = lv
			}
			if uv, ok := rt.eval(d.Bounds[1]).CoerceInt(); ok {
				upper = uv
			}
		} else if len(d.Bounds) == 1 {
			if uv, ok := rt.eval(d.Bounds[0]).CoerceInt(); ok {
				upper = uv
			}
		}
		n := upper - lower + 1
		if n < 0 || n > 10_000_000 {
			rt.note("array bounds out of range for " + d.Name)
			return
		}
		var elems []Value
		if old, ok := rt.arrays[name]; ok && d.Preserve && old.lower == lower && int64(len(old.elems)) <= n {
			// "ReDim Preserve a(UBound(a) + 1)" in a loop: grow in place with
			// amortised capacity instead of copying the whole array each time,
			// which made such loops quadratic.
			elems = old.elems
			for int64(len(elems)) < n {
				elems = append(elems, VEmpty)
			}
		} else {
			elems = make([]Value, n)
			for i := range elems {
				elems[i] = VEmpty
			}
			if ok && d.Preserve {
				copy(elems, old.elems)
			}
		}
		rt.arrays[name] = &arrayData{lower: lower, elems: elems}
		rt.pool.grew(len(elems))
		if d.ReDim {
			// A variable declared without bounds (Dim x / Dim x()) now
			// holds the array; it shares the element slice, so element
			// assignments are visible through the variable too.
			if _, ok := rt.getVar(name); ok {
				rt.setVar(name, VArray(elems))
			}
		}
		return
	}
	if d.Init != nil {
		rt.declareVar(name, rt.eval(d.Init))
	} else {
		rt.declareVar(name, VEmpty)
	}
}

// declareVar creates a variable in the current scope: a Dim inside a
// procedure shadows a module-level variable of the same name.
func (rt *Interp) declareVar(name string, v Value) {
	name = strings.ToLower(name)
	if len(rt.scopes) > 0 {
		rt.scopes[len(rt.scopes)-1][name] = v
		return
	}
	rt.globals[name] = v
}

func (rt *Interp) execConst(c *ast.Const) {
	rt.declareVar(c.Name, rt.eval(c.Val))
}

func (rt *Interp) execFor(f *ast.For) {
	start, _ := rt.eval(f.Start).CoerceFloat()
	stop, _ := rt.eval(f.Stop).CoerceFloat()
	step := 1.0
	if f.Step != nil {
		if sv, ok := rt.eval(f.Step).CoerceFloat(); ok && sv != 0 {
			step = sv
		}
	}
	name := strings.ToLower(f.Var)
	i := start
	iters := 0
	for !rt.halted {
		if step > 0 && i > stop || step < 0 && i < stop {
			break
		}
		if iters >= rt.lim.MaxLoopIterations {
			rt.note("loop iteration limit reached")
			break
		}
		iters++
		rt.setVar(name, VFloat(i))
		if rt.execBlock(f.Body); rt.exited {
			rt.leaveLoop("for")
			return
		}
		i += step
	}
}

func (rt *Interp) execForEach(f *ast.ForEach) {
	col := rt.eval(f.In)
	var elems []Value
	switch col.Kind {
	case KindArray:
		elems = col.Arr
	case KindObject:
		if v := col.Obj.Get("_items"); v.Kind == KindArray {
			elems = v.Arr
		}
	default:
		return
	}
	for _, e := range elems {
		if rt.halted {
			break
		}
		rt.setVar(strings.ToLower(f.Var), e)
		if rt.execBlock(f.Body); rt.exited {
			rt.leaveLoop("for")
			return
		}
	}
}

func (rt *Interp) execWhile(w *ast.While) {
	iters := 0
	for rt.condTruth(w.Cond) {
		if iters >= rt.lim.MaxLoopIterations {
			rt.note("loop iteration limit reached")
			break
		}
		iters++
		if rt.execBlock(w.Body); rt.exited {
			rt.leaveLoop("while")
			return
		}
	}
}

func (rt *Interp) execDo(d *ast.DoLoop) {
	iters := 0
	for !rt.halted {
		if iters >= rt.lim.MaxLoopIterations {
			rt.note("loop iteration limit reached")
			break
		}
		iters++
		if d.PreCond != nil {
			v := rt.condTruth(d.PreCond)
			if d.PreWhile && !v || !d.PreWhile && v {
				break
			}
		}
		if rt.execBlock(d.Body); rt.exited {
			rt.leaveLoop("do")
			break
		}
		if d.PostCond != nil {
			v := rt.condTruth(d.PostCond)
			if d.PreWhile && !v || !d.PreWhile && v {
				break
			}
		}
	}
}

func (rt *Interp) execSelect(sel *ast.Select) {
	test := rt.eval(sel.Test)
	for _, c := range sel.Cases {
		if len(c.Exprs) == 0 {
			rt.execBlock(c.Body)
			return
		}
		for _, ce := range c.Exprs {
			if rt.valuesEqual(test, rt.eval(ce)) {
				rt.execBlock(c.Body)
				return
			}
		}
	}
}

func (rt *Interp) valuesEqual(a, b Value) bool {
	if a.IsUnknown() || b.IsUnknown() || a.Kind == KindNull || b.Kind == KindNull {
		return false
	}
	if af, aok := a.CoerceFloat(); aok {
		if bf, bok := b.CoerceFloat(); bok {
			return af == bf
		}
	}
	return strings.EqualFold(a.CoerceString(), b.CoerceString())
}

// leaveLoop ends a loop after an Exit statement: Exit For / Exit Do is
// consumed by its loop, while Exit Function / Exit Sub / End keeps
// propagating up to the procedure.
func (rt *Interp) leaveLoop(kind string) {
	if rt.exitWhat == kind {
		rt.exited = false
		rt.exitWhat = ""
	}
}
