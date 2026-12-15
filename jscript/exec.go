package jscript

// exec runs one statement and reports how it completed.
func (rt *Interp) exec(s Stmt) ctl {
	rt.tick()
	switch x := s.(type) {
	case *ExprStmt:
		rt.eval(x.X)
	case *VarDecl:
		for i, name := range x.Names {
			if x.Inits[i] != nil {
				rt.declare(name, rt.eval(x.Inits[i]))
			}
		}
	case *Block:
		return rt.execBlock(x.Body)
	case *If:
		return rt.execIf(x)
	case *For:
		return rt.execFor(x, nil)
	case *While:
		return rt.execWhile(x, nil)
	case *DoWhile:
		return rt.execDoWhile(x, nil)
	case *ForIn:
		return rt.execForIn(x, nil)
	case *Return:
		rt.ret = Undefined
		if x.X != nil {
			rt.ret = rt.eval(x.X)
		}
		return ctlReturn
	case *Break:
		rt.label = x.Label
		return ctlBreak
	case *Continue:
		rt.label = x.Label
		return ctlContinue
	case *Throw:
		v := rt.eval(x.X)
		panic(&throwSig{v: v})
	case *Try:
		return rt.execTry(x)
	case *Switch:
		return rt.execSwitch(x)
	case *Labeled:
		return rt.execLabeled(x)
	case *With:
		return rt.execWith(x)
	case *Empty, nil:
	}
	return ctlNone
}

func (rt *Interp) execBlock(body []Stmt) ctl {
	rt.enter()
	for _, s := range body {
		if c := rt.exec(s); c != ctlNone {
			rt.nest--
			return c
		}
	}
	rt.nest--
	return ctlNone
}

// enter counts one level of evaluator recursion.
func (rt *Interp) enter() {
	rt.nest++
	if rt.nest > maxNest {
		rt.nest -= 64 // room for the handler to run
		rt.throwError("Error", "Out of stack space")
	}
}

func (rt *Interp) execIf(x *If) ctl {
	v := rt.eval(x.Test)
	if u, ok := v.(*unknownVal); ok {
		rt.note("condition depends on a value the emulation does not have: " + u.note)
		if rt.Speculative {
			// Explore the branch that needs the value, marking its events.
			prev := rt.speculate
			rt.speculate = true
			c := rt.exec(x.Then)
			rt.speculate = prev
			return c
		}
		v = false
	}
	if toBool(v) {
		return rt.exec(x.Then)
	}
	if x.Else != nil {
		return rt.exec(x.Else)
	}
	return ctlNone
}

// loopCtl interprets the completion of a loop body: stop reports that the
// loop ends, and out is what the loop statement itself completes with.
func (rt *Interp) loopCtl(c ctl, labels []string) (stop bool, out ctl) {
	switch c {
	case ctlBreak:
		if rt.label == "" || hasLabel(labels, rt.label) {
			rt.label = ""
			return true, ctlNone
		}
		return true, c
	case ctlContinue:
		if rt.label == "" || hasLabel(labels, rt.label) {
			rt.label = ""
			return false, ctlNone
		}
		return true, c
	case ctlReturn:
		return true, c
	}
	return false, ctlNone
}

// loopTest is the truth of a loop condition: a value the emulation does
// not have ends the loop instead of spinning it to the step budget.
func loopTest(v Value) bool { return !isUnknown(v) && toBool(v) }

func hasLabel(labels []string, l string) bool {
	for _, x := range labels {
		if x == l {
			return true
		}
	}
	return false
}

func (rt *Interp) execFor(x *For, labels []string) ctl {
	if x.Init != nil {
		if c := rt.exec(x.Init); c != ctlNone {
			return c
		}
	}
	for {
		if x.Test != nil && !loopTest(rt.eval(x.Test)) {
			return ctlNone
		}
		if stop, out := rt.loopCtl(rt.exec(x.Body), labels); stop {
			return out
		}
		if x.Update != nil {
			rt.eval(x.Update)
		}
	}
}

func (rt *Interp) execWhile(x *While, labels []string) ctl {
	for loopTest(rt.eval(x.Test)) {
		if stop, out := rt.loopCtl(rt.exec(x.Body), labels); stop {
			return out
		}
	}
	return ctlNone
}

func (rt *Interp) execDoWhile(x *DoWhile, labels []string) ctl {
	for {
		if stop, out := rt.loopCtl(rt.exec(x.Body), labels); stop {
			return out
		}
		if !loopTest(rt.eval(x.Test)) {
			return ctlNone
		}
	}
}

func (rt *Interp) execForIn(x *ForIn, labels []string) ctl {
	obj := rt.eval(x.Obj)
	var items []Value
	switch o := obj.(type) {
	case *Object:
		switch {
		case o.com != nil || o.rtv != nil:
			// for-in over a COM collection yields nothing in JScript
			// (an Enumerator is needed); for-of walks its items.
			if x.Of {
				items = rt.hostItems(o)
			}
		case x.Of && o.isArr:
			for _, v := range o.arr {
				if v == nil {
					v = Undefined
				}
				items = append(items, v)
			}
		default:
			for _, k := range o.enumKeys() {
				if x.Of {
					items = append(items, rt.objGet(o, k))
				} else {
					items = append(items, keyValue(k))
				}
			}
		}
	case string, *wstr:
		for i := 0; i < strLen(o); i++ {
			if x.Of {
				items = append(items, strSub(o, i, i+1))
			} else {
				items = append(items, itoa(i))
			}
		}
	}
	for _, it := range items {
		rt.tick()
		if !x.Of {
			// A property deleted during the loop is not visited.
			if o, ok := obj.(*Object); ok && !o.has(propKey(it)) {
				continue
			}
		}
		rt.assignTo(x.Target, it)
		if stop, out := rt.loopCtl(rt.exec(x.Body), labels); stop {
			return out
		}
	}
	return ctlNone
}

func (rt *Interp) execLabeled(x *Labeled) ctl {
	labels := []string{x.Label}
	body := x.Body
	for {
		l, ok := body.(*Labeled)
		if !ok {
			break
		}
		labels = append(labels, l.Label)
		body = l.Body
	}
	var c ctl
	switch b := body.(type) {
	case *For:
		rt.tick()
		c = rt.execFor(b, labels)
	case *While:
		rt.tick()
		c = rt.execWhile(b, labels)
	case *DoWhile:
		rt.tick()
		c = rt.execDoWhile(b, labels)
	case *ForIn:
		rt.tick()
		c = rt.execForIn(b, labels)
	default:
		c = rt.exec(body)
	}
	if c == ctlBreak && hasLabel(labels, rt.label) {
		rt.label = ""
		return ctlNone
	}
	return c
}

func (rt *Interp) execSwitch(x *Switch) ctl {
	v := rt.eval(x.Disc)
	start := -1
	for i, c := range x.Cases {
		if c.Default {
			continue
		}
		if rt.strictEquals(v, rt.eval(c.Test)) {
			start = i
			break
		}
	}
	if start < 0 {
		for i, c := range x.Cases {
			if c.Default {
				start = i
				break
			}
		}
	}
	if start < 0 {
		return ctlNone
	}
	for _, c := range x.Cases[start:] {
		for _, s := range c.Body {
			if r := rt.exec(s); r != ctlNone {
				if r == ctlBreak && rt.label == "" {
					return ctlNone
				}
				return r
			}
		}
	}
	return ctlNone
}

func (rt *Interp) execWith(x *With) ctl {
	v := rt.eval(x.Obj)
	o := rt.toObject(v)
	if o == nil {
		rt.softError("TypeError", "Object expected")
		return rt.exec(x.Body)
	}
	saved := rt.scope
	rt.scope = &scope{obj: o, parent: saved}
	c := rt.exec(x.Body)
	rt.scope = saved
	return c
}

// protect runs fn and returns the exception it threw, if any. Limits and
// cancellations are not exceptions: they keep unwinding.
func (rt *Interp) protect(fn func()) (thrown *throwSig) {
	saved := rt.save()
	label, ret := rt.label, rt.ret
	defer func() {
		if r := recover(); r != nil {
			t, ok := r.(*throwSig)
			if !ok {
				panic(r)
			}
			rt.restore(saved)
			rt.label, rt.ret = label, ret
			thrown = t
		}
	}()
	fn()
	return nil
}

func (rt *Interp) execTry(x *Try) ctl {
	var c ctl
	thrown := rt.protect(func() {
		if x.HasCatch {
			rt.tryDepth++
			defer func() { rt.tryDepth-- }()
		}
		c = rt.execBlock(x.Block)
	})
	if thrown != nil && x.HasCatch {
		c = ctlNone
		v := thrown.v
		thrown = rt.protect(func() {
			saved := rt.scope
			if x.CatchName != "" {
				rt.scope = &scope{vars: map[string]Value{x.CatchName: v}, parent: saved}
			}
			c = rt.execBlock(x.Catch)
			rt.scope = saved
		})
	}
	if x.HasFinal {
		label, ret := rt.label, rt.ret
		if fc := rt.execBlock(x.Finally); fc != ctlNone {
			return fc // the finally block's own completion wins
		}
		rt.label, rt.ret = label, ret
	}
	if thrown != nil {
		panic(thrown)
	}
	return c
}
