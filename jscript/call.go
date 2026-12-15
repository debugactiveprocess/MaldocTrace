package jscript

import (
	"strings"
)

func (rt *Interp) evalCall(x *Call) Value {
	var this Value = Undefined
	var fn Value
	switch f := x.Fn.(type) {
	case *Member:
		obj := rt.eval(f.Obj)
		if o, ok := obj.(*Object); ok && o.com != nil {
			if h, isFn := o.props[strings.ToLower(f.Name)].(*Object); isFn && h.fn != nil {
				return rt.callFunction(h, o, rt.evalArgs(x.Args))
			}
			return rt.comCall(o, keyText(f.Name), rt.evalArgs(x.Args), x)
		}
		this, fn = obj, rt.getMember(obj, f.Name)
		if isUndefined(fn) && !isNullish(obj) {
			rt.evalArgs(x.Args)
			return rt.softError("TypeError", "Object doesn't support property or method '"+keyText(f.Name)+"'")
		}
	case *Index:
		obj := rt.eval(f.Obj)
		key := rt.toKey(rt.eval(f.Idx))
		if o, ok := obj.(*Object); ok && o.com != nil {
			return rt.comCall(o, keyText(key), rt.evalArgs(x.Args), x)
		}
		this, fn = obj, rt.getMember(obj, key)
	case *Ident:
		if o := rt.comScope(f.Name); o != nil {
			return rt.comCall(o, f.Name, rt.evalArgs(x.Args), x)
		}
		fn = rt.evalIdent(f)
		if f.Name == "eval" {
			if o, ok := fn.(*Object); ok && o == rt.evalFn {
				args := rt.evalArgs(x.Args)
				rt.pos, rt.spans = x.Pos, x.ArgSpans
				return rt.evalCode(arg(args, 0), "eval", x.Pos, true)
			}
		}
	default:
		fn = rt.eval(x.Fn)
	}
	args := rt.evalArgs(x.Args)
	rt.pos, rt.spans = x.Pos, x.ArgSpans
	return rt.callValue(fn, this, args, x)
}

// comScope returns the COM object of a with statement that a bare name
// resolves to, if any.
func (rt *Interp) comScope(name string) *Object {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj == nil {
			if _, ok := sc.vars[name]; ok {
				return nil
			}
			continue
		}
		if sc.obj.com != nil {
			saved := rt.scope
			rt.scope = sc.parent
			_, ok := rt.lookup(name)
			rt.scope = saved
			if ok {
				return nil
			}
			return sc.obj
		}
		if sc.obj.has(name) {
			return nil
		}
	}
	return nil
}

// callValue calls fn, which may be a function or a COM object with a
// default member.
func (rt *Interp) callValue(fn, this Value, args []Value, x *Call) Value {
	switch f := fn.(type) {
	case *Object:
		if f.fn != nil {
			return rt.callFunction(f, this, args)
		}
		if f.com != nil {
			return rt.comCall(f, "", args, x)
		}
	case *unknownVal:
		return f
	}
	return rt.softError("TypeError", "Function expected")
}

// callFunction invokes a function object.
func (rt *Interp) callFunction(f *Object, this Value, args []Value) Value {
	fd := f.fn
	if fd == nil {
		return rt.softError("TypeError", "Function expected")
	}
	if fd.bound != nil {
		all := append(append([]Value(nil), fd.bound.args...), args...)
		return rt.callFunction(fd.bound.target, fd.bound.this, all)
	}
	rt.tick()
	if fd.native != nil {
		rt.nest++
		if rt.nest > maxNest {
			rt.nest -= 64
			rt.throwError("Error", "Out of stack space")
		}
		// A native method works over its receiver and its first argument.
		switch x := this.(type) {
		case string:
			if len(x) > 4096 {
				rt.work(len(x))
			}
		case *wstr:
			rt.work(2 * len(x.u))
		case *Object:
			if len(x.arr) > 512 {
				rt.work(16 * len(x.arr))
			}
		}
		if len(args) > 0 {
			if x, ok := args[0].(string); ok && len(x) > 4096 {
				rt.work(len(x))
			} else if w, ok := args[0].(*wstr); ok {
				rt.work(2 * len(w.u))
			}
		}
		v := fd.native(rt, this, args)
		rt.nest--
		if v == nil {
			return Undefined
		}
		return v
	}
	lit := fd.lit
	if isNullish(this) {
		this = rt.global
	}
	if rt.callDepth >= rt.lim.MaxCallDepth {
		rt.throwError("Error", "Out of stack space")
	}
	sc := &scope{vars: make(map[string]Value, len(lit.Params)+len(lit.Vars)+1), parent: fd.scope, isFunc: true, arrow: lit.Arrow, this: this}
	for i, p := range lit.Params {
		if i < len(args) {
			sc.vars[p] = args[i]
		} else {
			sc.vars[p] = Undefined
		}
	}
	if lit.UsesArgs && !lit.Arrow {
		a := &Object{class: "Arguments", proto: rt.objectProto, isArr: true, arr: append([]Value(nil), args...)}
		a.setHidden("callee", f)
		sc.vars["arguments"] = a
	}
	rt.hoist(sc, lit.Vars, lit.Funcs, fd.prog)
	savedScope, savedFn, savedProg := rt.scope, rt.curFn, rt.prog
	rt.scope, rt.prog = sc, fd.prog
	if lit.Name != "" {
		rt.curFn = lit.Name
	}
	rt.callDepth++
	var ret Value = Undefined
	for _, s := range lit.Body {
		if c := rt.exec(s); c != ctlNone {
			if c == ctlReturn {
				ret = rt.ret
			}
			break
		}
	}
	rt.label, rt.ret = "", nil
	rt.callDepth--
	rt.scope, rt.curFn, rt.prog = savedScope, savedFn, savedProg
	return ret
}

// construct implements the new operator.
func (rt *Interp) construct(fn Value, args []Value, x *NewExpr) Value {
	f, ok := fn.(*Object)
	if !ok || f.fn == nil {
		if isUnknown(fn) {
			return fn
		}
		return rt.softError("TypeError", "Object doesn't support this action")
	}
	fd := f.fn
	if fd.bound != nil {
		return rt.construct(fd.bound.target, append(append([]Value(nil), fd.bound.args...), args...), x)
	}
	if fd.construct != nil {
		rt.tick()
		if x != nil {
			rt.pos, rt.spans = x.Pos, x.ArgSpans
		}
		return fd.construct(rt, args)
	}
	obj := rt.newObject()
	if p, isObj := rt.objGet(f, "prototype").(*Object); isObj {
		obj.proto = p
	}
	if r, isObj := rt.callFunction(f, obj, args).(*Object); isObj {
		return r
	}
	return obj
}

// assignCall implements an assignment whose target is a call, which only
// COM objects accept: dict.Item("k") = v, env("NAME") = v.
func (rt *Interp) assignCall(t *Call, v Value) {
	var recv Value
	name := ""
	switch f := t.Fn.(type) {
	case *Member:
		recv, name = rt.eval(f.Obj), keyText(f.Name)
	default:
		recv = rt.eval(t.Fn)
	}
	args := rt.evalArgs(t.Args)
	o, ok := recv.(*Object)
	if !ok || o.com == nil {
		rt.softError("ReferenceError", "Cannot assign to a function result")
		return
	}
	rt.comAssign(o, name, args, v, t)
}

// softError raises a run-time error the script did not ask for. Inside a
// try block it is thrown, so the handler sees what JScript would raise;
// outside, the error is noted and undefined is returned so that the
// emulation continues past it.
func (rt *Interp) softError(kind, msg string) Value {
	if rt.tryDepth > 0 {
		return rt.throwError(kind, msg)
	}
	rt.note(kind + ": " + msg)
	return Undefined
}

var errorNumbers = map[string]float64{
	"TypeError": -2146823281, "ReferenceError": -2146823279, "RangeError": -2146823261,
	"SyntaxError": -2146827286, "URIError": -2146823264, "Error": -2146828260,
}

func (rt *Interp) newError(kind, msg string) *Object {
	proto := rt.errorProtos[kind]
	if proto == nil {
		proto = rt.errorProtos["Error"]
	}
	e := &Object{class: "Error", proto: proto}
	m := fromGo(msg)
	rt.put(e, "message", m)
	rt.put(e, "description", m)
	rt.put(e, "number", errorNumbers[kind])
	return e
}

// throwError throws a new error object of the given kind.
func (rt *Interp) throwError(kind, msg string) Value {
	panic(&throwSig{v: rt.newError(kind, msg)})
}

// errorText describes a thrown value for a diagnostic.
func (rt *Interp) errorText(v Value) string {
	if o, ok := v.(*Object); ok && o.com == nil {
		name, msg := o.get("name"), o.get("message")
		if isString(msg) {
			s := toGo(msg)
			if isString(name) && toGo(name) != "" {
				s = toGo(name) + ": " + s
			}
			return cutText(s, 200)
		}
		return "[object " + o.class + "]"
	}
	var s string
	if rt.protect(func() { s = rt.toText(v) }) != nil {
		return "exception"
	}
	return cutText(s, 200)
}

func cutText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
