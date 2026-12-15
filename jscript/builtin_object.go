package jscript

func (rt *Interp) setupObject() {
	p := rt.objectProto
	toObj := func(rt *Interp, args []Value) Value {
		if o := rt.toObject(arg(args, 0)); o != nil {
			return o
		}
		return rt.newObject()
	}
	c := rt.ctor("Object", 1, p, func(rt *Interp, this Value, args []Value) Value { return toObj(rt, args) }, toObj)
	rt.method(c, "keys", 1, func(rt *Interp, this Value, args []Value) Value {
		var out []Value
		if o, ok := arg(args, 0).(*Object); ok && o.com == nil {
			for _, k := range o.ownKeys() {
				out = append(out, keyValue(k))
			}
		}
		return rt.newArray(out)
	})
	rt.method(c, "create", 2, func(rt *Interp, this Value, args []Value) Value {
		o := rt.newObject()
		if proto, ok := arg(args, 0).(*Object); ok {
			o.proto = proto
		} else {
			o.proto = nil
		}
		return o
	})
	rt.method(c, "getPrototypeOf", 1, func(rt *Interp, this Value, args []Value) Value {
		if o, ok := arg(args, 0).(*Object); ok && o.proto != nil {
			return o.proto
		}
		return Null
	})
	rt.method(c, "defineProperty", 3, func(rt *Interp, this Value, args []Value) Value {
		o, ok := arg(args, 0).(*Object)
		d, dok := arg(args, 2).(*Object)
		if !ok || !dok || o.com != nil {
			return arg(args, 0)
		}
		key := rt.toKey(arg(args, 1))
		if d.has("value") {
			if toBool(d.get("enumerable")) {
				rt.put(o, key, d.get("value"))
			} else {
				o.setHidden(key, d.get("value"))
			}
		} else if g, isFn := d.get("get").(*Object); isFn && g.fn != nil {
			// Accessors are not modelled: the getter's value is stored.
			o.setHidden(key, rt.callFunction(g, o, nil))
		}
		return o
	})
	for _, name := range []string{"freeze", "seal", "preventExtensions"} {
		rt.method(c, name, 1, func(rt *Interp, this Value, args []Value) Value { return arg(args, 0) })
	}
	rt.method(c, "assign", 2, func(rt *Interp, this Value, args []Value) Value {
		dst, ok := arg(args, 0).(*Object)
		if !ok {
			return arg(args, 0)
		}
		for _, a := range args[1:] {
			if src, ok := a.(*Object); ok && src.com == nil {
				for _, k := range src.ownKeys() {
					rt.put(dst, k, rt.objGet(src, k))
				}
			}
		}
		return dst
	})

	rt.method(p, "toString", 0, func(rt *Interp, this Value, args []Value) Value {
		switch o := this.(type) {
		case *Object:
			return "[object " + o.class + "]"
		case undefinedType, nullType:
			return "[object Object]"
		}
		return "[object " + rt.toObject(this).class + "]"
	})
	rt.method(p, "toLocaleString", 0, func(rt *Interp, this Value, args []Value) Value { return rt.toStr(this) })
	rt.method(p, "valueOf", 0, func(rt *Interp, this Value, args []Value) Value { return this })
	rt.method(p, "hasOwnProperty", 1, func(rt *Interp, this Value, args []Value) Value {
		o := rt.toObject(this)
		if o == nil || o.com != nil {
			return false
		}
		_, ok := o.getOwn(rt.toKey(arg(args, 0)))
		return ok
	})
	rt.method(p, "propertyIsEnumerable", 1, func(rt *Interp, this Value, args []Value) Value {
		o := rt.toObject(this)
		if o == nil {
			return false
		}
		key := rt.toKey(arg(args, 0))
		for _, k := range o.ownKeys() {
			if k == key {
				return true
			}
		}
		return false
	})
	rt.method(p, "isPrototypeOf", 1, func(rt *Interp, this Value, args []Value) Value {
		self, ok := this.(*Object)
		o, ok2 := arg(args, 0).(*Object)
		if !ok || !ok2 {
			return false
		}
		for q, n := o.proto, 0; q != nil && n < 1000; q, n = q.proto, n+1 {
			if q == self {
				return true
			}
		}
		return false
	})

	bp := rt.booleanProto
	rt.ctor("Boolean", 1, bp, func(rt *Interp, this Value, args []Value) Value { return toBool(arg(args, 0)) },
		func(rt *Interp, args []Value) Value {
			return &Object{class: "Boolean", proto: rt.booleanProto, prim: toBool(arg(args, 0))}
		})
	boolOf := func(this Value) bool {
		if o, ok := this.(*Object); ok {
			b, _ := o.prim.(bool)
			return b
		}
		b, _ := this.(bool)
		return b
	}
	rt.method(bp, "toString", 0, func(rt *Interp, this Value, args []Value) Value {
		if boolOf(this) {
			return "true"
		}
		return "false"
	})
	rt.method(bp, "valueOf", 0, func(rt *Interp, this Value, args []Value) Value { return boolOf(this) })
}

func (rt *Interp) setupFunction() {
	p := rt.functionProto
	mk := func(rt *Interp, args []Value) Value { return rt.makeFunction(args) }
	rt.ctor("Function", 1, p, func(rt *Interp, this Value, args []Value) Value { return mk(rt, args) }, mk)
	rt.method(p, "call", 1, func(rt *Interp, this Value, args []Value) Value {
		f, ok := this.(*Object)
		if !ok || f.fn == nil {
			return rt.softError("TypeError", "Function expected")
		}
		var rest []Value
		if len(args) > 1 {
			rest = args[1:]
		}
		return rt.callFunction(f, arg(args, 0), rest)
	})
	rt.method(p, "apply", 2, func(rt *Interp, this Value, args []Value) Value {
		f, ok := this.(*Object)
		if !ok || f.fn == nil {
			return rt.softError("TypeError", "Function expected")
		}
		return rt.callFunction(f, arg(args, 0), rt.listOf(arg(args, 1)))
	})
	rt.method(p, "bind", 1, func(rt *Interp, this Value, args []Value) Value {
		f, ok := this.(*Object)
		if !ok || f.fn == nil {
			return rt.softError("TypeError", "Function expected")
		}
		b := &boundFn{target: f, this: arg(args, 0)}
		if len(args) > 1 {
			b.args = append(b.args, args[1:]...)
		}
		return &Object{class: "Function", proto: rt.functionProto, fn: &funcData{name: f.fn.name, bound: b}}
	})
	rt.method(p, "toString", 0, func(rt *Interp, this Value, args []Value) Value {
		f, ok := this.(*Object)
		if !ok || f.fn == nil {
			return rt.softError("TypeError", "Function expected")
		}
		if l := f.fn.lit; l != nil && f.fn.prog != nil && l.Pos >= 0 && l.End <= len(f.fn.prog.Source) && l.Pos < l.End {
			return fromGo(f.fn.prog.Source[l.Pos:l.End])
		}
		return "function " + f.fn.name + "() {\n    [native code]\n}"
	})
}

// listOf returns the elements of an array or array-like value.
func (rt *Interp) listOf(v Value) []Value {
	switch o := v.(type) {
	case *Object:
		if o.isArr {
			out := make([]Value, len(o.arr))
			for i, e := range o.arr {
				if e == nil {
					e = Undefined
				}
				out[i] = e
			}
			return out
		}
		if o.com != nil || o.rtv != nil {
			return rt.hostItems(o)
		}
		n := int(toUint32f(rt.toNum(rt.objGet(o, "length"))))
		if n > maxArrayLen {
			n = maxArrayLen
		}
		out := make([]Value, 0, min(n, 1024))
		for i := 0; i < n; i++ {
			out = append(out, rt.objGet(o, itoa(i)))
		}
		return out
	case string, *wstr:
		n := strLen(o)
		out := make([]Value, n)
		for i := 0; i < n; i++ {
			out[i] = strSub(o, i, i+1)
		}
		return out
	}
	return nil
}

var errorKinds = []string{"Error", "TypeError", "RangeError", "ReferenceError", "SyntaxError", "EvalError", "URIError"}

func (rt *Interp) setupError() {
	rt.errorProtos = map[string]*Object{}
	for _, kind := range errorKinds {
		kind := kind
		proto := &Object{class: "Error", proto: rt.objectProto}
		if kind != "Error" {
			proto.proto = rt.errorProtos["Error"]
		}
		rt.errorProtos[kind] = proto
		proto.setHidden("name", kind)
		proto.setHidden("message", "")
		mk := func(rt *Interp, args []Value) Value {
			e := &Object{class: "Error", proto: proto}
			switch {
			case len(args) >= 2:
				// JScript: new Error(number, description).
				rt.put(e, "number", rt.toNum(args[0]))
				rt.put(e, "message", rt.toStr(args[1]))
				rt.put(e, "description", rt.toStr(args[1]))
			case len(args) == 1 && !isUndefined(args[0]):
				if f, isNum := args[0].(float64); isNum {
					rt.put(e, "number", f)
					rt.put(e, "message", "")
					rt.put(e, "description", "")
					break
				}
				rt.put(e, "message", rt.toStr(args[0]))
				rt.put(e, "description", rt.toStr(args[0]))
				rt.put(e, "number", errorNumbers[kind])
			default:
				rt.put(e, "number", 0.0)
				rt.put(e, "description", "")
			}
			return e
		}
		rt.ctor(kind, 1, proto, func(rt *Interp, this Value, args []Value) Value { return mk(rt, args) }, mk)
	}
	rt.method(rt.errorProtos["Error"], "toString", 0, func(rt *Interp, this Value, args []Value) Value {
		o, ok := this.(*Object)
		if !ok {
			return "Error"
		}
		name, msg := rt.toStr(o.get("name")), rt.toStr(o.get("message"))
		if strLen(msg) == 0 {
			return name
		}
		return rt.concat(rt.concat(name, ": "), msg)
	})
}
