package jscript

import "math"

// eval evaluates an expression.
func (rt *Interp) eval(e Expr) Value {
	switch x := e.(type) {
	case *ConstLit:
		return x.V
	case *Ident:
		return rt.evalIdent(x)
	case *ThisExpr:
		return rt.thisValue()
	}
	rt.nest++
	if rt.nest > maxNest {
		rt.nest -= 64
		rt.throwError("Error", "Out of stack space")
	}
	v := rt.evalNode(e)
	rt.nest--
	return v
}

func (rt *Interp) evalNode(e Expr) Value {
	switch x := e.(type) {
	case *Binary:
		return rt.evalBinary(x)
	case *Assign:
		return rt.evalAssign(x)
	case *Call:
		return rt.evalCall(x)
	case *Member:
		obj := rt.eval(x.Obj)
		rt.pos = x.Pos
		return rt.getMember(obj, x.Name)
	case *Index:
		obj := rt.eval(x.Obj)
		idx := rt.eval(x.Idx)
		rt.pos = x.Pos
		return rt.getIndex(obj, idx)
	case *Unary:
		return rt.evalUnary(x)
	case *Update:
		return rt.evalUpdate(x)
	case *Cond:
		if toBool(rt.eval(x.Test)) {
			return rt.eval(x.Then)
		}
		return rt.eval(x.Else)
	case *Seq:
		var v Value = Undefined
		for _, s := range x.Exprs {
			v = rt.eval(s)
		}
		return v
	case *FuncLit:
		f := rt.closure(x, rt.scope, rt.prog)
		if x.Name != "" && !x.Arrow {
			// A named function expression sees its own name.
			sc := &scope{vars: map[string]Value{x.Name: f}, parent: rt.scope}
			f.fn.scope = sc
		}
		return f
	case *ArrayLit:
		elems := make([]Value, len(x.Elems))
		for i, el := range x.Elems {
			if el != nil {
				elems[i] = rt.eval(el)
			}
		}
		rt.charge(16 * len(elems))
		return rt.newArray(elems)
	case *ObjectLit:
		o := rt.newObject()
		for i, k := range x.Keys {
			rt.put(o, k, rt.eval(x.Vals[i]))
		}
		return o
	case *NewExpr:
		fn := rt.eval(x.Fn)
		args := rt.evalArgs(x.Args)
		return rt.construct(fn, args, x)
	case *RegexLit:
		return rt.newRegExp(x.Pattern, x.Flags)
	case *TemplateLit:
		var v Value = x.Strs[0]
		for i, ex := range x.Exprs {
			v = rt.concat(v, rt.toStr(rt.eval(ex)))
			v = rt.concat(v, x.Strs[i+1])
		}
		return v
	}
	return Undefined
}

func (rt *Interp) evalArgs(exprs []Expr) []Value {
	if len(exprs) == 0 {
		return nil
	}
	args := make([]Value, len(exprs))
	for i, a := range exprs {
		args[i] = rt.eval(a)
	}
	return args
}

func (rt *Interp) evalIdent(x *Ident) Value {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj != nil {
			break // slow path: with statement or global object
		}
		if v, ok := sc.vars[x.Name]; ok {
			return v
		}
	}
	if v, ok := rt.lookup(x.Name); ok {
		return v
	}
	if rt.tryDepth == 0 {
		if v, ok := rt.fallbackGlobal(x.Name); ok {
			return v
		}
	}
	// A script for another host (a browser, Node.js) that keeps catching
	// the same missing name is in a loop that cannot end here.
	if rt.tryDepth > 0 {
		if rt.missing == nil {
			rt.missing = map[string]int{}
		}
		if rt.missing[x.Name]++; rt.missing[x.Name] > maxSameMissing {
			rt.halt("'" + x.Name + "' is not defined by JScript and the script keeps asking for it: the script targets another JavaScript host and was stopped")
		}
	}
	return rt.softError("ReferenceError", "'"+x.Name+"' is undefined")
}

// maxSameMissing is how many times a caught reference to one undefined
// name is tolerated.
const maxSameMissing = 2000

// evalBinary walks the left spine of a chain of binary operators without
// recursion: obfuscated scripts concatenate thousands of fragments in one
// expression.
func (rt *Interp) evalBinary(x *Binary) Value {
	var buf [8]*Binary
	spine := buf[:0]
	var cur Expr = x
	for {
		b, ok := cur.(*Binary)
		if !ok {
			break
		}
		spine = append(spine, b)
		cur = b.L
	}
	v := rt.eval(cur)
	for i := len(spine) - 1; i >= 0; i-- {
		b := spine[i]
		switch b.Op {
		case opAnd:
			if toBool(v) {
				v = rt.eval(b.R)
			}
		case opOr:
			if !toBool(v) {
				v = rt.eval(b.R)
			}
		default:
			v = rt.binop(b.Op, v, rt.eval(b.R))
		}
	}
	return v
}

func (rt *Interp) evalUnary(x *Unary) Value {
	switch x.Op {
	case opTypeof:
		if id, ok := x.X.(*Ident); ok {
			v, found := rt.lookup(id.Name)
			if !found {
				return "undefined"
			}
			return typeOf(v)
		}
		v := rt.eval(x.X)
		if o, ok := v.(*Object); ok && o.rtv != nil {
			return "unknown"
		}
		return typeOf(v)
	case opDelete:
		return rt.evalDelete(x.X)
	}
	v := rt.eval(x.X)
	switch x.Op {
	case opNot:
		if isUnknown(v) {
			return v
		}
		return !toBool(v)
	case opNeg:
		return -rt.toNum(v)
	case opPos:
		return rt.toNum(v)
	case opBitNot:
		return float64(^rt.toInt32(v))
	case opVoid:
		return Undefined
	}
	return Undefined
}

func (rt *Interp) evalDelete(target Expr) Value {
	switch t := target.(type) {
	case *Member:
		if o, ok := rt.eval(t.Obj).(*Object); ok && o.com == nil {
			o.delete(t.Name)
		}
	case *Index:
		obj := rt.eval(t.Obj)
		key := rt.toKey(rt.eval(t.Idx))
		if o, ok := obj.(*Object); ok && o.com == nil {
			o.delete(key)
		}
	case *Ident:
		if rt.global.has(t.Name) {
			if _, declared := rt.global.props[t.Name]; declared {
				rt.global.delete(t.Name)
			}
		}
	default:
		rt.eval(target)
	}
	return true
}

func (rt *Interp) evalUpdate(x *Update) Value {
	old := rt.toNum(rt.eval(x.X))
	nv := old + 1
	if x.Op == opDec {
		nv = old - 1
	}
	rt.assignTo(x.X, nv)
	if x.Prefix {
		return nv
	}
	return old
}

func (rt *Interp) evalAssign(x *Assign) Value {
	if x.Op == opNone {
		switch t := x.Target.(type) {
		case *Ident:
			v := rt.eval(x.Value)
			rt.assignIdent(t.Name, v)
			return v
		case *Member:
			obj := rt.eval(t.Obj)
			v := rt.eval(x.Value)
			rt.setMember(obj, t.Name, v)
			return v
		case *Index:
			obj := rt.eval(t.Obj)
			idx := rt.eval(t.Idx)
			v := rt.eval(x.Value)
			rt.setIndex(obj, idx, v)
			return v
		}
		v := rt.eval(x.Value)
		rt.assignTo(x.Target, v)
		return v
	}
	switch t := x.Target.(type) {
	case *Member:
		obj := rt.eval(t.Obj)
		v := rt.binop(x.Op, rt.getMember(obj, t.Name), rt.eval(x.Value))
		rt.setMember(obj, t.Name, v)
		return v
	case *Index:
		obj := rt.eval(t.Obj)
		idx := rt.eval(t.Idx)
		v := rt.binop(x.Op, rt.getIndex(obj, idx), rt.eval(x.Value))
		rt.setIndex(obj, idx, v)
		return v
	}
	v := rt.binop(x.Op, rt.eval(x.Target), rt.eval(x.Value))
	rt.assignTo(x.Target, v)
	return v
}

func (rt *Interp) assignIdent(name string, v Value) {
	for sc := rt.scope; sc != nil; sc = sc.parent {
		if sc.obj != nil {
			break
		}
		if _, ok := sc.vars[name]; ok {
			sc.vars[name] = v
			return
		}
	}
	rt.assign(name, v)
}

// assignTo stores v into an assignment target.
func (rt *Interp) assignTo(target Expr, v Value) {
	switch t := target.(type) {
	case *Ident:
		rt.assignIdent(t.Name, v)
	case *Member:
		rt.setMember(rt.eval(t.Obj), t.Name, v)
	case *Index:
		obj := rt.eval(t.Obj)
		rt.setIndex(obj, rt.eval(t.Idx), v)
	case *Call:
		rt.assignCall(t, v)
	}
}

// getMember reads base.key.
func (rt *Interp) getMember(base Value, key string) Value {
	switch o := base.(type) {
	case *Object:
		return rt.objGet(o, key)
	case string, *wstr:
		if key == "length" {
			return float64(strLen(o))
		}
		if len(key) > 0 && key[0] >= '0' && key[0] <= '9' {
			if i, ok := arrayIndex(key); ok {
				if i < strLen(o) {
					return strSub(o, i, i+1)
				}
				return Undefined
			}
		}
		return rt.stringProto.get(key)
	case float64:
		return rt.numberProto.get(key)
	case bool:
		return rt.booleanProto.get(key)
	case *unknownVal:
		return o
	}
	return rt.softError("TypeError", "Unable to get property '"+keyText(key)+"' of undefined or null reference")
}

func (rt *Interp) objGet(o *Object, key string) Value {
	if o.com != nil {
		return rt.comGet(o, key)
	}
	if o.fn != nil {
		switch key {
		case "prototype":
			if v, ok := o.props[key]; ok {
				return v
			}
			if o.fn.lit == nil || o.fn.lit.Arrow {
				return Undefined
			}
			p := rt.newObject()
			p.setHidden("constructor", o)
			o.setHidden("prototype", p)
			return p
		case "length":
			if _, ok := o.props[key]; !ok {
				return float64(o.fn.nparams)
			}
		}
	}
	return o.get(key)
}

func (rt *Interp) getIndex(base, idx Value) Value {
	if f, ok := idx.(float64); ok {
		i := int(f)
		if float64(i) == f && i >= 0 {
			switch o := base.(type) {
			case *Object:
				if o.isArr {
					if i < len(o.arr) && o.arr[i] != nil {
						return o.arr[i]
					}
					return rt.arrayProtoIndex(o, i)
				}
				if o.com != nil {
					return rt.comCall(o, "", []Value{idx}, nil)
				}
			case string:
				if i < len(o) {
					return o[i : i+1]
				}
				return Undefined
			}
		}
	}
	return rt.getMember(base, rt.toKey(idx))
}

// arrayProtoIndex resolves a hole or an index past the end, which may be
// defined on a prototype.
func (rt *Interp) arrayProtoIndex(o *Object, i int) Value {
	if o.proto == rt.arrayProto && len(rt.arrayProto.keys) == 0 && len(rt.objectProto.keys) == 0 {
		return Undefined
	}
	return o.get(itoa(i))
}

func (rt *Interp) setMember(base Value, key string, v Value) {
	switch o := base.(type) {
	case *Object:
		if o.com != nil {
			rt.comSet(o, key, v)
			return
		}
		if o.rtv != nil {
			return
		}
		rt.put(o, key, v)
	case undefinedType, nullType, nil:
		rt.softError("TypeError", "Unable to set property '"+keyText(key)+"' of undefined or null reference")
	}
}

func (rt *Interp) setIndex(base, idx, v Value) {
	if f, ok := idx.(float64); ok {
		if o, isObj := base.(*Object); isObj && o.isArr {
			if i := int(f); float64(i) == f && i >= 0 {
				rt.setElem(o, i, v)
				return
			}
		}
	}
	rt.setMember(base, rt.toKey(idx), v)
}

// binop applies a binary operator other than && and ||.
func (rt *Interp) binop(op opcode, a, b Value) Value {
	if x, ok := a.(float64); ok {
		if y, ok := b.(float64); ok {
			switch op {
			case opAdd:
				return x + y
			case opSub:
				return x - y
			case opMul:
				return x * y
			case opLt:
				return x < y
			case opGt:
				return x > y
			case opLe:
				return x <= y
			case opGe:
				return x >= y
			case opEq, opSeq:
				return x == y
			case opNe, opSne:
				return x != y
			}
		}
	}
	switch op {
	case opAdd:
		if o, ok := a.(*Object); ok {
			a = rt.toPrimitive(o, "")
		}
		if o, ok := b.(*Object); ok {
			b = rt.toPrimitive(o, "")
		}
		if isString(a) || isString(b) {
			return rt.concat(rt.toStr(a), rt.toStr(b))
		}
		return rt.toNum(a) + rt.toNum(b)
	case opSub:
		return rt.toNum(a) - rt.toNum(b)
	case opMul:
		return rt.toNum(a) * rt.toNum(b)
	case opDiv:
		return rt.toNum(a) / rt.toNum(b)
	case opMod:
		return math.Mod(rt.toNum(a), rt.toNum(b))
	case opShl:
		return float64(rt.toInt32(a) << (rt.toUint32(b) & 31))
	case opShr:
		return float64(rt.toInt32(a) >> (rt.toUint32(b) & 31))
	case opUshr:
		return float64(rt.toUint32(a) >> (rt.toUint32(b) & 31))
	case opBitAnd:
		return float64(rt.toInt32(a) & rt.toInt32(b))
	case opBitOr:
		return float64(rt.toInt32(a) | rt.toInt32(b))
	case opBitXor:
		return float64(rt.toInt32(a) ^ rt.toInt32(b))
	}
	if isUnknown(a) {
		return a
	}
	if isUnknown(b) {
		return b
	}
	switch op {
	case opEq:
		return rt.looseEquals(a, b)
	case opNe:
		return !rt.looseEquals(a, b)
	case opSeq:
		return rt.strictEquals(a, b)
	case opSne:
		return !rt.strictEquals(a, b)
	case opLt:
		r, ok := rt.compare(a, b)
		return ok && r < 0
	case opGt:
		r, ok := rt.compare(a, b)
		return ok && r > 0
	case opLe:
		r, ok := rt.compare(a, b)
		return ok && r <= 0
	case opGe:
		r, ok := rt.compare(a, b)
		return ok && r >= 0
	case opIn:
		o, ok := b.(*Object)
		if !ok {
			return rt.softError("TypeError", "Invalid operand to 'in': Object expected")
		}
		if o.com != nil {
			return true
		}
		return o.has(rt.toKey(a))
	case opInstanceof:
		return rt.instanceOf(a, b)
	}
	return Undefined
}

// compare orders two values as the relational operators do; ok is false
// when one of them is NaN.
func (rt *Interp) compare(a, b Value) (int, bool) {
	if o, ok := a.(*Object); ok {
		a = rt.toPrimitive(o, "number")
	}
	if o, ok := b.(*Object); ok {
		b = rt.toPrimitive(o, "number")
	}
	if isString(a) && isString(b) {
		if n := min(strLen(a), strLen(b)); n > 4096 {
			rt.work(n)
		}
		return strCompare(a, b), true
	}
	x, y := rt.toNum(a), rt.toNum(b)
	switch {
	case math.IsNaN(x) || math.IsNaN(y):
		return 0, false
	case x < y:
		return -1, true
	case x > y:
		return 1, true
	}
	return 0, true
}

func (rt *Interp) instanceOf(a, b Value) Value {
	f, ok := b.(*Object)
	if !ok || f.fn == nil {
		return rt.softError("TypeError", "Function expected")
	}
	if f.fn.bound != nil {
		f = f.fn.bound.target
	}
	o, ok := a.(*Object)
	if !ok {
		return false
	}
	proto, ok := rt.objGet(f, "prototype").(*Object)
	if !ok {
		return false
	}
	for p, n := o.proto, 0; p != nil && n < 1000; p, n = p.proto, n+1 {
		if p == proto {
			return true
		}
	}
	return false
}

// concat joins two string values. Large results are built in an append
// buffer (as the VBA runtime does), so a loop that grows a string one
// piece at a time does not copy it at every step.
func (rt *Interp) concat(a, b Value) Value {
	as, aok := a.(string)
	bs, bok := b.(string)
	if !aok || !bok {
		rt.checkLen(strLen(a) + strLen(b))
		if n := strLen(a) + strLen(b); n > 4096 {
			rt.charge(2 * n)
			rt.grew(n)
		}
		return strJoin2(a, b)
	}
	n := len(as) + len(bs)
	if n < 256 || len(bs) == 0 || len(as) == 0 {
		return as + bs
	}
	rt.checkLen(n)
	rt.grew(n)
	return rt.appendString(as, bs)
}
