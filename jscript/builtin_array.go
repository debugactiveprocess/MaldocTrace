package jscript

import (
	"sort"
)

func (rt *Interp) setupArray() {
	p := rt.arrayProto
	mk := func(rt *Interp, args []Value) Value {
		if len(args) == 1 {
			if f, ok := args[0].(float64); ok {
				a := rt.newArray(nil)
				rt.setArrayLen(a, f)
				return a
			}
		}
		rt.charge(16 * len(args))
		return rt.newArray(append([]Value(nil), args...))
	}
	c := rt.ctor("Array", 1, p, func(rt *Interp, this Value, args []Value) Value { return mk(rt, args) }, mk)
	rt.method(c, "isArray", 1, func(rt *Interp, this Value, args []Value) Value {
		o, ok := arg(args, 0).(*Object)
		return ok && o.isArr && o.class == "Array"
	})

	rt.method(p, "join", 1, func(rt *Interp, this Value, args []Value) Value {
		var sep Value = ","
		if len(args) > 0 && !isUndefined(args[0]) {
			sep = rt.toStr(args[0])
		}
		return rt.join(rt.listOf(this), sep)
	})
	toString := func(rt *Interp, this Value, args []Value) Value { return rt.join(rt.listOf(this), ",") }
	rt.method(p, "toString", 0, toString)
	rt.method(p, "toLocaleString", 0, toString)
	rt.method(p, "push", 1, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok {
			return Undefined
		}
		for _, v := range args {
			rt.setElem(a, len(a.arr), v)
		}
		return float64(len(a.arr))
	})
	rt.method(p, "pop", 0, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok || len(a.arr) == 0 {
			return Undefined
		}
		v := a.arr[len(a.arr)-1]
		a.arr = a.arr[:len(a.arr)-1]
		return holeToUndef(v)
	})
	rt.method(p, "shift", 0, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok || len(a.arr) == 0 {
			return Undefined
		}
		v := a.arr[0]
		// Reslicing keeps shift O(1): obfuscator.io rotates its string
		// array with push(shift()) thousands of times.
		a.arr = a.arr[1:]
		return holeToUndef(v)
	})
	rt.method(p, "unshift", 1, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok {
			return Undefined
		}
		if len(a.arr)+len(args) > maxArrayLen {
			rt.limit("JScriptMemory", "array length limit reached")
			return rt.throwError("RangeError", "Out of memory")
		}
		rt.charge(16 * (len(a.arr) + len(args)))
		a.arr = append(append(make([]Value, 0, len(a.arr)+len(args)), args...), a.arr...)
		return float64(len(a.arr))
	})
	rt.method(p, "slice", 2, func(rt *Interp, this Value, args []Value) Value {
		list := rt.listOf(this)
		from, to := sliceRange(rt, args, len(list))
		rt.charge(16 * (to - from))
		return rt.newArray(append([]Value(nil), list[from:to]...))
	})
	rt.method(p, "splice", 2, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok {
			return rt.newArray(nil)
		}
		n := len(a.arr)
		start := clampIndex(rt.toNum(arg(args, 0)), n)
		count := n - start
		if len(args) > 1 {
			count = int(min(max(toInteger(rt.toNum(args[1])), 0), float64(n-start)))
		} else if len(args) == 0 {
			count = 0
		}
		removed := append([]Value(nil), a.arr[start:start+count]...)
		var ins []Value
		if len(args) > 2 {
			ins = args[2:]
		}
		if n-count+len(ins) > maxArrayLen {
			rt.limit("JScriptMemory", "array length limit reached")
			return rt.throwError("RangeError", "Out of memory")
		}
		rest := append([]Value(nil), a.arr[start+count:]...)
		a.arr = append(append(a.arr[:start], ins...), rest...)
		rt.charge(16 * len(a.arr))
		return rt.newArray(removed)
	})
	rt.method(p, "concat", 1, func(rt *Interp, this Value, args []Value) Value {
		out := rt.listOf(this)
		if o, ok := this.(*Object); !ok || !o.isArr {
			out = []Value{this}
		}
		for _, a := range args {
			if o, ok := a.(*Object); ok && o.isArr {
				out = append(out, o.arr...)
			} else {
				out = append(out, a)
			}
			if len(out) > maxArrayLen {
				rt.limit("JScriptMemory", "array length limit reached")
				return rt.throwError("RangeError", "Out of memory")
			}
		}
		rt.charge(16 * len(out))
		return rt.newArray(out)
	})
	rt.method(p, "reverse", 0, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok {
			return this
		}
		for i, j := 0, len(a.arr)-1; i < j; i, j = i+1, j-1 {
			a.arr[i], a.arr[j] = a.arr[j], a.arr[i]
		}
		return a
	})
	rt.method(p, "sort", 1, func(rt *Interp, this Value, args []Value) Value {
		a, ok := rt.thisArray(this)
		if !ok {
			return this
		}
		rt.sortArray(a, arg(args, 0))
		return a
	})
	index := func(last bool) nativeFn {
		return func(rt *Interp, this Value, args []Value) Value {
			list := rt.listOf(this)
			want := arg(args, 0)
			if last {
				from := len(list) - 1
				if len(args) > 1 {
					from = clampIndex(rt.toNum(args[1]), len(list))
					if from >= len(list) {
						from = len(list) - 1
					}
				}
				for i := from; i >= 0; i-- {
					if rt.strictEquals(list[i], want) {
						return float64(i)
					}
				}
				return -1.0
			}
			for i := clampIndex(rt.toNum(arg(args, 1)), len(list)); i < len(list); i++ {
				if rt.strictEquals(list[i], want) {
					return float64(i)
				}
			}
			return -1.0
		}
	}
	rt.method(p, "indexOf", 1, index(false))
	rt.method(p, "lastIndexOf", 1, index(true))
	rt.method(p, "includes", 1, func(rt *Interp, this Value, args []Value) Value {
		for _, v := range rt.listOf(this) {
			if rt.strictEquals(v, arg(args, 0)) {
				return true
			}
		}
		return false
	})
	rt.setupArrayIter(p)
}

func holeToUndef(v Value) Value {
	if v == nil {
		return Undefined
	}
	return v
}

func (rt *Interp) thisArray(this Value) (*Object, bool) {
	o, ok := this.(*Object)
	if !ok || !o.isArr {
		rt.softError("TypeError", "Array expected")
		return nil, false
	}
	return o, true
}

func sliceRange(rt *Interp, args []Value, n int) (int, int) {
	from := clampIndex(rt.toNum(arg(args, 0)), n)
	to := n
	if len(args) > 1 && !isUndefined(args[1]) {
		to = clampIndex(rt.toNum(args[1]), n)
	}
	if to < from {
		to = from
	}
	return from, to
}

// join concatenates the string forms of the elements.
func (rt *Interp) join(list []Value, sep Value) Value {
	parts := make([]Value, len(list))
	total, wide := 0, false
	if _, ok := sep.(string); !ok {
		wide = true
	}
	for i, v := range list {
		var s Value = ""
		if !isNullish(v) {
			if o, ok := v.(*Object); ok && o.isArr && rt.nest > maxNest-200 {
				s = "" // a self-referencing array
			} else {
				s = rt.toStr(v)
			}
		}
		if _, ok := s.(string); !ok {
			wide = true
		}
		parts[i] = s
		total += strLen(s) + strLen(sep)
	}
	rt.checkLen(total)
	if total > 4096 {
		rt.charge(total)
		rt.grew(total)
	}
	if !wide {
		b := make([]byte, 0, total)
		sp := sep.(string)
		for i, s := range parts {
			if i > 0 {
				b = append(b, sp...)
			}
			b = append(b, s.(string)...)
		}
		return string(b)
	}
	u := make([]uint16, 0, total)
	su := strUnits(sep)
	for i, s := range parts {
		if i > 0 {
			u = append(u, su...)
		}
		if x, ok := s.(string); ok {
			for k := 0; k < len(x); k++ {
				u = append(u, uint16(x[k]))
			}
		} else {
			u = append(u, strUnits(s)...)
		}
	}
	return fromUnits(u)
}

func (rt *Interp) sortArray(a *Object, cmp Value) {
	f, _ := cmp.(*Object)
	if f != nil && f.fn == nil {
		f = nil
	}
	var keys []Value
	if f == nil {
		keys = make([]Value, len(a.arr))
		for i, v := range a.arr {
			if !isNullish(v) {
				keys[i] = rt.toStr(v)
			}
		}
	}
	idx := make([]int, len(a.arr))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool {
		x, y := a.arr[idx[i]], a.arr[idx[j]]
		switch {
		case isNullish(x):
			return false
		case isNullish(y):
			return true
		}
		if f != nil {
			return rt.toNum(rt.callFunction(f, Undefined, []Value{x, y})) < 0
		}
		return strCompare(keys[idx[i]], keys[idx[j]]) < 0
	})
	out := make([]Value, len(a.arr))
	for i, k := range idx {
		out[i] = a.arr[k]
	}
	a.arr = out
}

func (rt *Interp) setupArrayIter(p *Object) {
	// each calls fn(element, index, array) for the elements present when
	// the loop started, as long as visit returns true.
	each := func(rt *Interp, this Value, args []Value, visit func(i int, v, r Value) bool) {
		f, ok := arg(args, 0).(*Object)
		if !ok || f.fn == nil {
			rt.softError("TypeError", "Function expected")
			return
		}
		list := rt.listOf(this)
		for i, v := range list {
			if o, isArr := this.(*Object); isArr && o.isArr {
				if i >= len(o.arr) {
					break
				}
				if o.arr[i] == nil {
					continue // holes are skipped
				}
				v = o.arr[i]
			}
			if !visit(i, v, rt.callFunction(f, arg(args, 1), []Value{v, float64(i), this})) {
				return
			}
		}
	}
	rt.method(p, "forEach", 1, func(rt *Interp, this Value, args []Value) Value {
		each(rt, this, args, func(int, Value, Value) bool { return true })
		return Undefined
	})
	rt.method(p, "map", 1, func(rt *Interp, this Value, args []Value) Value {
		out := make([]Value, len(rt.listOf(this)))
		each(rt, this, args, func(i int, v, r Value) bool { out[i] = r; return true })
		rt.charge(16 * len(out))
		return rt.newArray(out)
	})
	rt.method(p, "filter", 1, func(rt *Interp, this Value, args []Value) Value {
		var out []Value
		each(rt, this, args, func(i int, v, r Value) bool {
			if toBool(r) {
				out = append(out, v)
			}
			return true
		})
		rt.charge(16 * len(out))
		return rt.newArray(out)
	})
	rt.method(p, "some", 1, func(rt *Interp, this Value, args []Value) Value {
		found := false
		each(rt, this, args, func(i int, v, r Value) bool { found = toBool(r); return !found })
		return found
	})
	rt.method(p, "every", 1, func(rt *Interp, this Value, args []Value) Value {
		all := true
		each(rt, this, args, func(i int, v, r Value) bool { all = toBool(r); return all })
		return all
	})
	rt.method(p, "find", 1, func(rt *Interp, this Value, args []Value) Value {
		var found Value = Undefined
		each(rt, this, args, func(i int, v, r Value) bool {
			if toBool(r) {
				found = v
				return false
			}
			return true
		})
		return found
	})
	reduce := func(right bool) nativeFn {
		return func(rt *Interp, this Value, args []Value) Value {
			f, ok := arg(args, 0).(*Object)
			if !ok || f.fn == nil {
				return rt.softError("TypeError", "Function expected")
			}
			list := rt.listOf(this)
			order := make([]int, 0, len(list))
			for i := range list {
				if o, isArr := this.(*Object); isArr && o.isArr && o.arr[i] == nil {
					continue
				}
				order = append(order, i)
			}
			if right {
				for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
					order[i], order[j] = order[j], order[i]
				}
			}
			var acc Value
			if len(args) > 1 {
				acc = args[1]
			} else {
				if len(order) == 0 {
					return rt.throwError("TypeError", "Reduce of empty array with no initial value")
				}
				acc, order = list[order[0]], order[1:]
			}
			for _, i := range order {
				acc = rt.callFunction(f, Undefined, []Value{acc, list[i], float64(i), this})
			}
			return acc
		}
	}
	rt.method(p, "reduce", 1, reduce(false))
	rt.method(p, "reduceRight", 1, reduce(true))
}
