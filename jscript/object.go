package jscript

import (
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Object is a JScript object: a plain object, an array, a function, a
// wrapper of a primitive, or the wrapper of a simulated COM object.
type Object struct {
	class string
	proto *Object
	props map[string]Value
	// keys lists the enumerable own properties in creation order.
	keys []string
	// arr holds the elements of an array; nil entries are holes.
	arr   []Value
	isArr bool
	fn    *funcData
	prim  Value
	re    *regex
	// com is a simulated COM object of the emulation host; rtv an opaque
	// host value (a SAFEARRAY of bytes, for instance) passed back unchanged.
	com runtime.Object
	rtv *runtime.Value
}

type nativeFn func(rt *Interp, this Value, args []Value) Value

type funcData struct {
	name   string
	lit    *FuncLit
	scope  *scope
	prog   *Program
	native nativeFn
	// construct is the behaviour of a native function under "new".
	construct func(rt *Interp, args []Value) Value
	bound     *boundFn
	nparams   int
}

type boundFn struct {
	target *Object
	this   Value
	args   []Value
}

// maxArrayLen bounds the length of an array.
const maxArrayLen = 1 << 24

func (rt *Interp) newObject() *Object { return &Object{class: "Object", proto: rt.objectProto} }

func (rt *Interp) newArray(elems []Value) *Object {
	return &Object{class: "Array", proto: rt.arrayProto, isArr: true, arr: elems}
}

// getOwn returns an own property.
func (o *Object) getOwn(key string) (Value, bool) {
	if o.isArr {
		if key == "length" {
			return float64(len(o.arr)), true
		}
		if len(key) > 0 && key[0] >= '0' && key[0] <= '9' {
			if i, ok := arrayIndex(key); ok {
				if i < len(o.arr) && o.arr[i] != nil {
					return o.arr[i], true
				}
				return nil, false
			}
		}
	}
	if o.prim != nil && o.class == "String" {
		if key == "length" {
			return float64(strLen(o.prim)), true
		}
		if i, ok := arrayIndex(key); ok && i < strLen(o.prim) {
			return strSub(o.prim, i, i+1), true
		}
	}
	v, ok := o.props[key]
	return v, ok
}

// get looks a property up along the prototype chain.
func (o *Object) get(key string) Value {
	for cur, n := o, 0; cur != nil && n < 1000; cur, n = cur.proto, n+1 {
		if v, ok := cur.getOwn(key); ok {
			return v
		}
	}
	return Undefined
}

func (o *Object) has(key string) bool {
	for cur, n := o, 0; cur != nil && n < 1000; cur, n = cur.proto, n+1 {
		if _, ok := cur.getOwn(key); ok {
			return true
		}
	}
	return false
}

// setHidden defines a non-enumerable property (builtins).
func (o *Object) setHidden(key string, v Value) {
	if o.props == nil {
		o.props = map[string]Value{}
	}
	o.props[key] = v
}

// put assigns an own property; new properties are enumerable.
func (rt *Interp) put(o *Object, key string, v Value) {
	if o.isArr {
		if key == "length" {
			rt.setArrayLen(o, rt.toNum(v))
			return
		}
		if len(key) > 0 && key[0] >= '0' && key[0] <= '9' {
			if i, ok := arrayIndex(key); ok {
				rt.setElem(o, i, v)
				return
			}
		}
	}
	if o.props == nil {
		o.props = map[string]Value{}
	}
	if _, ok := o.props[key]; !ok {
		if len(o.props) >= maxProps {
			rt.limit("JScriptMemory", "object property limit reached")
			return
		}
		o.keys = append(o.keys, key)
	}
	o.props[key] = v
}

// maxProps bounds the properties of one object.
const maxProps = 1 << 20

func (rt *Interp) setElem(o *Object, i int, v Value) {
	if i < len(o.arr) {
		o.arr[i] = v
		return
	}
	if i >= maxArrayLen {
		rt.limit("JScriptMemory", "array length limit reached")
		rt.throwError("RangeError", "Out of memory")
	}
	if i > len(o.arr)+1024 {
		rt.charge(16 * (i - len(o.arr)))
	}
	for len(o.arr) < i {
		o.arr = append(o.arr, nil)
	}
	o.arr = append(o.arr, v)
	if len(o.arr)&1023 == 0 {
		rt.charge(16 * 1024)
		rt.grew(len(o.arr))
	}
}

func (rt *Interp) setArrayLen(o *Object, f float64) {
	n := int(f)
	if f < 0 || float64(n) != f || n > maxArrayLen {
		if n > maxArrayLen {
			rt.limit("JScriptMemory", "array length limit reached")
		}
		rt.throwError("RangeError", "Array length must be a finite positive integer")
		return
	}
	if n <= len(o.arr) {
		o.arr = o.arr[:n]
		return
	}
	rt.charge(16 * (n - len(o.arr)))
	o.arr = append(o.arr, make([]Value, n-len(o.arr))...)
}

func (o *Object) delete(key string) {
	if o.isArr {
		if i, ok := arrayIndex(key); ok {
			if i < len(o.arr) {
				o.arr[i] = nil
			}
			return
		}
	}
	if _, ok := o.props[key]; !ok {
		return
	}
	delete(o.props, key)
	for i, k := range o.keys {
		if k == key {
			o.keys = append(o.keys[:i:i], o.keys[i+1:]...)
			break
		}
	}
}

// ownKeys lists the enumerable own property names: array indices first.
func (o *Object) ownKeys() []string {
	var out []string
	if o.isArr {
		for i, v := range o.arr {
			if v != nil {
				out = append(out, itoa(i))
			}
		}
	}
	if o.prim != nil && o.class == "String" {
		for i := 0; i < strLen(o.prim); i++ {
			out = append(out, itoa(i))
		}
	}
	return append(out, o.keys...)
}

// enumKeys lists the names a for-in loop visits: own properties, then
// those of the prototypes not shadowed.
func (o *Object) enumKeys() []string {
	out := o.ownKeys()
	var seen map[string]bool
	for p, n := o.proto, 0; p != nil && n < 1000; p, n = p.proto, n+1 {
		if len(p.keys) == 0 && !p.isArr {
			continue
		}
		if seen == nil {
			seen = map[string]bool{}
			for _, k := range out {
				seen[k] = true
			}
		}
		for _, k := range p.ownKeys() {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

// newFunc creates a native function object.
func (rt *Interp) newFunc(name string, nparams int, fn nativeFn) *Object {
	return &Object{class: "Function", proto: rt.functionProto, fn: &funcData{name: name, native: fn, nparams: nparams}}
}

// method defines a non-enumerable native method on o.
func (rt *Interp) method(o *Object, name string, nparams int, fn nativeFn) {
	o.setHidden(name, rt.newFunc(name, nparams, fn))
}

func arg(args []Value, i int) Value {
	if i < len(args) {
		return args[i]
	}
	return Undefined
}
