package jscript

import (
	"math"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Value is a JScript value: Undefined, Null, bool, float64, a string
// (string or *wstr, see str.go), *Object, or *unknownVal for a host value
// the emulation could not resolve.
type Value = interface{}

type (
	undefinedType struct{}
	nullType      struct{}
)

var (
	Undefined Value = undefinedType{}
	Null      Value = nullType{}
)

// unknownVal is a value the simulated host could not give (the size of a
// file that was never downloaded). It is truthy, so the branch that needs
// it is explored, and comparisons with it stay unknown.
type unknownVal struct{ note string }

func isUndefined(v Value) bool { _, ok := v.(undefinedType); return ok }
func isNullish(v Value) bool {
	switch v.(type) {
	case undefinedType, nullType:
		return true
	}
	return v == nil
}

func isObject(v Value) bool  { _, ok := v.(*Object); return ok }
func isUnknown(v Value) bool { _, ok := v.(*unknownVal); return ok }

func toBool(v Value) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	case undefinedType, nullType, nil:
		return false
	}
	return true
}

func typeOf(v Value) string {
	switch x := v.(type) {
	case undefinedType, nil:
		return "undefined"
	case nullType:
		return "object"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string, *wstr:
		return "string"
	case *Object:
		if x.fn != nil {
			return "function"
		}
		return "object"
	case *unknownVal:
		return "unknown"
	}
	return "undefined"
}

// toNum implements ToNumber.
func (rt *Interp) toNum(v Value) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	case nullType:
		return 0
	case string, *wstr:
		if n := strLen(x); n > 4096 {
			rt.work(n)
		}
		return strToNum(x)
	case *Object:
		return rt.toNum(rt.toPrimitive(x, "number"))
	}
	return math.NaN()
}

func (rt *Interp) toInt32(v Value) int32 {
	if f, ok := v.(float64); ok {
		return toInt32f(f)
	}
	return toInt32f(rt.toNum(v))
}

func (rt *Interp) toUint32(v Value) uint32 {
	if f, ok := v.(float64); ok {
		return toUint32f(f)
	}
	return toUint32f(rt.toNum(v))
}

// toStr implements ToString; the result is a string value.
func (rt *Interp) toStr(v Value) Value {
	switch x := v.(type) {
	case string, *wstr:
		return x
	case float64:
		return numToString(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case undefinedType, nil:
		return "undefined"
	case nullType:
		return "null"
	case *Object:
		return rt.toStr(rt.toPrimitive(x, "string"))
	case *unknownVal:
		return "undefined"
	}
	return ""
}

// toText returns ToString(v) as UTF-8.
func (rt *Interp) toText(v Value) string {
	if s, ok := v.(string); ok && isASCII(s) {
		return s
	}
	return toGo(rt.toStr(v))
}

// toKey returns the property name for a value used as an index.
func (rt *Interp) toKey(v Value) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x >= 0 && x < 1e15 && x == math.Trunc(x) {
			return itoa(int(x))
		}
		return numToString(x)
	}
	return propKey(rt.toStr(v))
}

func itoa(n int) string {
	if n >= 0 && n < 10 {
		return "0123456789"[n : n+1]
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// toPrimitive converts an object with valueOf/toString in the order the
// hint asks for.
func (rt *Interp) toPrimitive(o *Object, hint string) Value {
	if o.com != nil {
		return rt.fromHost(runtime.VString(runtime.VObject(o.com).CoerceString()))
	}
	if o.rtv != nil {
		return ""
	}
	if hint == "" {
		hint = "number"
		if o.class == "Date" {
			hint = "string"
		}
	}
	order := [2]string{"valueOf", "toString"}
	if hint == "string" {
		order = [2]string{"toString", "valueOf"}
	}
	for _, name := range order {
		f, ok := o.get(name).(*Object)
		if !ok || f.fn == nil {
			continue
		}
		if r := rt.callFunction(f, o, nil); !isObject(r) {
			return r
		}
	}
	return rt.throwError("TypeError", "Object cannot be converted to a primitive value")
}

// toObject wraps a primitive for property access.
func (rt *Interp) toObject(v Value) *Object {
	switch x := v.(type) {
	case *Object:
		return x
	case string, *wstr:
		return &Object{class: "String", proto: rt.stringProto, prim: x}
	case float64:
		return &Object{class: "Number", proto: rt.numberProto, prim: x}
	case bool:
		return &Object{class: "Boolean", proto: rt.booleanProto, prim: x}
	}
	return nil
}

func (rt *Interp) strictEquals(a, b Value) bool {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case string, *wstr:
		if !isString(b) {
			return false
		}
		if n := strLen(a); n > 4096 && n == strLen(b) {
			rt.work(n)
		}
		return strEqual(a, b)
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case undefinedType, nil:
		return isUndefined(b) || b == nil
	case nullType:
		_, ok := b.(nullType)
		return ok
	case *Object:
		y, ok := b.(*Object)
		if !ok {
			return false
		}
		if x.com != nil && y.com != nil {
			return sameHost(x.com, y.com)
		}
		return x == y
	}
	return false
}

func sameHost(a, b runtime.Object) (same bool) {
	defer func() { _ = recover() }() // uncomparable dynamic types
	return a == b
}

func (rt *Interp) looseEquals(a, b Value) bool {
	for i := 0; i < 4; i++ {
		_, aobj := a.(*Object)
		_, bobj := b.(*Object)
		switch {
		case isNullish(a) && isNullish(b):
			return true
		case isNullish(a) || isNullish(b):
			return false
		case aobj && bobj, isString(a) && isString(b):
			return rt.strictEquals(a, b)
		case aobj:
			a = rt.toPrimitive(a.(*Object), "")
		case bobj:
			b = rt.toPrimitive(b.(*Object), "")
		default:
			return rt.toNum(a) == rt.toNum(b)
		}
	}
	return false
}
