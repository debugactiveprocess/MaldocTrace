package jscript

import (
	"encoding/base64"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// hostEvent records a host-level event (create_object, get_object) at the
// position of the running call.
func (rt *Interp) hostEvent(typ, value string) {
	line, col := rt.lineCol(rt.pos)
	rt.record(&runtime.Event{Type: typ, Module: rt.module, Proc: rt.curFn, Line: line, Col: col,
		Resolved: []string{value}, Simulated: true, Speculative: rt.speculate})
}

// createObject implements new ActiveXObject(progID).
func (rt *Interp) createObject(args []Value) Value {
	if len(args) == 0 || isUnknown(args[0]) {
		rt.hostEvent("create_object", "")
		rt.note("ActiveXObject identifier unresolved")
		return &unknownVal{note: "ActiveXObject identifier unresolved"}
	}
	progID := rt.toText(args[0])
	rt.hostEvent("create_object", progID)
	if rt.host == nil {
		return Null
	}
	hargs := rt.toHostArgs(args)
	_, done := rt.callContext(rt.pos, rt.spans, hargs, "JScript", "ActiveXObject")
	v := rt.host.CreateObject(progID)
	done()
	return rt.fromHost(v)
}

func (rt *Interp) getObject(args []Value) Value {
	if len(args) == 0 || isUnknown(args[0]) {
		rt.hostEvent("get_object", "")
		return &unknownVal{note: "GetObject identifier unresolved"}
	}
	name := rt.toText(args[0])
	rt.hostEvent("get_object", name)
	if rt.host == nil {
		return Null
	}
	hargs := rt.toHostArgs(args)
	_, done := rt.callContext(rt.pos, rt.spans, hargs, "JScript", "GetObject")
	var v runtime.Value
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "winmgmts:") {
		v = rt.host.GetObject(strings.TrimSpace(name))
	}
	done()
	if v.Kind != runtime.KindObject {
		rt.note("GetObject moniker is not emulated: " + cutText(name, 120))
		return &unknownVal{note: "GetObject(" + cutText(name, 60) + ") is not emulated"}
	}
	return rt.fromHost(v)
}

func (rt *Interp) setupWSH() {
	g := rt.global
	ax := rt.newFunc("ActiveXObject", 1, func(rt *Interp, this Value, args []Value) Value { return rt.createObject(args) })
	ax.fn.construct = func(rt *Interp, args []Value) Value { return rt.createObject(args) }
	g.setHidden("ActiveXObject", ax)
	rt.method(g, "GetObject", 2, func(rt *Interp, this Value, args []Value) Value { return rt.getObject(args) })
	if rt.host != nil {
		if w := rt.host.GetObject("WScript"); w.Kind == runtime.KindObject {
			g.setHidden("WScript", rt.fromHost(w))
			g.setHidden("WSH", rt.fromHost(w))
		}
	}
	rt.method(g, "ScriptEngine", 0, func(*Interp, Value, []Value) Value { return "JScript" })
	rt.method(g, "ScriptEngineMajorVersion", 0, func(*Interp, Value, []Value) Value { return 5.0 })
	rt.method(g, "ScriptEngineMinorVersion", 0, func(*Interp, Value, []Value) Value { return 8.0 })
	rt.method(g, "ScriptEngineBuildVersion", 0, func(*Interp, Value, []Value) Value { return 16384.0 })
	rt.method(g, "CollectGarbage", 0, func(*Interp, Value, []Value) Value { return Undefined })

	// Enumerator walks a COM collection (or an array).
	enumProto := &Object{class: "Enumerator", proto: rt.objectProto}
	mkEnum := func(rt *Interp, args []Value) Value {
		e := &Object{class: "Enumerator", proto: enumProto}
		var items []Value
		if o, ok := arg(args, 0).(*Object); ok {
			items = rt.listOf(o)
		}
		e.arr = items
		e.prim = 0.0
		return e
	}
	rt.ctor("Enumerator", 1, enumProto, func(rt *Interp, this Value, args []Value) Value { return mkEnum(rt, args) }, mkEnum)
	pos := func(this Value) (*Object, int) {
		o, ok := this.(*Object)
		if !ok || o.class != "Enumerator" {
			return nil, 0
		}
		f, _ := o.prim.(float64)
		return o, int(f)
	}
	rt.method(enumProto, "atEnd", 0, func(rt *Interp, this Value, args []Value) Value {
		o, i := pos(this)
		return o == nil || i >= len(o.arr)
	})
	rt.method(enumProto, "item", 0, func(rt *Interp, this Value, args []Value) Value {
		o, i := pos(this)
		if o == nil || i >= len(o.arr) {
			return Undefined
		}
		return holeToUndef(o.arr[i])
	})
	rt.method(enumProto, "moveNext", 0, func(rt *Interp, this Value, args []Value) Value {
		if o, i := pos(this); o != nil && i < len(o.arr) {
			o.prim = float64(i + 1)
		}
		return Undefined
	})
	rt.method(enumProto, "moveFirst", 0, func(rt *Interp, this Value, args []Value) Value {
		if o, _ := pos(this); o != nil {
			o.prim = 0.0
		}
		return Undefined
	})

	// VBArray reads a SAFEARRAY (the bytes of responseBody, a VBScript
	// array handed over by a COM object).
	vbProto := &Object{class: "VBArray", proto: rt.objectProto}
	mkVB := func(rt *Interp, args []Value) Value {
		a := &Object{class: "VBArray", proto: vbProto}
		if o, ok := arg(args, 0).(*Object); ok {
			a.arr = rt.listOf(o)
		}
		return a
	}
	rt.ctor("VBArray", 1, vbProto, func(rt *Interp, this Value, args []Value) Value { return mkVB(rt, args) }, mkVB)
	items := func(this Value) []Value {
		if o, ok := this.(*Object); ok && o.class == "VBArray" {
			return o.arr
		}
		return nil
	}
	rt.method(vbProto, "toArray", 0, func(rt *Interp, this Value, args []Value) Value {
		rt.charge(16 * len(items(this)))
		return rt.newArray(append([]Value(nil), items(this)...))
	})
	rt.method(vbProto, "getItem", 1, func(rt *Interp, this Value, args []Value) Value {
		l := items(this)
		if i := int(toInteger(rt.toNum(arg(args, 0)))); i >= 0 && i < len(l) {
			return l[i]
		}
		return rt.throwError("RangeError", "Subscript out of range")
	})
	rt.method(vbProto, "dimensions", 0, func(*Interp, Value, []Value) Value { return 1.0 })
	rt.method(vbProto, "lbound", 1, func(*Interp, Value, []Value) Value { return 0.0 })
	rt.method(vbProto, "ubound", 1, func(rt *Interp, this Value, args []Value) Value { return float64(len(items(this)) - 1) })
}

// fallbackGlobal resolves names that JScript does not define but other
// JavaScript hosts do (Node.js, browsers). A script written for another
// host is still worth reading: outside a try block these names work, with
// a note, instead of stopping the emulation at the first line.
func (rt *Interp) fallbackGlobal(name string) (Value, bool) {
	var v Value
	switch name {
	case "global", "globalThis", "self", "window":
		v = rt.global
	case "atob":
		v = rt.newFunc("atob", 1, func(rt *Interp, this Value, args []Value) Value {
			s := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
					return -1
				}
				return r
			}, rt.toText(arg(args, 0)))
			b, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
			}
			if err != nil {
				return rt.throwError("Error", "The string to be decoded is not correctly encoded")
			}
			rt.charge(len(b))
			return string(b) // one byte per character
		})
	case "btoa":
		v = rt.newFunc("btoa", 1, func(rt *Interp, this Value, args []Value) Value {
			s, ok := rt.toStr(arg(args, 0)).(string)
			if !ok {
				return rt.throwError("Error", "The string to be encoded contains characters outside of the Latin1 range")
			}
			return base64.StdEncoding.EncodeToString([]byte(s))
		})
	case "console":
		c := rt.newObject()
		for _, m := range []string{"log", "error", "warn", "info", "debug"} {
			rt.method(c, m, 1, func(*Interp, Value, []Value) Value { return Undefined })
		}
		v = c
	default:
		return nil, false
	}
	rt.note("'" + name + "' is not defined by JScript (the script targets another JavaScript host); it is emulated so the analysis can continue")
	rt.global.setHidden(name, v)
	return v, true
}
