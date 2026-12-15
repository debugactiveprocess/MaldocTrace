package jscript

import (
	"math"
	"reflect"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// The simulated COM objects of the emulation host (WScript.Shell,
// FileSystemObject, XMLHTTP, ADODB.Stream, WMI...) are shared with the
// VBA/VBScript runtime. They take and return runtime.Value; this file
// converts values both ways and brackets every call with an event context,
// so the events they record carry the script location and arguments.

// maxComCache bounds the wrappers remembered for object identity.
const maxComCache = 4096

// jsRef lets a JScript object travel through the host (stored in a
// Scripting.Dictionary, passed as a callback) and come back unchanged.
type jsRef struct {
	rt *Interp
	o  *Object
}

func (r *jsRef) TypeName() string { return "JScript object" }
func (r *jsRef) Get(name string) runtime.Value {
	var v Value = Undefined
	if r.rt.protect(func() { v = r.rt.objGet(r.o, name) }) != nil {
		return runtime.VEmpty
	}
	return r.rt.toHost(v)
}
func (r *jsRef) Set(name string, v runtime.Value) { r.rt.put(r.o, name, r.rt.fromHost(v)) }
func (r *jsRef) Call(name string, args []runtime.Value) runtime.Value {
	return runtime.NewUnknown("JScript object called from the host")
}

// wrapHost returns the JScript view of a simulated COM object.
func (rt *Interp) wrapHost(o runtime.Object) *Object {
	if ref, ok := o.(*jsRef); ok {
		return ref.o
	}
	cacheable := reflect.TypeOf(o).Kind() == reflect.Pointer
	if cacheable {
		if w := rt.comCache[o]; w != nil {
			return w
		}
	}
	w := &Object{class: "COM", com: o}
	if cacheable && len(rt.comCache) < maxComCache {
		if rt.comCache == nil {
			rt.comCache = map[runtime.Object]*Object{}
		}
		rt.comCache[o] = w
	}
	return w
}

// fromHost converts a host value to a JScript value.
func (rt *Interp) fromHost(v runtime.Value) Value {
	switch v.Kind {
	case runtime.KindString:
		return fromGo(v.Str)
	case runtime.KindInt:
		return float64(v.Int)
	case runtime.KindFloat:
		return v.Float
	case runtime.KindBool:
		return v.B
	case runtime.KindNull, runtime.KindNothing:
		return Null
	case runtime.KindObject:
		if v.Obj == nil {
			return Null
		}
		return rt.wrapHost(v.Obj)
	case runtime.KindArray:
		// A SAFEARRAY: opaque to JScript (VBArray reads it), and handed
		// back to the host as it is (stream.Write(http.responseBody)).
		cp := v
		return &Object{class: "SafeArray", rtv: &cp}
	case runtime.KindUnknown:
		return &unknownVal{note: v.Unknown}
	}
	return Undefined
}

// toHost converts a JScript value to a host value.
func (rt *Interp) toHost(v Value) runtime.Value {
	switch x := v.(type) {
	case string, *wstr:
		s := toGo(x)
		if len(s) > 4096 {
			rt.sent(len(s))
		}
		return runtime.VString(s)
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return runtime.VInt(int64(x))
		}
		return runtime.VFloat(x)
	case bool:
		return runtime.VBool(x)
	case nullType:
		return runtime.VNull
	case *unknownVal:
		return runtime.NewUnknown(x.note)
	case *Object:
		switch {
		case x.com != nil:
			return runtime.VObject(x.com)
		case x.rtv != nil:
			return *x.rtv
		case x.isArr:
			if len(x.arr) > 1<<16 {
				return runtime.VObject(&jsRef{rt: rt, o: x})
			}
			arr := make([]runtime.Value, len(x.arr))
			for i, e := range x.arr {
				if eo, ok := e.(*Object); ok && eo.isArr {
					arr[i] = runtime.VObject(&jsRef{rt: rt, o: eo})
					continue
				}
				arr[i] = rt.toHost(e)
			}
			return runtime.VArray(arr)
		case x.prim != nil && x.class != "Date":
			return rt.toHost(x.prim)
		case x.class == "Date":
			return runtime.VString(rt.toText(x))
		}
		return runtime.VObject(&jsRef{rt: rt, o: x})
	}
	return runtime.VEmpty
}

// sent accounts for data handed to the host (file contents, command
// lines, dictionary keys): the host keeps what it is given, so the total is
// bounded.
func (rt *Interp) sent(n int) {
	rt.work(n)
	if rt.hostBytes += n; rt.hostBytes > maxHostData {
		rt.limit("JScriptHostData", "host data limit reached: the script passed more than 32 MB to simulated objects")
		rt.halt("the emulation stopped at the host data limit")
	}
}

func (rt *Interp) toHostArgs(args []Value) []runtime.Value {
	out := make([]runtime.Value, len(args))
	for i, a := range args {
		out[i] = rt.toHost(a)
	}
	return out
}

// callContext builds the event that describes a host call and pushes it as
// the context of the events the host records during the call.
func (rt *Interp) callContext(pos int, spans [][2]int, hargs []runtime.Value, receiver, method string) (*runtime.Event, func()) {
	line, col := rt.lineCol(pos)
	e := &runtime.Event{Module: rt.module, Proc: rt.curFn, Line: line, Col: col, Receiver: receiver, Method: method, Simulated: true, Speculative: rt.speculate}
	for i, v := range hargs {
		raw := ""
		if i < len(spans) && rt.prog != nil {
			raw = sourceText(rt.prog.Source, spans[i][0], spans[i][1])
		}
		value := v.CoerceString()
		e.Raw = append(e.Raw, raw)
		e.Resolved = append(e.Resolved, value)
		e.Arguments = append(e.Arguments, runtime.Argument{Original: raw, Value: value, Kind: v.Kind.String(), UnknownReason: v.Unknown})
	}
	if h, ok := rt.host.(runtime.CallContextHost); ok {
		return e, h.PushCall(e)
	}
	return e, func() {}
}

func (rt *Interp) record(e *runtime.Event) {
	if rt.host != nil {
		rt.host.Record(e)
	}
}

// comCall calls a method of a simulated COM object (name "" is the default
// member: obj(args)).
func (rt *Interp) comCall(o *Object, name string, args []Value, x *Call) Value {
	rt.tick()
	if strings.EqualFold(name, "sleep") && len(args) > 0 {
		// Waiting moves the simulated clock, not the analysis.
		if ms := rt.toNum(args[0]); ms > 0 && ms < 1e12 {
			rt.clock += ms
		}
	}
	hargs := rt.toHostArgs(args)
	pos, spans := rt.pos, [][2]int(nil)
	if x != nil {
		pos, spans = x.Pos, x.ArgSpans
	}
	if o.com.TypeName() == "WScript" {
		switch strings.ToLower(name) {
		case "createobject":
			rt.pos = pos
			rt.hostEvent("create_object", rt.toText(arg(args, 0)))
		case "getobject":
			rt.pos = pos
			rt.hostEvent("get_object", rt.toText(arg(args, 0)))
		case "quit":
			// A loader leaves early when it dislikes where it runs, so
			// the first calls are ignored to see what it would do next;
			// a script that keeps calling Quit is in its exit path.
			if rt.quits++; rt.quits > maxQuitCalls {
				rt.halted = true
				panic(haltSig{})
			}
		}
	}
	e, done := rt.callContext(pos, spans, hargs, o.com.TypeName(), name)
	v := o.com.Call(name, hargs)
	done()
	if v.IsUnknown() {
		if m, ok := o.com.(runtime.MethodModeler); ok && m.ModelsMethod(name) {
			return rt.fromHost(v)
		}
		if name == "" {
			// obj(i) on an object without a default member.
			return rt.fromHost(v)
		}
		reason := "unsupported method " + o.com.TypeName() + "." + name
		e.Type = "unresolved_call"
		e.Extra = map[string]string{"reason": reason}
		rt.record(e)
		rt.note(reason)
		return &unknownVal{note: reason}
	}
	rt.afterCall(o, name)
	return rt.fromHost(v)
}

// afterCall runs the handlers a call triggers: send on an XMLHTTP object
// calls its onreadystatechange function, as the request completing would.
func (rt *Interp) afterCall(o *Object, name string) {
	if len(o.props) == 0 || !strings.EqualFold(name, "send") {
		return
	}
	for _, h := range []string{"onreadystatechange", "onload"} {
		if f, ok := o.props[h].(*Object); ok && f.fn != nil {
			rt.callFunction(f, o, nil)
		}
	}
}

// comGet reads a property. Function values the script stored on the object
// (event handlers) are kept on the wrapper.
func (rt *Interp) comGet(o *Object, name string) Value {
	if len(o.props) > 0 {
		if v, ok := o.props[strings.ToLower(name)]; ok {
			return v
		}
	}
	text := keyText(name)
	_, done := rt.callContext(rt.pos, nil, nil, o.com.TypeName(), text)
	v := o.com.Get(text)
	done()
	out := rt.fromHost(v)
	// The text of a response that was not fetched: a loader tests it
	// (if (!text) return) before it writes or runs it, so an empty string
	// would end the script where the real one goes on. The placeholder is
	// a comment, so that evaluating it does nothing.
	if strings.EqualFold(text, "responseText") && o.com.TypeName() == "XMLHTTP" && isString(out) && rt.toText(out) == "" {
		return fromGo(notFetched)
	}
	return out
}

// notFetched stands for the text of an HTTP response.
const notFetched = "/* response not fetched: the analysis makes no network requests */"

func (rt *Interp) comSet(o *Object, name string, v Value) {
	if f, ok := v.(*Object); ok && f.fn != nil {
		o.setHidden(strings.ToLower(name), f)
		return
	}
	hv := rt.toHost(v)
	_, done := rt.callContext(rt.pos, nil, []runtime.Value{hv}, o.com.TypeName(), keyText(name))
	o.com.Set(keyText(name), hv)
	done()
}

// comAssign implements obj.name(args) = v and obj(args) = v.
func (rt *Interp) comAssign(o *Object, name string, args []Value, v Value, x *Call) {
	hargs, hv := rt.toHostArgs(args), rt.toHost(v)
	target := o.com
	_, done := rt.callContext(x.Pos, x.ArgSpans, hargs, target.TypeName(), name)
	defer done()
	if name != "" && !strings.EqualFold(name, "item") && !strings.EqualFold(name, "value") {
		// obj.Prop(args) = v: the property returns the collection.
		inner := target.Call(name, nil)
		if inner.Kind != runtime.KindObject || inner.Obj == nil {
			inner = target.Get(name)
		}
		if inner.Kind == runtime.KindObject && inner.Obj != nil {
			target = inner.Obj
		}
	}
	if is, ok := target.(runtime.IndexSetter); ok {
		is.SetIndexed(hargs, hv)
		return
	}
	if len(args) == 0 {
		target.Set(name, hv)
		return
	}
	rt.note("assignment to " + o.com.TypeName() + "." + name + "(...) is not emulated")
}

// hostItems lists the members of a COM collection (the "_items" convention
// of the emulation host) or of a SAFEARRAY.
func (rt *Interp) hostItems(o *Object) []Value {
	var v runtime.Value
	switch {
	case o.rtv != nil:
		v = *o.rtv
	case o.com != nil:
		v = o.com.Get("_items")
	}
	if v.Kind != runtime.KindArray {
		return nil
	}
	out := make([]Value, len(v.Arr))
	for i, e := range v.Arr {
		out[i] = rt.fromHost(e)
	}
	return out
}
