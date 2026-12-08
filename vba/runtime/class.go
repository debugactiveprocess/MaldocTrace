package runtime

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
)

// VBScript classes (Class ... End Class). An instance keeps its member
// variables; its procedures run in this interpreter with the members visible
// as variables and Me bound to the instance.

type classInfo struct {
	name     string
	fields   []*ast.Dim
	methods  map[string]*ast.Proc // Sub and Function
	getters  map[string]*ast.Proc // Property Get
	letters  map[string]*ast.Proc // Property Let
	setters  map[string]*ast.Proc // Property Set
	defaultP *ast.Proc
}

func newClassInfo(c *ast.Class) *classInfo {
	ci := &classInfo{name: c.Name, fields: c.Fields, methods: map[string]*ast.Proc{},
		getters: map[string]*ast.Proc{}, letters: map[string]*ast.Proc{}, setters: map[string]*ast.Proc{}}
	for _, p := range c.Procs {
		low := strings.ToLower(p.Name)
		switch {
		case p.Kind != ast.ProcProperty:
			ci.methods[low] = p
		case p.PropKind == "let":
			ci.letters[low] = p
		case p.PropKind == "set":
			ci.setters[low] = p
		default:
			ci.getters[low] = p
		}
		if p.Default && p.PropKind != "let" && p.PropKind != "set" {
			ci.defaultP = p
		}
	}
	return ci
}

// callable returns the procedure invoked by name(args) on an instance.
func (ci *classInfo) callable(low string) *ast.Proc {
	if p := ci.methods[low]; p != nil {
		return p
	}
	return ci.getters[low]
}

// ClassInstance is an object created with New <Class>.
type ClassInstance struct {
	rt     *Interp
	cls    *classInfo
	fields map[string]Value
	arrays map[string]*arrayData
}

func (o *ClassInstance) TypeName() string { return o.cls.name }

func (o *ClassInstance) Get(name string) Value {
	low := strings.ToLower(name)
	if a, ok := o.arrays[low]; ok {
		return VArray(a.elems)
	}
	if v, ok := o.fields[low]; ok {
		return v
	}
	if p := o.cls.callable(low); p != nil {
		return o.rt.callMethod(o, p, nil)
	}
	return NewUnknown("member " + name + " not defined in class " + o.cls.name)
}

func (o *ClassInstance) Set(name string, v Value) {
	low := strings.ToLower(name)
	p := o.cls.letters[low]
	if s := o.cls.setters[low]; s != nil && (p == nil || v.Kind == KindObject || v.Kind == KindNothing) {
		p = s
	}
	if p != nil {
		o.rt.callMethod(o, p, []Value{v})
		return
	}
	if a, ok := o.arrays[low]; ok && v.Kind != KindArray {
		_ = a
		delete(o.arrays, low)
	}
	o.fields[low] = v
}

func (o *ClassInstance) Call(name string, args []Value) Value {
	if name == "" {
		if o.cls.defaultP != nil {
			return o.rt.callMethod(o, o.cls.defaultP, args)
		}
		return NewUnknown("class " + o.cls.name + " has no default member")
	}
	low := strings.ToLower(name)
	if p := o.cls.callable(low); p != nil {
		return o.rt.callMethod(o, p, args)
	}
	if a, ok := o.arrays[low]; ok {
		if len(args) == 0 {
			return VArray(a.elems)
		}
		idx, _ := args[0].CoerceInt()
		if pos := int(idx - a.lower); pos >= 0 && pos < len(a.elems) {
			return a.elems[pos]
		}
		return NewUnknown("array index out of range")
	}
	if v, ok := o.fields[low]; ok {
		switch {
		case len(args) == 0:
			return v
		case v.Kind == KindObject:
			return v.Obj.Call("", args)
		case v.Kind == KindArray:
			if n, ok := args[0].CoerceInt(); ok && n >= 0 && n < int64(len(v.Arr)) {
				return v.Arr[n]
			}
			return NewUnknown("array index out of range")
		}
	}
	return NewUnknown("member " + name + " not defined in class " + o.cls.name)
}

// newInstance creates an instance and runs Class_Initialize.
func (rt *Interp) newInstance(ci *classInfo) Value {
	o := &ClassInstance{rt: rt, cls: ci, fields: map[string]Value{}, arrays: map[string]*arrayData{}}
	for _, d := range ci.fields {
		low := strings.ToLower(d.Name)
		if len(d.Bounds) == 0 {
			o.fields[low] = VEmpty
			continue
		}
		lower, upper := int64(0), int64(0)
		if len(d.Bounds) == 2 {
			lower, _ = rt.eval(d.Bounds[0]).CoerceInt()
			upper, _ = rt.eval(d.Bounds[1]).CoerceInt()
		} else {
			upper, _ = rt.eval(d.Bounds[0]).CoerceInt()
		}
		n := upper - lower + 1
		if n < 0 || n > 1_000_000 {
			n = 0
		}
		elems := make([]Value, n)
		for i := range elems {
			elems[i] = VEmpty
		}
		o.arrays[low] = &arrayData{lower: lower, elems: elems}
		o.fields[low] = VArray(elems)
	}
	if p := ci.methods["class_initialize"]; p != nil {
		rt.callMethod(o, p, nil)
	}
	return VObject(o)
}

// callMethod runs a procedure of a class instance: the instance's member
// variables form the scope just below the procedure's own, its array members
// are visible by name, and Me is the instance.
func (rt *Interp) callMethod(o *ClassInstance, p *ast.Proc, args []Value) Value {
	if rt.halted {
		return NewUnknown("execution halted")
	}
	names := make([]string, 0, len(o.fields))
	for name := range o.fields {
		names = append(names, name)
	}
	saved := make(map[string]*arrayData, len(names))
	for _, name := range names {
		if a, ok := rt.arrays[name]; ok {
			saved[name] = a
		}
		if a, ok := o.arrays[name]; ok {
			rt.arrays[name] = a
		} else {
			delete(rt.arrays, name)
		}
	}
	rt.me = append(rt.me, o)
	rt.scopes = append(rt.scopes, o.fields)
	ret := rt.callProcRef(p, args, nil)
	rt.scopes = rt.scopes[:len(rt.scopes)-1]
	rt.me = rt.me[:len(rt.me)-1]
	for _, name := range names {
		if a, ok := rt.arrays[name]; ok {
			o.arrays[name] = a
		} else {
			delete(o.arrays, name)
		}
		if a, ok := saved[name]; ok {
			rt.arrays[name] = a
		} else {
			delete(rt.arrays, name)
		}
	}
	return ret
}

// curInstance is the instance whose procedure is running, if any.
func (rt *Interp) curInstance() *ClassInstance {
	if n := len(rt.me); n > 0 {
		return rt.me[n-1]
	}
	return nil
}

// HasClasses reports whether the module defines VBScript classes.
func (rt *Interp) HasClasses() bool { return len(rt.classes) > 0 }
