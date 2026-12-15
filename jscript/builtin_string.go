package jscript

import (
	"math"
	"strings"
	"unicode"
)

// thisStr returns the string a String.prototype method works on.
func (rt *Interp) thisStr(this Value) Value {
	switch x := this.(type) {
	case string, *wstr:
		return x
	case *Object:
		if x.class == "String" && x.prim != nil {
			return x.prim
		}
	}
	return rt.toStr(this)
}

func (rt *Interp) setupString() {
	p := rt.stringProto
	c := rt.ctor("String", 1, p, func(rt *Interp, this Value, args []Value) Value {
		if len(args) == 0 {
			return ""
		}
		return rt.toStr(args[0])
	}, func(rt *Interp, args []Value) Value {
		var s Value = ""
		if len(args) > 0 {
			s = rt.toStr(args[0])
		}
		return &Object{class: "String", proto: rt.stringProto, prim: s}
	})
	rt.method(c, "fromCharCode", 1, func(rt *Interp, this Value, args []Value) Value {
		if len(args) == 1 {
			u := uint16(rt.toUint32(args[0]))
			if u < 0x100 {
				return string([]byte{byte(u)})
			}
			return &wstr{u: []uint16{u}}
		}
		u := make([]uint16, len(args))
		for i, a := range args {
			u[i] = uint16(rt.toUint32(a))
		}
		return fromUnits(u)
	})
	self := func(rt *Interp, this Value, args []Value) Value { return rt.thisStr(this) }
	rt.method(p, "toString", 0, self)
	rt.method(p, "valueOf", 0, self)
	rt.method(p, "charAt", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		i := toInteger(rt.toNum(arg(args, 0)))
		if i < 0 || i >= float64(strLen(s)) {
			return ""
		}
		return strSub(s, int(i), int(i)+1)
	})
	rt.method(p, "charCodeAt", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		i := toInteger(rt.toNum(arg(args, 0)))
		if i < 0 || i >= float64(strLen(s)) {
			return math.NaN()
		}
		return float64(strUnit(s, int(i)))
	})
	rt.method(p, "indexOf", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		return float64(strIndex(s, rt.toStr(arg(args, 0)), clampPos(rt.toNum(arg(args, 1)), strLen(s))))
	})
	rt.method(p, "lastIndexOf", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		from := strLen(s)
		if len(args) > 1 {
			if f := rt.toNum(args[1]); !math.IsNaN(f) {
				from = clampPos(f, strLen(s))
			}
		}
		return float64(strLastIndex(s, rt.toStr(arg(args, 0)), from))
	})
	rt.method(p, "substring", 2, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		n := strLen(s)
		a, b := clampPos(rt.toNum(arg(args, 0)), n), n
		if len(args) > 1 && !isUndefined(args[1]) {
			b = clampPos(rt.toNum(args[1]), n)
		}
		if a > b {
			a, b = b, a
		}
		return strSub(s, a, b)
	})
	rt.method(p, "substr", 2, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		n := strLen(s)
		a := clampIndex(rt.toNum(arg(args, 0)), n)
		l := n - a
		if len(args) > 1 && !isUndefined(args[1]) {
			l = int(min(max(toInteger(rt.toNum(args[1])), 0), float64(n-a)))
		}
		return strSub(s, a, a+l)
	})
	rt.method(p, "slice", 2, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		a, b := sliceRange(rt, args, strLen(s))
		return strSub(s, a, b)
	})
	rt.method(p, "concat", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		for _, a := range args {
			s = rt.concat(s, rt.toStr(a))
		}
		return s
	})
	rt.method(p, "toUpperCase", 0, func(rt *Interp, this Value, args []Value) Value { return strCase(rt.thisStr(this), true) })
	rt.method(p, "toLocaleUpperCase", 0, func(rt *Interp, this Value, args []Value) Value { return strCase(rt.thisStr(this), true) })
	rt.method(p, "toLowerCase", 0, func(rt *Interp, this Value, args []Value) Value { return strCase(rt.thisStr(this), false) })
	rt.method(p, "toLocaleLowerCase", 0, func(rt *Interp, this Value, args []Value) Value { return strCase(rt.thisStr(this), false) })
	rt.method(p, "trim", 0, func(rt *Interp, this Value, args []Value) Value { return strTrim(rt.thisStr(this), true, true) })
	rt.method(p, "trimLeft", 0, func(rt *Interp, this Value, args []Value) Value { return strTrim(rt.thisStr(this), true, false) })
	rt.method(p, "trimStart", 0, func(rt *Interp, this Value, args []Value) Value { return strTrim(rt.thisStr(this), true, false) })
	rt.method(p, "trimRight", 0, func(rt *Interp, this Value, args []Value) Value { return strTrim(rt.thisStr(this), false, true) })
	rt.method(p, "trimEnd", 0, func(rt *Interp, this Value, args []Value) Value { return strTrim(rt.thisStr(this), false, true) })
	rt.method(p, "localeCompare", 1, func(rt *Interp, this Value, args []Value) Value {
		r := strCompare(rt.thisStr(this), rt.toStr(arg(args, 0)))
		switch {
		case r < 0:
			return -1.0
		case r > 0:
			return 1.0
		}
		return 0.0
	})
	rt.method(p, "includes", 1, func(rt *Interp, this Value, args []Value) Value {
		return strIndex(rt.thisStr(this), rt.toStr(arg(args, 0)), 0) >= 0
	})
	rt.method(p, "startsWith", 1, func(rt *Interp, this Value, args []Value) Value {
		s, t := rt.thisStr(this), rt.toStr(arg(args, 0))
		at := clampPos(rt.toNum(arg(args, 1)), strLen(s))
		return at+strLen(t) <= strLen(s) && strEqual(strSub(s, at, at+strLen(t)), t)
	})
	rt.method(p, "endsWith", 1, func(rt *Interp, this Value, args []Value) Value {
		s, t := rt.thisStr(this), rt.toStr(arg(args, 0))
		n := strLen(s)
		return strLen(t) <= n && strEqual(strSub(s, n-strLen(t), n), t)
	})
	rt.method(p, "repeat", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		n := toInteger(rt.toNum(arg(args, 0)))
		if n <= 0 || strLen(s) == 0 {
			return ""
		}
		rt.checkLen(int(min(n*float64(strLen(s)), 1<<40)))
		rt.charge(int(n) * strLen(s))
		if x, ok := s.(string); ok {
			return strings.Repeat(x, int(n))
		}
		u := strUnits(s)
		out := make([]uint16, 0, len(u)*int(n))
		for i := 0; i < int(n); i++ {
			out = append(out, u...)
		}
		return &wstr{u: out}
	})
	rt.method(p, "split", 2, func(rt *Interp, this Value, args []Value) Value {
		return rt.strSplit(rt.thisStr(this), arg(args, 0), arg(args, 1))
	})
	rt.method(p, "replace", 2, func(rt *Interp, this Value, args []Value) Value {
		return rt.strReplace(rt.thisStr(this), arg(args, 0), arg(args, 1), false)
	})
	rt.method(p, "replaceAll", 2, func(rt *Interp, this Value, args []Value) Value {
		return rt.strReplace(rt.thisStr(this), arg(args, 0), arg(args, 1), true)
	})
	rt.method(p, "match", 1, func(rt *Interp, this Value, args []Value) Value {
		return rt.strMatch(rt.thisStr(this), arg(args, 0))
	})
	rt.method(p, "search", 1, func(rt *Interp, this Value, args []Value) Value {
		s := rt.thisStr(this)
		re := rt.regexOf(arg(args, 0))
		if m := rt.reMatch(re, s, 0); m != nil {
			return float64(m[0])
		}
		return -1.0
	})
}

// clampPos converts an absolute position to an offset in [0, n].
func clampPos(f float64, n int) int {
	f = toInteger(f)
	if f < 0 {
		return 0
	}
	if f > float64(n) {
		return n
	}
	return int(f)
}

func strCase(v Value, upper bool) Value {
	switch s := v.(type) {
	case string:
		if isASCII(s) {
			if upper {
				return strings.ToUpper(s)
			}
			return strings.ToLower(s)
		}
		b := []byte(s)
		for i, c := range b {
			switch {
			case upper && (c >= 'a' && c <= 'z' || c >= 0xE0 && c <= 0xFE && c != 0xF7):
				b[i] = c - 0x20
			case !upper && (c >= 'A' && c <= 'Z' || c >= 0xC0 && c <= 0xDE && c != 0xD7):
				b[i] = c + 0x20
			}
		}
		return string(b)
	case *wstr:
		u := make([]uint16, len(s.u))
		for i, c := range s.u {
			r := rune(c)
			if upper {
				r = unicode.ToUpper(r)
			} else {
				r = unicode.ToLower(r)
			}
			if r > 0xFFFF {
				r = rune(c)
			}
			u[i] = uint16(r)
		}
		return fromUnits(u)
	}
	return v
}

// strSplit implements String.prototype.split.
func (rt *Interp) strSplit(s, sep, limit Value) Value {
	max := maxArrayLen
	if !isUndefined(limit) {
		max = int(min(float64(rt.toUint32(limit)), maxArrayLen))
	}
	var out []Value
	add := func(v Value) bool {
		if len(out) >= max {
			return false
		}
		out = append(out, v)
		return true
	}
	n := strLen(s)
	switch {
	case isUndefined(sep):
		add(s)
	case isRegExp(sep):
		re := sep.(*Object).re
		last, at := 0, 0
		if n == 0 {
			if rt.reMatch(re, s, 0) != nil {
				break
			}
			add(s)
			break
		}
		for at < n {
			m := rt.reMatch(re, s, at)
			if m == nil || m[0] >= n {
				break
			}
			if m[1] == last {
				at = m[0] + 1 // an empty match at the last cut
				continue
			}
			if !add(strSub(s, last, m[0])) {
				break
			}
			for g := 2; g+1 < len(m); g += 2 {
				if m[g] < 0 {
					add(Undefined)
				} else {
					add(strSub(s, m[g], m[g+1]))
				}
			}
			last, at = m[1], m[1]
		}
		add(strSub(s, last, n))
	default:
		d := rt.toStr(sep)
		if strLen(d) == 0 {
			for i := 0; i < n && add(strSub(s, i, i+1)); i++ {
			}
			break
		}
		if x, ok := s.(string); ok {
			if y, ok := d.(string); ok {
				for _, part := range strings.Split(x, y) {
					if !add(part) {
						break
					}
				}
				break
			}
			add(s)
			break
		}
		at := 0
		for {
			i := strIndex(s, d, at)
			if i < 0 {
				break
			}
			if !add(strSub(s, at, i)) {
				break
			}
			at = i + strLen(d)
		}
		add(strSub(s, at, n))
	}
	rt.charge(16*len(out) + n)
	rt.grew(len(out))
	return rt.newArray(out)
}
