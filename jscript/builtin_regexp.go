package jscript

import (
	"strings"
)

const (
	// maxRegexCache bounds the compiled patterns kept by one interpreter.
	maxRegexCache = 512
	// maxRegexSource bounds the length of a pattern.
	maxRegexSource = 1 << 16
)

func isRegExp(v Value) bool {
	o, ok := v.(*Object)
	return ok && o.re != nil
}

// newRegExp creates a RegExp object; compiled patterns are cached, so a
// literal in a loop is compiled once.
func (rt *Interp) newRegExp(source, flags string) Value {
	if len(source) > maxRegexSource {
		rt.work(len(source))
		rt.note("regular expression of " + itoa(len(source)) + " characters is not supported; it matches nothing")
		source = "[]" // matches nothing
	}
	key := flags + "/" + source
	tmpl := rt.reCache[key]
	if tmpl == nil {
		r, ok := compileRegex(source, flags)
		if rt.tryDepth > 0 {
			for _, a := range r.approx {
				if strings.HasPrefix(a, "group without") {
					return rt.throwError("SyntaxError", "Expected ')' in regular expression")
				}
			}
		}
		for _, a := range r.approx {
			rt.note("regular expression /" + cutText(source, 60) + "/ uses a " + a + ", which is approximated")
		}
		if !ok {
			rt.note("regular expression /" + cutText(source, 60) + "/ is not supported; it matches nothing")
			if rt.tryDepth > 0 && strings.Count(source, "(") != strings.Count(source, ")") {
				return rt.throwError("SyntaxError", "Syntax error in regular expression")
			}
		}
		tmpl = r
		if rt.reCache == nil || len(rt.reCache) >= maxRegexCache {
			rt.reCache = map[string]*regex{}
		}
		rt.reCache[key] = tmpl
	}
	re := *tmpl
	re.lastIn, re.lastAll = nil, nil
	o := &Object{class: "RegExp", proto: rt.regexpProto, re: &re}
	o.setHidden("lastIndex", 0.0)
	o.setHidden("source", fromGo(source))
	o.setHidden("global", re.global)
	o.setHidden("ignoreCase", strings.Contains(flags, "i"))
	o.setHidden("multiline", strings.Contains(flags, "m"))
	return o
}

// regexOf returns the regular expression an argument of match or search
// stands for.
func (rt *Interp) regexOf(v Value) *regex {
	if o, ok := v.(*Object); ok && o.re != nil {
		return o.re
	}
	src := ""
	if !isUndefined(v) {
		src = rt.toText(v)
	}
	if o, ok := rt.newRegExp(src, "").(*Object); ok {
		return o.re
	}
	return &regex{}
}

// reText returns the UTF-8 form of a subject string and its offset map,
// remembering the last conversion.
func (rt *Interp) reText(s Value) (string, []int) {
	if x, ok := s.(string); ok && isASCII(x) {
		return x, nil
	}
	if w, ok := s.(*wstr); ok && rt.reInW == w {
		return rt.reInText, rt.reInOffs
	}
	if x, ok := s.(string); ok && rt.reInS != "" && rt.reInS == x {
		return rt.reInText, rt.reInOffs
	}
	text, offs := utf8Offsets(s)
	rt.reInW, rt.reInS = nil, ""
	switch x := s.(type) {
	case *wstr:
		rt.reInW = x
	case string:
		rt.reInS = x
	}
	rt.reInText, rt.reInOffs = text, offs
	return text, offs
}

func mapOffsets(m []int, offs []int) []int {
	if offs == nil || m == nil {
		return m
	}
	out := make([]int, len(m))
	for i, v := range m {
		if v < 0 || v >= len(offs) {
			out[i] = -1
			if v >= len(offs) {
				out[i] = offs[len(offs)-1]
			}
			continue
		}
		out[i] = offs[v]
	}
	return out
}

// reAll returns every match of re in s, as unit offsets.
func (rt *Interp) reAll(re *regex, s Value) [][]int {
	if re.re == nil {
		return nil
	}
	text, offs := rt.reText(s)
	all := re.re.FindAllStringSubmatchIndex(text, maxRegexMatches)
	rt.charge(len(text) + 16*len(all))
	if offs != nil {
		for i := range all {
			all[i] = mapOffsets(all[i], offs)
		}
	}
	return all
}

// reMatch returns the first match of re in s at or after unit offset from
// (match and group offsets), or nil.
func (rt *Interp) reMatch(re *regex, s Value, from int) []int {
	if re.re == nil || from > strLen(s) {
		return nil
	}
	var m []int
	if from <= 0 {
		text, offs := rt.reText(s)
		m = mapOffsets(re.re.FindStringSubmatchIndex(text), offs)
		rt.work(len(text))
	} else {
		if re.lastIn == nil || !sameString(re.lastIn, s) {
			re.lastIn, re.lastAll = s, rt.reAll(re, s)
		}
		all := re.lastAll
		lo, hi := 0, len(all)
		for lo < hi {
			mid := (lo + hi) / 2
			if all[mid][0] < from {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo < len(all) {
			m = all[lo]
		}
	}
	if m != nil {
		rt.setLastMatch(s, m)
	}
	return m
}

func sameString(a, b Value) bool {
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case *wstr:
		y, ok := b.(*wstr)
		return ok && x == y
	}
	return false
}

// setLastMatch updates RegExp.$1..$9, lastMatch and index.
func (rt *Interp) setLastMatch(s Value, m []int) {
	c := rt.regexpCtor
	if c == nil {
		return
	}
	c.props["lastMatch"] = strSub(s, m[0], m[1])
	c.props["index"] = float64(m[0])
	c.props["lastIndex"] = float64(m[1])
	c.props["input"] = s
	for g := 1; g <= 9; g++ {
		var v Value = ""
		if 2*g+1 < len(m) && m[2*g] >= 0 {
			v = strSub(s, m[2*g], m[2*g+1])
		}
		c.props["$"+itoa(g)] = v
	}
}

// matchArray builds the result of exec.
func (rt *Interp) matchArray(s Value, m []int) *Object {
	elems := make([]Value, len(m)/2)
	for g := range elems {
		if m[2*g] < 0 {
			elems[g] = Undefined
		} else {
			elems[g] = strSub(s, m[2*g], m[2*g+1])
		}
	}
	a := rt.newArray(elems)
	rt.put(a, "index", float64(m[0]))
	rt.put(a, "input", s)
	rt.put(a, "lastIndex", float64(m[1]))
	return a
}

func (rt *Interp) regexExec(o *Object, s Value) Value {
	re := o.re
	from := 0
	if re.global {
		from = int(toInteger(rt.toNum(o.get("lastIndex"))))
		if from < 0 || from > strLen(s) {
			o.props["lastIndex"] = 0.0
			return Null
		}
	}
	m := rt.reMatch(re, s, from)
	if m == nil {
		o.props["lastIndex"] = 0.0
		return Null
	}
	if re.global {
		o.props["lastIndex"] = float64(m[1])
	}
	return rt.matchArray(s, m)
}

func (rt *Interp) setupRegExp() {
	p := rt.regexpProto
	mk := func(rt *Interp, args []Value) Value {
		pat, flags := arg(args, 0), ""
		if len(args) > 1 && !isUndefined(args[1]) {
			flags = rt.toText(args[1])
		}
		if o, ok := pat.(*Object); ok && o.re != nil {
			if len(args) < 2 || isUndefined(args[1]) {
				flags = o.re.flags
			}
			return rt.newRegExp(o.re.source, flags)
		}
		src := ""
		if !isUndefined(pat) {
			src = rt.toText(pat)
		}
		return rt.newRegExp(src, flags)
	}
	rt.regexpCtor = rt.ctor("RegExp", 2, p, func(rt *Interp, this Value, args []Value) Value {
		if o, ok := arg(args, 0).(*Object); ok && o.re != nil && len(args) < 2 {
			return o
		}
		return mk(rt, args)
	}, mk)
	self := func(rt *Interp, this Value) *Object {
		o, ok := this.(*Object)
		if !ok || o.re == nil {
			rt.softError("TypeError", "Regular Expression object expected")
			return nil
		}
		return o
	}
	rt.method(p, "exec", 1, func(rt *Interp, this Value, args []Value) Value {
		o := self(rt, this)
		if o == nil {
			return Null
		}
		return rt.regexExec(o, rt.toStr(arg(args, 0)))
	})
	rt.method(p, "test", 1, func(rt *Interp, this Value, args []Value) Value {
		o := self(rt, this)
		if o == nil {
			return false
		}
		_, isNull := rt.regexExec(o, rt.toStr(arg(args, 0))).(nullType)
		return !isNull
	})
	rt.method(p, "toString", 0, func(rt *Interp, this Value, args []Value) Value {
		o := self(rt, this)
		if o == nil {
			return ""
		}
		return fromGo("/" + o.re.source + "/" + o.re.flags)
	})
	rt.method(p, "compile", 2, func(rt *Interp, this Value, args []Value) Value {
		o := self(rt, this)
		if o == nil {
			return Undefined
		}
		if n, ok := mk(rt, args).(*Object); ok {
			o.re = n.re
			for _, k := range []string{"source", "global", "ignoreCase", "multiline", "lastIndex"} {
				o.props[k] = n.props[k]
			}
		}
		return o
	})
}

// strMatch implements String.prototype.match.
func (rt *Interp) strMatch(s, pattern Value) Value {
	var ro *Object
	if o, ok := pattern.(*Object); ok && o.re != nil {
		ro = o
	} else {
		src := ""
		if !isUndefined(pattern) {
			src = rt.toText(pattern)
		}
		ro, _ = rt.newRegExp(src, "").(*Object)
		if ro == nil {
			return Null
		}
	}
	if !ro.re.global {
		return rt.regexExec(ro, s)
	}
	all := rt.reAll(ro.re, s)
	ro.props["lastIndex"] = 0.0
	if len(all) == 0 {
		return Null
	}
	out := make([]Value, len(all))
	for i, m := range all {
		out[i] = strSub(s, m[0], m[1])
	}
	rt.setLastMatch(s, all[len(all)-1])
	return rt.newArray(out)
}

// expandReplacement applies $1, $&, $$, $` and $' in a replacement string.
func expandReplacement(out []uint16, repl []uint16, s Value, m []int) []uint16 {
	for i := 0; i < len(repl); i++ {
		c := repl[i]
		if c != '$' || i+1 >= len(repl) {
			out = append(out, c)
			continue
		}
		n := repl[i+1]
		switch {
		case n == '$':
			out = append(out, '$')
			i++
		case n == '&':
			out = append(out, strUnits(strSub(s, m[0], m[1]))...)
			i++
		case n == '`':
			out = append(out, strUnits(strSub(s, 0, m[0]))...)
			i++
		case n == '\'':
			out = append(out, strUnits(strSub(s, m[1], strLen(s)))...)
			i++
		case n >= '0' && n <= '9':
			g, used := int(n-'0'), 1
			if i+2 < len(repl) && repl[i+2] >= '0' && repl[i+2] <= '9' {
				if g2 := g*10 + int(repl[i+2]-'0'); g2 >= 1 && 2*g2+1 < len(m) {
					g, used = g2, 2
				}
			}
			if g < 1 || 2*g+1 >= len(m) {
				out = append(out, c)
				continue
			}
			if m[2*g] >= 0 {
				out = append(out, strUnits(strSub(s, m[2*g], m[2*g+1]))...)
			}
			i += used
		default:
			out = append(out, c)
		}
	}
	return out
}

// strReplace implements String.prototype.replace.
func (rt *Interp) strReplace(s, pattern, repl Value, all bool) Value {
	var matches [][]int
	if o, ok := pattern.(*Object); ok && o.re != nil {
		if o.re.global {
			matches = rt.reAll(o.re, s)
			o.props["lastIndex"] = 0.0
		} else if m := rt.reMatch(o.re, s, 0); m != nil {
			matches = [][]int{m}
		}
		if len(matches) > 0 {
			rt.setLastMatch(s, matches[len(matches)-1])
		}
	} else {
		needle := rt.toStr(pattern)
		at := 0
		for {
			i := strIndex(s, needle, at)
			if i < 0 {
				break
			}
			matches = append(matches, []int{i, i + strLen(needle)})
			at = i + max(strLen(needle), 1)
			if !all || at > strLen(s) {
				break
			}
		}
	}
	if len(matches) == 0 {
		return s
	}
	fn, _ := repl.(*Object)
	if fn != nil && fn.fn == nil {
		fn = nil
	}
	var rs Value
	var ru []uint16
	plain := false
	if fn == nil {
		rs = rt.toStr(repl)
		ru = strUnits(rs)
		plain = strIndex(rs, "$", 0) < 0
	}
	// Fast path: a byte string with a literal replacement.
	if x, ok := s.(string); ok && plain {
		if r, ok := rs.(string); ok {
			var b strings.Builder
			b.Grow(len(x) + len(matches)*(len(r)-1))
			last := 0
			for _, m := range matches {
				b.WriteString(x[last:m[0]])
				b.WriteString(r)
				last = m[1]
			}
			b.WriteString(x[last:])
			rt.checkLen(b.Len())
			rt.charge(b.Len())
			return b.String()
		}
	}
	out := make([]uint16, 0, strLen(s))
	last := 0
	for _, m := range matches {
		out = append(out, strUnits(strSub(s, last, m[0]))...)
		if fn != nil {
			args := make([]Value, 0, len(m)/2+2)
			for g := 0; g+1 < len(m); g += 2 {
				if m[g] < 0 {
					args = append(args, Undefined)
				} else {
					args = append(args, strSub(s, m[g], m[g+1]))
				}
			}
			args = append(args, float64(m[0]), s)
			out = append(out, strUnits(rt.toStr(rt.callFunction(fn, Undefined, args)))...)
		} else {
			out = expandReplacement(out, ru, s, m)
		}
		last = m[1]
		rt.checkLen(len(out))
	}
	out = append(out, strUnits(strSub(s, last, strLen(s)))...)
	rt.checkLen(len(out))
	rt.charge(2 * len(out))
	return fromUnits(out)
}
