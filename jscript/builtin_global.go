package jscript

import (
	"math"
	"strings"
	"unicode/utf8"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// ctor defines a global constructor with its prototype object.
func (rt *Interp) ctor(name string, nparams int, proto *Object, call nativeFn, construct func(rt *Interp, args []Value) Value) *Object {
	f := rt.newFunc(name, nparams, call)
	f.fn.construct = construct
	f.setHidden("prototype", proto)
	proto.setHidden("constructor", f)
	rt.global.setHidden(name, f)
	return f
}

func (rt *Interp) setupGlobals() {
	rt.objectProto = &Object{class: "Object"}
	rt.functionProto = &Object{class: "Function", proto: rt.objectProto}
	rt.functionProto.fn = &funcData{native: func(*Interp, Value, []Value) Value { return Undefined }}
	rt.arrayProto = &Object{class: "Array", proto: rt.objectProto, isArr: true}
	rt.stringProto = &Object{class: "String", proto: rt.objectProto, prim: ""}
	rt.numberProto = &Object{class: "Number", proto: rt.objectProto, prim: 0.0}
	rt.booleanProto = &Object{class: "Boolean", proto: rt.objectProto, prim: false}
	rt.dateProto = &Object{class: "Date", proto: rt.objectProto}
	rt.regexpProto = &Object{class: "RegExp", proto: rt.objectProto}
	rt.global = &Object{class: "Global", proto: rt.objectProto}
	rt.globalScope = &scope{obj: rt.global}
	rt.scope = rt.globalScope

	g := rt.global
	g.setHidden("NaN", math.NaN())
	g.setHidden("Infinity", math.Inf(1))
	g.setHidden("undefined", Undefined)
	rt.setupObject()
	rt.setupFunction()
	rt.setupArray()
	rt.setupString()
	rt.setupNumber()
	rt.setupMath()
	rt.setupDate()
	rt.setupRegExp()
	rt.setupError()
	rt.setupJSON()
	rt.setupWSH()

	rt.evalFn = rt.newFunc("eval", 1, func(rt *Interp, this Value, args []Value) Value {
		return rt.evalCode(arg(args, 0), "eval", rt.pos, false)
	})
	g.setHidden("eval", rt.evalFn)
	rt.method(g, "parseInt", 2, func(rt *Interp, this Value, args []Value) Value {
		return parseIntPrefix(rt.toStr(arg(args, 0)), int(rt.toInt32(arg(args, 1))))
	})
	rt.method(g, "parseFloat", 1, func(rt *Interp, this Value, args []Value) Value {
		return parseFloatPrefix(rt.toStr(arg(args, 0)))
	})
	rt.method(g, "isNaN", 1, func(rt *Interp, this Value, args []Value) Value {
		return math.IsNaN(rt.toNum(arg(args, 0)))
	})
	rt.method(g, "isFinite", 1, func(rt *Interp, this Value, args []Value) Value {
		f := rt.toNum(arg(args, 0))
		return !math.IsNaN(f) && !math.IsInf(f, 0)
	})
	rt.method(g, "escape", 1, func(rt *Interp, this Value, args []Value) Value {
		return jsEscape(rt.toStr(arg(args, 0)))
	})
	rt.method(g, "unescape", 1, func(rt *Interp, this Value, args []Value) Value {
		return jsUnescape(rt.toStr(arg(args, 0)))
	})
	const uriReserved = ";/?:@&=+$,#"
	const uriMark = "-_.!~*'()"
	rt.method(g, "encodeURIComponent", 1, func(rt *Interp, this Value, args []Value) Value {
		return uriEncode(rt.toText(arg(args, 0)), uriMark)
	})
	rt.method(g, "encodeURI", 1, func(rt *Interp, this Value, args []Value) Value {
		return uriEncode(rt.toText(arg(args, 0)), uriMark+uriReserved)
	})
	rt.method(g, "decodeURIComponent", 1, func(rt *Interp, this Value, args []Value) Value {
		return rt.uriDecode(rt.toText(arg(args, 0)), "")
	})
	rt.method(g, "decodeURI", 1, func(rt *Interp, this Value, args []Value) Value {
		return rt.uriDecode(rt.toText(arg(args, 0)), uriReserved)
	})
}

func jsEscape(v Value) Value {
	const keep = "@*_+-./"
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i, n := 0, strLen(v); i < n; i++ {
		c := strUnit(v, i)
		switch {
		case c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(keep, byte(c)) >= 0):
			b.WriteByte(byte(c))
		case c < 0x100:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		default:
			b.WriteString("%u")
			for s := 12; s >= 0; s -= 4 {
				b.WriteByte(hex[c>>uint(s)&15])
			}
		}
	}
	return b.String()
}

func hexVal(c uint16) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func jsUnescape(v Value) Value {
	n := strLen(v)
	if s, ok := v.(string); ok && strings.IndexByte(s, '%') < 0 {
		return v
	}
	out := make([]uint16, 0, n)
	hexAt := func(i, count int) (uint16, bool) {
		if i+count > n {
			return 0, false
		}
		val := 0
		for k := 0; k < count; k++ {
			h := hexVal(strUnit(v, i+k))
			if h < 0 {
				return 0, false
			}
			val = val<<4 | h
		}
		return uint16(val), true
	}
	for i := 0; i < n; i++ {
		c := strUnit(v, i)
		if c == '%' {
			if i+1 < n && strUnit(v, i+1) == 'u' {
				if u, ok := hexAt(i+2, 4); ok {
					out = append(out, u)
					i += 5
					continue
				}
			}
			if u, ok := hexAt(i+1, 2); ok {
				out = append(out, u)
				i += 2
				continue
			}
		}
		out = append(out, c)
	}
	return fromUnits(out)
}

func uriEncode(s, unreserved string) Value {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(unreserved, c) >= 0) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

func (rt *Interp) uriDecode(s, keep string) Value {
	if strings.IndexByte(s, '%') < 0 {
		return fromGo(s)
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b = append(b, s[i])
			continue
		}
		if i+2 >= len(s) || hexVal(uint16(s[i+1])) < 0 || hexVal(uint16(s[i+2])) < 0 {
			return rt.throwError("URIError", "The URI to be decoded is not a valid encoding")
		}
		c := byte(hexVal(uint16(s[i+1]))<<4 | hexVal(uint16(s[i+2])))
		if c < 0x80 && strings.IndexByte(keep, c) >= 0 {
			b = append(b, s[i:i+3]...)
		} else {
			b = append(b, c)
		}
		i += 2
	}
	if !utf8.Valid(b) {
		return rt.throwError("URIError", "The URI to be decoded is not a valid encoding")
	}
	return fromGo(string(b))
}

// trivialCode reports evaluated code that reveals nothing: a literal, a
// name or a member chain (eval("this"), eval("WScript")).
func trivialCode(prog *Program, code string) bool {
	if len(strings.TrimSpace(code)) < 8 {
		return true
	}
	if len(prog.Body) != 1 || len(prog.Funcs) > 0 {
		return len(prog.Body) == 0 && len(prog.Funcs) == 0
	}
	es, ok := prog.Body[0].(*ExprStmt)
	if !ok {
		return false
	}
	e := es.X
	for {
		switch x := e.(type) {
		case *ConstLit, *Ident, *ThisExpr:
			return true
		case *Member:
			e = x.Obj
		default:
			return false
		}
	}
}

// recordEval reports code the script runs at run time: as an event (the
// report turns it into a script call) and, when it is more than a literal,
// as an evaluated source for the decoded payloads.
func (rt *Interp) recordEval(prog *Program, code, via string, pos int) {
	if rt.evalSeen == nil {
		rt.evalSeen = map[string]bool{}
	}
	key := code
	if len(key) > 256 {
		key = itoa(len(code)) + ":" + code[:128] + code[len(code)-128:]
	}
	if rt.evalSeen[key] || len(rt.evalSeen) >= 4096 {
		return
	}
	rt.evalSeen[key] = true
	if trivialCode(prog, code) {
		return
	}
	if len(code) > maxEvalSource {
		rt.note("code of " + itoa(len(code)) + " characters passed to " + via + " is reported cut to its first 65536")
		code = code[:65536]
	}
	if rt.evalBytes += len(code); rt.evalBytes > maxEvalRecorded {
		rt.note("evaluated code limit reached: later code passed to eval or Function is run but not reported")
		return
	}
	line, col := rt.lineCol(pos)
	raw := ""
	if len(rt.spans) > 0 && rt.prog != nil {
		raw = sourceText(rt.prog.Source, rt.spans[0][0], rt.spans[0][1])
	}
	lang := "JScript"
	if rt.evalLang != "" {
		lang = rt.evalLang
	} else if len(prog.Errors) > 0 {
		// Not JScript: code for another JavaScript engine (ES2015+).
		lang = "JavaScript"
	}
	extra := map[string]string{"language": lang, "engine": "JScript " + via}
	if rt.prog != nil && strings.Contains(rt.prog.Source, code) {
		extra["in_source"] = "true" // written as it stands, not built
	}
	rt.record(&runtime.Event{Type: "script_eval", Module: rt.module, Proc: rt.curFn, Line: line, Col: col,
		Receiver: "JScript", Method: via, Raw: []string{raw}, Resolved: []string{code}, Simulated: true, Speculative: rt.speculate,
		Arguments: []runtime.Argument{{Original: raw, Value: code, Kind: "string"}},
		Extra:     extra})
	if len(rt.evals) < maxEvalRecords {
		rt.evals = append(rt.evals, EvalRecord{Code: code, Via: via, Line: line})
	}
}

// evalCode runs source text: in the caller's scope for a direct eval call,
// in the global scope otherwise.
func (rt *Interp) evalCode(v Value, via string, pos int, direct bool) Value {
	if !isString(v) {
		return v
	}
	code := toGo(v)
	rt.work(4 * len(code))
	if len(code) > maxEvalSource {
		rt.recordEval(&Program{Body: []Stmt{&Empty{}, &Empty{}}}, code, via, pos)
		return rt.softError("Error", "code passed to "+via+" is larger than the emulation parses; it was not run")
	}
	prog := Parse(code)
	rt.recordEval(prog, code, via, pos)
	if rt.evalDepth >= maxEvalDepth {
		rt.note("eval nesting limit reached")
		return Undefined
	}
	if len(prog.Errors) > 0 {
		msg := "syntax error in code run by " + via + ": " + prog.Errors[0].Msg
		if rt.tryDepth > 0 {
			return rt.throwError("SyntaxError", prog.Errors[0].Msg)
		}
		rt.note(msg)
	}
	savedScope, savedProg, savedPos := rt.scope, rt.prog, rt.evalPos
	if rt.evalDepth == 0 {
		l, c := rt.lineCol(pos)
		rt.evalPos = [2]int{l, c}
	}
	if !direct {
		rt.scope = rt.globalScope
	}
	target := rt.scope
	for target.parent != nil && !target.isFunc {
		target = target.parent
	}
	rt.hoist(target, prog.Vars, prog.Funcs, prog)
	rt.prog = prog
	rt.evalDepth++
	rt.enter()
	result := rt.runBody(prog.Body)
	rt.nest--
	rt.evalDepth--
	rt.scope, rt.prog, rt.evalPos = savedScope, savedProg, savedPos
	return result
}

// makeFunction implements the Function constructor: the last argument is
// the body, the others are parameter names.
func (rt *Interp) makeFunction(args []Value) Value {
	var params []string
	body := ""
	for i, a := range args {
		if i == len(args)-1 {
			body = rt.toText(a)
		} else {
			params = append(params, rt.toText(a))
		}
	}
	rt.work(8 * len(body))
	if len(body) > maxEvalSource {
		rt.recordEval(&Program{Body: []Stmt{&Empty{}, &Empty{}}}, body, "Function", rt.pos)
		rt.softError("Error", "code passed to Function is larger than the emulation parses; it was not run")
		return rt.newFunc("anonymous", 0, func(*Interp, Value, []Value) Value { return Undefined })
	}
	src := "(function anonymous(" + strings.Join(params, ",") + "\n) {\n" + body + "\n})"
	prog := Parse(src)
	rt.recordEval(Parse(body), body, "Function", rt.pos)
	if len(prog.Errors) > 0 {
		if rt.tryDepth > 0 {
			return rt.throwError("SyntaxError", prog.Errors[0].Msg)
		}
		rt.note("syntax error in code given to Function: " + prog.Errors[0].Msg)
	}
	if len(prog.Body) == 1 {
		if es, ok := prog.Body[0].(*ExprStmt); ok {
			if lit, ok := es.X.(*FuncLit); ok {
				lit.Name = ""
				f := rt.closure(lit, rt.globalScope, prog)
				f.fn.name = "anonymous"
				return f
			}
		}
	}
	return rt.newFunc("anonymous", 0, func(*Interp, Value, []Value) Value { return Undefined })
}
