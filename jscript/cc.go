package jscript

import (
	"math"
	"strings"
)

// Conditional compilation (JScript only): code inside "/*@cc_on ... @*/"
// comments runs, and @if/@elif/@else/@end select code from predefined
// variables such as @_jscript_version. Loaders hide their real code there
// because other engines see a comment.

var ccNames = []string{"cc_on", "if", "elif", "else", "end", "set", "_"}

// ccDirective reports whether s (the text after an '@') starts with a
// conditional compilation statement or a predefined variable.
func ccDirective(s string) bool {
	for _, n := range ccNames {
		if strings.HasPrefix(s, n) {
			return true
		}
	}
	return false
}

func ccPredefined() map[string]float64 {
	return map[string]float64{
		"_win32": 1, "_win64": 1, "_amd64": 1, "_jscript": 1,
		"_jscript_build": 16384, "_jscript_version": 5.8,
	}
}

var ccBool = map[string]bool{"_win32": true, "_win64": true, "_amd64": true, "_jscript": true}

func (l *lexer) lexCC() bool {
	s := l.src
	start := l.pos
	i := l.pos + 1
	for i < len(s) && (s[i] == '_' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9') {
		i++
	}
	name := s[start+1 : i]
	if name == "" || !l.cc && name != "cc_on" && name != "if" && name != "set" {
		l.errorf(start, "unexpected character '@'")
		l.pos = start + 1
		return true
	}
	l.cc = true
	l.pos = i
	l.emit(token{kind: tCC, text: name, pos: start, end: i})
	return true
}

// ccState evaluates the conditional compilation statements of a token list.
type ccState struct {
	vars  map[string]float64
	toks  []token
	i     int
	depth int
}

// applyCC resolves @cc_on, @set, @if and @variables, returning the tokens
// that take part in the program.
func applyCC(toks []token) []token {
	has := false
	for i := range toks {
		if toks[i].kind == tCC {
			has = true
			break
		}
	}
	if !has {
		return toks
	}
	st := &ccState{vars: ccPredefined(), toks: toks}
	out := st.block(true, false)
	if len(out) == 0 || out[len(out)-1].kind != tEOF {
		out = append(out, toks[len(toks)-1])
	}
	return out
}

func (st *ccState) peek() token { return st.toks[st.i] }

// block processes tokens up to the @elif/@else/@end that closes the
// current @if (nested: true) or to the end of input. Inactive blocks are
// scanned without output.
func (st *ccState) block(active, nested bool) []token {
	var out []token
	for st.i < len(st.toks) {
		t := st.toks[st.i]
		if t.kind == tEOF {
			if active {
				out = append(out, t)
			}
			return out
		}
		if t.kind != tCC {
			if active {
				out = append(out, t)
			}
			st.i++
			continue
		}
		switch t.text {
		case "cc_on":
			st.i++
		case "set":
			st.i++
			if st.peek().kind == tCC {
				name := st.peek().text
				st.i++
				if p := st.peek(); p.kind == tPunct && p.text == "=" {
					st.i++
					v := st.expr(0)
					if active {
						st.vars[name] = v
					}
				}
			}
		case "if":
			st.i++
			if st.depth > 64 {
				return out
			}
			st.depth++
			out = append(out, st.ifChain(active)...)
			st.depth--
		case "elif", "else", "end":
			if nested {
				return out
			}
			st.i++
		default:
			st.i++
			if !active {
				continue
			}
			v, ok := st.vars[t.text]
			nt := token{kind: tNum, num: v, pos: t.pos, end: t.end, nl: t.nl}
			if !ok {
				nt.num = math.NaN()
			} else if ccBool[t.text] {
				nt = token{kind: tKeyword, text: "true", pos: t.pos, end: t.end, nl: t.nl}
			}
			out = append(out, nt)
		}
	}
	return out
}

func (st *ccState) ifChain(active bool) []token {
	var out []token
	taken := false
	cond := st.truth()
	for {
		run := active && cond && !taken
		body := st.block(run, true)
		if run {
			taken = true
			out = append(out, body...)
		}
		if st.i >= len(st.toks) || st.peek().kind != tCC {
			return out
		}
		t := st.peek()
		st.i++
		switch t.text {
		case "elif":
			cond = st.truth()
		case "else":
			cond = true
		default: // end
			return out
		}
	}
}

func (st *ccState) truth() bool {
	v := st.expr(0)
	return v != 0 && !math.IsNaN(v)
}

var ccPrec = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3, "===": 3, "!==": 3, "<": 4, ">": 4, "<=": 4, ">=": 4, "+": 5, "-": 5, "*": 6, "/": 6}

// expr evaluates a conditional compilation expression: numbers, booleans,
// @variables and the usual operators. NaN compares false.
func (st *ccState) expr(min int) float64 {
	l := st.unary()
	for st.i < len(st.toks) {
		t := st.peek()
		p, ok := ccPrec[t.text]
		if t.kind != tPunct || !ok || p <= min {
			break
		}
		st.i++
		r := st.expr(p)
		b := func(c bool) float64 {
			if c {
				return 1
			}
			return 0
		}
		switch t.text {
		case "||":
			l = b(l != 0 && !math.IsNaN(l) || r != 0 && !math.IsNaN(r))
		case "&&":
			l = b(l != 0 && !math.IsNaN(l) && r != 0 && !math.IsNaN(r))
		case "==", "===":
			l = b(l == r)
		case "!=", "!==":
			l = b(l != r)
		case "<":
			l = b(l < r)
		case ">":
			l = b(l > r)
		case "<=":
			l = b(l <= r)
		case ">=":
			l = b(l >= r)
		case "+":
			l += r
		case "-":
			l -= r
		case "*":
			l *= r
		case "/":
			l /= r
		}
	}
	return l
}

func (st *ccState) unary() float64 {
	if st.i >= len(st.toks) {
		return math.NaN()
	}
	t := st.peek()
	st.depth++
	defer func() { st.depth-- }()
	if st.depth > 200 {
		return math.NaN()
	}
	switch {
	case t.kind == tPunct && t.text == "(":
		st.i++
		v := st.expr(0)
		if p := st.peek(); p.kind == tPunct && p.text == ")" {
			st.i++
		}
		return v
	case t.kind == tPunct && t.text == "!":
		st.i++
		if v := st.unary(); v == 0 || math.IsNaN(v) {
			return 1
		}
		return 0
	case t.kind == tPunct && t.text == "-":
		st.i++
		return -st.unary()
	case t.kind == tNum:
		st.i++
		return t.num
	case t.kind == tKeyword && (t.text == "true" || t.text == "false"):
		st.i++
		if t.text == "true" {
			return 1
		}
		return 0
	case t.kind == tCC && !ccDirectiveName(t.text):
		st.i++
		if v, ok := st.vars[t.text]; ok {
			return v
		}
		return math.NaN()
	}
	return math.NaN()
}

func ccDirectiveName(n string) bool {
	switch n {
	case "cc_on", "if", "elif", "else", "end", "set":
		return true
	}
	return false
}
