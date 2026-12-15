package jscript

import "strings"

// maxParseDepth bounds the nesting of statements and expressions, so that
// hostile input cannot overflow the stack of the parser or the interpreter.
const maxParseDepth = 400

// maxParseErrors stops a parse that makes no sense of its input.
const maxParseErrors = 30

type funcCtx struct {
	vars     []string
	seen     map[string]bool
	funcs    []*FuncLit
	usesArgs bool
}

func (f *funcCtx) declare(name string) {
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if !f.seen[name] {
		f.seen[name] = true
		f.vars = append(f.vars, name)
	}
}

type parser struct {
	toks  []token
	i     int
	moved bool // whether the last next advanced
	src   string
	errs  []ParseError
	depth int
	fn    *funcCtx
	noIn  bool
	tpl   int // template literal nesting
}

type parseAbort struct{}

// Parse parses a script. Syntax errors are collected in Program.Errors; the
// statements around them are kept, so a script is analysed as far as it can
// be read.
func Parse(src string) *Program {
	toks, lerrs := lex(src)
	toks = applyCC(toks)
	p := &parser{toks: toks, src: src, errs: lerrs, fn: &funcCtx{}}
	prog := &Program{Source: src}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(parseAbort); !ok {
					panic(r)
				}
			}
		}()
		prog.Body = p.stmtList(func() bool { return p.tok().kind == tEOF }, true)
	}()
	prog.Vars, prog.Funcs, prog.Errors = p.fn.vars, p.fn.funcs, p.errs
	return prog
}

func (p *parser) tok() *token { return &p.toks[p.i] }

func (p *parser) next() *token {
	t := &p.toks[p.i]
	p.moved = p.i < len(p.toks)-1
	if p.moved {
		p.i++
	}
	return t
}

// unread steps back over the token next returned (the last token, the end
// of the script, is never stepped over).
func (p *parser) unread() {
	if p.moved {
		p.i--
		p.moved = false
	}
}

func (p *parser) fail(msg string) {
	if len(p.errs) < maxParseErrors {
		p.errs = append(p.errs, ParseError{Pos: p.tok().pos, Msg: msg})
	}
	panic(parseAbort{})
}

func (p *parser) isPunct(s string) bool {
	t := p.tok()
	return t.kind == tPunct && t.text == s
}

func (p *parser) isKw(s string) bool {
	t := p.tok()
	return t.kind == tKeyword && t.text == s
}

func (p *parser) accept(s string) bool {
	if p.isPunct(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) expect(s string) {
	if !p.accept(s) {
		p.fail("expected '" + s + "'")
	}
}

func (p *parser) enter() {
	p.depth++
	if p.depth > maxParseDepth {
		p.fail("nesting too deep")
	}
}

func (p *parser) leave() { p.depth-- }

// semi ends a statement: an explicit ';' or an automatic one.
func (p *parser) semi() { p.accept(";") }

// stmtList parses statements until done reports the end. An error inside a
// statement drops that statement only: parsing resumes after the next ';'.
func (p *parser) stmtList(done func() bool, top bool) []Stmt {
	var out []Stmt
	for !done() && p.tok().kind != tEOF {
		start := p.i
		depth, noIn, fn := p.depth, p.noIn, p.fn
		var s Stmt
		ok := func() (ok bool) {
			defer func() {
				if r := recover(); r != nil {
					if _, is := r.(parseAbort); !is || len(p.errs) >= maxParseErrors || depth > maxParseDepth-8 {
						panic(r)
					}
				}
			}()
			s = p.statement()
			return true
		}()
		if ok {
			out = append(out, s)
			continue
		}
		p.depth, p.noIn, p.fn = depth, noIn, fn
		for p.tok().kind != tEOF && !p.isPunct(";") && !(p.isPunct("}") && !top) {
			p.next()
		}
		p.accept(";")
		if p.i == start {
			p.next()
		}
	}
	return out
}

func (p *parser) block() []Stmt {
	p.expect("{")
	body := p.stmtList(func() bool { return p.isPunct("}") }, false)
	p.expect("}")
	return body
}

func (p *parser) statement() Stmt {
	p.enter()
	defer p.leave()
	t := p.tok()
	switch t.kind {
	case tPunct:
		switch t.text {
		case "{":
			return &Block{Body: p.block()}
		case ";":
			p.next()
			return &Empty{}
		}
	case tIdent:
		if n := p.toks[min(p.i+1, len(p.toks)-1)]; n.kind == tPunct && n.text == ":" {
			p.next()
			p.next()
			return &Labeled{Label: t.text, Body: p.statement()}
		}
	case tKeyword:
		switch t.text {
		case "var", "let", "const":
			p.next()
			d := p.varDecl()
			p.semi()
			return d
		case "function":
			p.next()
			f := p.function(true)
			p.fn.funcs = append(p.fn.funcs, f)
			return &Empty{}
		case "if":
			p.next()
			p.expect("(")
			s := &If{Test: p.expression()}
			p.expect(")")
			s.Then = p.statement()
			if p.isKw("else") {
				p.next()
				s.Else = p.statement()
			}
			return s
		case "for":
			p.next()
			return p.forStmt()
		case "while":
			p.next()
			p.expect("(")
			s := &While{Test: p.expression()}
			p.expect(")")
			s.Body = p.statement()
			return s
		case "do":
			p.next()
			s := &DoWhile{Body: p.statement()}
			if !p.isKw("while") {
				p.fail("expected 'while'")
			}
			p.next()
			p.expect("(")
			s.Test = p.expression()
			p.expect(")")
			p.semi()
			return s
		case "return":
			p.next()
			s := &Return{}
			if !p.isPunct(";") && !p.isPunct("}") && p.tok().kind != tEOF && !p.tok().nl {
				s.X = p.expression()
			}
			p.semi()
			return s
		case "break", "continue":
			p.next()
			label := ""
			if n := p.tok(); n.kind == tIdent && !n.nl {
				label = n.text
				p.next()
			}
			p.semi()
			if t.text == "break" {
				return &Break{Label: label}
			}
			return &Continue{Label: label}
		case "throw":
			p.next()
			s := &Throw{Pos: t.pos, X: p.expression()}
			p.semi()
			return s
		case "try":
			p.next()
			return p.tryStmt()
		case "switch":
			p.next()
			return p.switchStmt()
		case "with":
			p.next()
			p.expect("(")
			s := &With{Obj: p.expression()}
			p.expect(")")
			p.fn.usesArgs = true
			s.Body = p.statement()
			return s
		case "debugger":
			p.next()
			p.semi()
			return &Empty{}
		}
	}
	s := &ExprStmt{X: p.expression()}
	p.semi()
	return s
}

func (p *parser) varDecl() *VarDecl {
	d := &VarDecl{}
	for {
		t := p.next()
		if t.kind != tIdent {
			p.unread()
			p.fail("expected identifier")
		}
		p.fn.declare(t.text)
		d.Names = append(d.Names, t.text)
		var init Expr
		if p.accept("=") {
			init = p.assignment()
		}
		d.Inits = append(d.Inits, init)
		if !p.accept(",") {
			return d
		}
	}
}

func (p *parser) forStmt() Stmt {
	p.expect("(")
	var init Stmt
	saved := p.noIn
	p.noIn = true
	if p.isKw("var") || p.isKw("let") || p.isKw("const") {
		p.next()
		init = p.varDecl()
	} else if !p.isPunct(";") {
		init = &ExprStmt{X: p.expression()}
	}
	p.noIn = saved
	of := p.tok().kind == tIdent && p.tok().text == "of"
	if p.isKw("in") || of {
		var target Expr
		switch x := init.(type) {
		case *VarDecl:
			if len(x.Names) != 1 {
				p.fail("invalid for-in declaration")
			}
			target = &Ident{Name: x.Names[0]}
		case *ExprStmt:
			target = x.X
		default:
			p.fail("invalid for-in target")
		}
		p.next()
		s := &ForIn{Target: target, Of: of, Obj: p.expression()}
		p.expect(")")
		s.Body = p.statement()
		return s
	}
	s := &For{Init: init}
	p.expect(";")
	if !p.isPunct(";") {
		s.Test = p.expression()
	}
	p.expect(";")
	if !p.isPunct(")") {
		s.Update = p.expression()
	}
	p.expect(")")
	s.Body = p.statement()
	return s
}

func (p *parser) tryStmt() Stmt {
	s := &Try{Block: p.block()}
	if p.isKw("catch") {
		p.next()
		s.HasCatch = true
		if p.accept("(") {
			t := p.next()
			if t.kind != tIdent {
				p.unread()
				p.fail("expected identifier")
			}
			s.CatchName = t.text
			p.expect(")")
		}
		s.Catch = p.block()
	}
	if p.isKw("finally") {
		p.next()
		s.HasFinal = true
		s.Finally = p.block()
	}
	if !s.HasCatch && !s.HasFinal {
		p.fail("expected 'catch'")
	}
	return s
}

func (p *parser) switchStmt() Stmt {
	p.expect("(")
	s := &Switch{Disc: p.expression()}
	p.expect(")")
	p.expect("{")
	for !p.isPunct("}") && p.tok().kind != tEOF {
		c := SwitchCase{}
		switch {
		case p.isKw("case"):
			p.next()
			c.Test = p.expression()
		case p.isKw("default"):
			p.next()
			c.Default = true
		default:
			p.fail("expected 'case'")
		}
		p.expect(":")
		c.Body = p.stmtList(func() bool { return p.isPunct("}") || p.isKw("case") || p.isKw("default") }, false)
		s.Cases = append(s.Cases, c)
	}
	p.expect("}")
	return s
}

// function parses a function after the "function" keyword.
func (p *parser) function(decl bool) *FuncLit {
	f := &FuncLit{Pos: p.toks[max(p.i-1, 0)].pos}
	p.accept("*")
	if t := p.tok(); t.kind == tIdent {
		f.Name = t.text
		p.next()
		// JScript: "function a.b()" and "function a::b()" declare members.
		for p.isPunct(".") || p.isPunct(":") {
			p.next()
			if p.tok().kind == tIdent {
				f.Name = p.next().text
			}
		}
	} else if decl {
		p.fail("expected function name")
	}
	p.expect("(")
	f.Params = p.params()
	p.functionBody(f)
	if decl {
		p.fn.declare(f.Name)
	}
	return f
}

func (p *parser) params() []string {
	var out []string
	for !p.isPunct(")") {
		t := p.next()
		if t.kind != tIdent {
			p.unread()
			p.fail("expected parameter name")
		}
		out = append(out, t.text)
		if !p.accept(",") {
			break
		}
	}
	p.expect(")")
	return out
}

func (p *parser) functionBody(f *FuncLit) {
	p.enter()
	defer p.leave()
	outer, noIn := p.fn, p.noIn
	p.fn, p.noIn = &funcCtx{}, false
	defer func() { p.fn, p.noIn = outer, noIn }()
	if f.Arrow && !p.isPunct("{") {
		f.Body = []Stmt{&Return{X: p.assignment()}}
	} else {
		f.Body = p.block()
	}
	f.End = p.toks[max(p.i-1, 0)].end
	f.Vars, f.Funcs, f.UsesArgs = p.fn.vars, p.fn.funcs, p.fn.usesArgs
	if f.Arrow && f.UsesArgs {
		outer.usesArgs = true
	}
}

// arrowAhead reports whether the '(' at the current token opens the
// parameter list of an arrow function.
func (p *parser) arrowAhead() bool {
	depth := 0
	for j := p.i; j < len(p.toks); j++ {
		t := p.toks[j]
		if t.kind == tEOF {
			return false
		}
		if t.kind != tPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				n := p.toks[min(j+1, len(p.toks)-1)]
				return n.kind == tPunct && n.text == "=>"
			}
		}
	}
	return false
}

// sourceText returns the source between two offsets, shortened for events.
func sourceText(src string, from, to int) string {
	if from < 0 || to > len(src) || from >= to {
		return ""
	}
	s := strings.TrimSpace(src[from:to])
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
