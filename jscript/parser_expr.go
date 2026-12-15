package jscript

func (p *parser) expression() Expr {
	e := p.assignment()
	if !p.isPunct(",") {
		return e
	}
	s := &Seq{Exprs: []Expr{e}}
	for p.accept(",") {
		s.Exprs = append(s.Exprs, p.assignment())
	}
	return s
}

func (p *parser) assignment() Expr {
	p.enter()
	defer p.leave()
	// Arrow functions: x => ..., (a, b) => ...
	if t := p.tok(); t.kind == tIdent {
		if n := p.toks[min(p.i+1, len(p.toks)-1)]; n.kind == tPunct && n.text == "=>" {
			f := &FuncLit{Arrow: true, Pos: t.pos, Params: []string{t.text}}
			p.next()
			p.next()
			p.functionBody(f)
			return f
		}
	} else if t.kind == tPunct && t.text == "(" && p.arrowAhead() {
		f := &FuncLit{Arrow: true, Pos: t.pos}
		p.next()
		f.Params = p.params()
		p.expect("=>")
		p.functionBody(f)
		return f
	}
	left := p.conditional()
	t := p.tok()
	if t.kind != tPunct {
		return left
	}
	op, ok := assignOps[t.text]
	if !ok {
		return left
	}
	switch left.(type) {
	case *Ident, *Member, *Index, *Call:
	default:
		p.fail("invalid assignment target")
	}
	p.next()
	return &Assign{Op: op, Target: left, Value: p.assignment()}
}

func (p *parser) conditional() Expr {
	c := p.binary(0)
	if !p.isPunct("?") {
		return c
	}
	p.next()
	saved := p.noIn
	p.noIn = false
	a := p.assignment()
	p.noIn = saved
	p.expect(":")
	return &Cond{Test: c, Then: a, Else: p.assignment()}
}

func (p *parser) binary(minPrec int) Expr {
	left := p.unary()
	for {
		t := p.tok()
		if t.kind != tPunct && t.kind != tKeyword {
			return left
		}
		b, ok := binaryOps[t.text]
		if !ok || b.prec <= minPrec || b.op == opIn && p.noIn {
			return left
		}
		p.next()
		p.enter()
		right := p.binary(b.prec)
		p.leave()
		left = &Binary{Op: b.op, L: left, R: right}
	}
}

var unaryOps = map[string]opcode{"!": opNot, "~": opBitNot, "-": opNeg, "+": opPos, "typeof": opTypeof, "void": opVoid, "delete": opDelete}

func (p *parser) unary() Expr {
	t := p.tok()
	if t.kind == tPunct || t.kind == tKeyword {
		if op, ok := unaryOps[t.text]; ok {
			p.next()
			p.enter()
			x := p.unary()
			p.leave()
			if c, isConst := x.(*ConstLit); isConst && op == opNeg {
				if f, isNum := c.V.(float64); isNum {
					return &ConstLit{V: -f}
				}
			}
			return &Unary{Op: op, X: x}
		}
		if t.kind == tPunct && (t.text == "++" || t.text == "--") {
			p.next()
			p.enter()
			x := p.unary()
			p.leave()
			op := opInc
			if t.text == "--" {
				op = opDec
			}
			return &Update{Op: op, Prefix: true, X: x}
		}
	}
	x := p.postfix()
	if n := p.tok(); n.kind == tPunct && !n.nl && (n.text == "++" || n.text == "--") {
		p.next()
		op := opInc
		if n.text == "--" {
			op = opDec
		}
		return &Update{Op: op, X: x}
	}
	return x
}

func (p *parser) arguments() ([]Expr, [][2]int) {
	var args []Expr
	var spans [][2]int
	for !p.isPunct(")") {
		start := p.tok().pos
		p.accept("...")
		args = append(args, p.assignment())
		spans = append(spans, [2]int{start, p.toks[max(p.i-1, 0)].end})
		if !p.accept(",") {
			break
		}
	}
	p.expect(")")
	return args, spans
}

// postfix parses member accesses, calls and "new".
func (p *parser) postfix() Expr {
	var e Expr
	if p.isKw("new") {
		e = p.newExpr()
	} else {
		e = p.primary()
	}
	return p.suffixes(e, true)
}

func (p *parser) newExpr() Expr {
	t := p.next() // new
	p.enter()
	defer p.leave()
	var fn Expr
	if p.isKw("new") {
		fn = p.newExpr()
	} else {
		fn = p.primary()
	}
	fn = p.suffixes(fn, false)
	n := &NewExpr{Fn: fn, Pos: t.pos}
	if p.accept("(") {
		n.Args, n.ArgSpans = p.arguments()
	}
	return n
}

func (p *parser) suffixes(e Expr, calls bool) Expr {
	// A chain a.b(c).d... is a loop here but a recursion when evaluated:
	// it counts towards the nesting limit, one level per eight links.
	depth, links := 0, 0
	defer func() { p.depth -= depth }()
	for {
		t := p.tok()
		if t.kind == tTemplate && calls {
			// Tagged template: evaluated as a plain template.
			return e
		}
		if t.kind != tPunct {
			return e
		}
		switch t.text {
		case ".":
			p.next()
			n := p.next()
			if n.kind != tIdent && n.kind != tKeyword {
				p.unread()
				p.fail("expected identifier")
			}
			e = &Member{Obj: e, Name: n.text, Pos: n.pos}
		case "[":
			p.next()
			saved := p.noIn
			p.noIn = false
			idx := p.expression()
			p.noIn = saved
			p.expect("]")
			if c, ok := idx.(*ConstLit); ok {
				if s, isStr := c.V.(string); isStr && !isArrayIndex(s) {
					e = &Member{Obj: e, Name: s, Pos: t.pos}
					break
				}
			}
			e = &Index{Obj: e, Idx: idx, Pos: t.pos}
		case "(":
			if !calls {
				return e
			}
			p.next()
			c := &Call{Fn: e, Pos: t.pos}
			saved := p.noIn
			p.noIn = false
			c.Args, c.ArgSpans = p.arguments()
			p.noIn = saved
			c.End = p.toks[max(p.i-1, 0)].end
			if id, ok := e.(*Ident); ok && id.Name == "eval" {
				p.fn.usesArgs = true
			}
			e = c
		default:
			return e
		}
		if links++; links%8 == 0 {
			depth++
			p.enter()
		}
	}
}

func (p *parser) primary() Expr {
	t := p.next()
	switch t.kind {
	case tNum:
		return &ConstLit{V: t.num}
	case tStr:
		return &ConstLit{V: t.str}
	case tRegex:
		return &RegexLit{Pattern: t.text, Flags: t.str.(string)}
	case tTemplate:
		return p.template(t)
	case tIdent:
		if t.text == "arguments" {
			p.fn.usesArgs = true
		}
		if t.text == "undefined" {
			return &Ident{Name: t.text, Pos: t.pos}
		}
		if t.text == "async" && p.isKw("function") {
			p.next()
			return p.function(false)
		}
		return &Ident{Name: t.text, Pos: t.pos}
	case tKeyword:
		switch t.text {
		case "this":
			return &ThisExpr{}
		case "null":
			return &ConstLit{V: Null}
		case "true":
			return &ConstLit{V: true}
		case "false":
			return &ConstLit{V: false}
		case "function":
			return p.function(false)
		}
	case tPunct:
		switch t.text {
		case "(":
			saved := p.noIn
			p.noIn = false
			e := p.expression()
			p.noIn = saved
			p.expect(")")
			return e
		case "[":
			return p.arrayLit()
		case "{":
			return p.objectLit()
		}
	}
	p.unread()
	if t.kind == tEOF {
		p.fail("unexpected end of script")
	}
	p.fail("unexpected token '" + p.tokenText(t) + "'")
	return nil
}

func (p *parser) tokenText(t *token) string {
	if t.text != "" {
		return t.text
	}
	return sourceText(p.src, t.pos, min(t.end, t.pos+20))
}

func (p *parser) arrayLit() Expr {
	a := &ArrayLit{}
	saved := p.noIn
	p.noIn = false
	defer func() { p.noIn = saved }()
	for !p.isPunct("]") {
		if p.isPunct(",") {
			p.next()
			a.Elems = append(a.Elems, nil)
			continue
		}
		p.accept("...")
		a.Elems = append(a.Elems, p.assignment())
		if !p.isPunct("]") {
			p.expect(",")
		}
	}
	p.expect("]")
	return a
}

func (p *parser) objectLit() Expr {
	o := &ObjectLit{}
	saved := p.noIn
	p.noIn = false
	defer func() { p.noIn = saved }()
	for !p.isPunct("}") {
		t := p.next()
		var key string
		switch t.kind {
		case tIdent, tKeyword:
			key = t.text
		case tStr:
			key = propKey(t.str)
		case tNum:
			key = numToString(t.num)
		default:
			p.unread()
			p.fail("expected property name")
		}
		var val Expr
		switch {
		case p.accept(":"):
			val = p.assignment()
		case p.isPunct("("): // method shorthand
			p.next()
			f := &FuncLit{Name: key, Pos: t.pos}
			f.Params = p.params()
			p.functionBody(f)
			val = f
		case t.kind == tIdent && (p.isPunct(",") || p.isPunct("}")):
			val = &Ident{Name: key, Pos: t.pos}
		default:
			p.fail("expected ':'")
		}
		o.Keys = append(o.Keys, key)
		o.Vals = append(o.Vals, val)
		if !p.isPunct("}") {
			p.expect(",")
		}
	}
	p.expect("}")
	return o
}

// template parses the ${...} parts of a template literal.
func (p *parser) template(t *token) Expr {
	lit := &TemplateLit{Strs: t.tpl}
	if p.tpl > 8 {
		p.fail("template literals nested too deep")
	}
	for _, src := range t.tsrc {
		toks, _ := lex(src)
		sub := &parser{toks: applyCC(toks), src: src, fn: p.fn, depth: p.depth, tpl: p.tpl + 1}
		var e Expr
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(parseAbort); !ok {
						panic(r)
					}
					e = &ConstLit{V: Undefined}
				}
			}()
			e = sub.expression()
		}()
		lit.Exprs = append(lit.Exprs, e)
	}
	return lit
}
