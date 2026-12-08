package parser

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
	"github.com/debugactiveprocess/MaldocTrace/vba/lexer"
)

// parseClass parses a VBScript class: member variables (Dim/Public/Private),
// Sub, Function and Property procedures, up to End Class.
func (p *parser) parseClass() *ast.Class {
	t := p.advance() // "Class"
	c := &ast.Class{At: ast.At{P: t.Pos}, Name: p.advance().Text}
	for !p.eof() {
		p.skipSep()
		if p.eof() {
			break
		}
		if p.cur().Kind != lexer.Ident {
			p.skipLine()
			continue
		}
		low := strings.ToLower(p.cur().Text)
		if low == "end" {
			if isWord(p.peek(1), "class") {
				p.advance()
				p.advance()
				return c
			}
			p.skipLine()
			continue
		}
		def, hadModifier := false, false
		for isModifier(low) {
			def = def || low == "default"
			hadModifier = true
			p.advance()
			if p.cur().Kind != lexer.Ident {
				break
			}
			low = strings.ToLower(p.cur().Text)
		}
		var proc *ast.Proc
		switch low {
		case "sub":
			proc = p.parseProc(ast.ProcSub)
		case "function":
			proc = p.parseProc(ast.ProcFunction)
		case "property":
			proc = p.parseProc(ast.ProcProperty)
		case "dim":
			c.Fields = append(c.Fields, dims(p.parseDim())...)
		default:
			if hadModifier && p.cur().Kind == lexer.Ident {
				// "Private items_": the modifier is the declaration keyword.
				p.pos--
				c.Fields = append(c.Fields, dims(p.parseDim())...)
			} else {
				p.skipLine()
			}
		}
		if proc != nil {
			proc.Default = def
			c.Procs = append(c.Procs, proc)
		}
	}
	return c
}

func dims(s ast.Stmt) []*ast.Dim {
	var out []*ast.Dim
	for d, _ := s.(*ast.Dim); d != nil; d = d.Next {
		out = append(out, d)
	}
	return out
}
