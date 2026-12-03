package parser

import (
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
)

func TestSingleLineIf(t *testing.T) {
	cases := []struct {
		line      string
		body, els int
	}{
		{line: "If a Then x = 1", body: 1},
		{line: "If a Then x = 1 Else x = 2", body: 1, els: 1},
		{line: "If a Then x = 1: y = 2 Else x = 2: y = 3", body: 2, els: 2},
		{line: "If a Then: Set x = b: Set y = c: Else: Set x = c: Set y = b", body: 2, els: 2},
		{line: "If a Then Set i = p Else: Set i = q", body: 1, els: 1},
		{line: "If a Then .ReplaceLine 43, \"q\" Else .ReplaceLine 43, \"w\"", body: 1, els: 1},
		{line: "If a Then Exit Sub", body: 1},
	}
	for _, c := range cases {
		m := Parse("Sub T()\r\n" + c.line + "\r\nz = 3\r\nEnd Sub\r\n")
		body := m.Procs[0].Body
		if len(body) != 2 {
			t.Errorf("%q: %d statements in Sub, want If + 1", c.line, len(body))
			continue
		}
		s, ok := body[0].(*ast.If)
		if !ok || len(s.Branches) != 1 {
			t.Errorf("%q: first statement %T", c.line, body[0])
			continue
		}
		if len(s.Branches[0].Body) != c.body || len(s.Else) != c.els {
			t.Errorf("%q: then=%d else=%d, want %d/%d", c.line, len(s.Branches[0].Body), len(s.Else), c.body, c.els)
		}
	}
}

func TestBlockIfAfterThenColon(t *testing.T) {
	m := Parse("Sub T()\r\nIf a Then:\r\nx = 1\r\nElse\r\nx = 2\r\nEnd If\r\nz = 3\r\nEnd Sub\r\n")
	body := m.Procs[0].Body
	s, ok := body[0].(*ast.If)
	if !ok || len(body) != 2 || len(s.Branches[0].Body) != 1 || len(s.Else) != 1 {
		t.Fatalf("block If after \"Then:\" parsed as %+v", body)
	}
}
