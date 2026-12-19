package jscript

import (
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// FuzzRun drives the lexer, the parser and the interpreter (without a
// host) with arbitrary source: no input may panic or run past its budget.
func FuzzRun(f *testing.F) {
	for _, s := range []string{
		"var a = 1; a += '2'; a.length",
		"function f(n) { return n ? n * f(n - 1) : 1 } f(5)",
		"var o = {a: [1, 2, {b: /x(y)?/g}]}; for (var k in o) o[k].push(k); o.a.join()",
		"'abc'.replace(/(b)/, '$1$1').split('').reverse().join('') + String.fromCharCode(65, 0x20ac)",
		"try { throw new Error('x') } catch (e) { e.message } finally { 1 }",
		"/*@cc_on @if (@_win32) 1 @else 2 @end @*/",
		"var s = 'x'; while (true) s += s;",
		"new Date(2020, 1, 1).toString() + Math.max(1, 2) + parseInt('ff', 16) + JSON.stringify([1, {a: 'b'}])",
		"eval('var q = 1; q'); new Function('a', 'b', 'return a + b')(1, 2); [3, 1, 2].sort(function (a, b) { return a - b })",
		"a = `t${1 + 1}`; b = (x, y) => x + y; l: for (;;) { break l } switch (a) { case 1: default: } with (Math) { abs(-1) }",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		rt := New(nil, runtime.Limits{MaxSteps: 20000, MaxCallDepth: 40})
		rt.EnableDOM()
		rt.Run(Parse(src))
		if rt.Steps() > 20000+64 {
			t.Fatalf("ran %d steps past a budget of 20000", rt.Steps())
		}
	})
}
