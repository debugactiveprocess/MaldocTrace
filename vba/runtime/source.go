package runtime

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
	"github.com/debugactiveprocess/MaldocTrace/vba/parser"
)

// SourceProvider exposes a module's current source when the macro can
// rewrite it at run time (VBProject.VBComponents(...).CodeModule.ReplaceLine
// and friends). Version changes whenever the source does.
type SourceProvider interface {
	SourceVersion() int
	Source() string
}

// SetSource attaches the module's live source. Procedures are re-read from
// it, lazily, when a procedure is looked up after the source changed: a
// self-decrypting macro that rewrites a Sub and then calls it runs the
// rewritten body, as Office does.
func (rt *Interp) SetSource(p SourceProvider) {
	rt.source = p
	if p != nil {
		rt.sourceVer = p.SourceVersion()
	}
}

// Reloads reports how many times procedures were re-read from rewritten
// source.
func (rt *Interp) Reloads() int { return rt.reloads }

// maxReloads bounds re-parsing for code that rewrites itself in a loop.
const maxReloads = 256

// refreshProcs re-parses the module when its source changed since the last
// lookup. Procedures that disappeared keep their old body (a module that
// blanks a Sub after calling it does not break a call already running).
func (rt *Interp) refreshProcs() {
	if rt.source == nil {
		return
	}
	v := rt.source.SourceVersion()
	if v == rt.sourceVer {
		return
	}
	rt.sourceVer = v
	if rt.reloads >= maxReloads {
		rt.note("rewritten module source: reload limit reached")
		return
	}
	rt.reloads++
	mod := parser.Parse(rt.source.Source())
	for _, p := range mod.Procs {
		rt.procs[strings.ToLower(p.Name)] = p
	}
	for _, d := range mod.Decls {
		rt.decls[strings.ToLower(d.Name)] = d
	}
	rt.note("procedures re-read from module source rewritten at run time")
}

// lookupProc returns the current body of a procedure of this module.
func (rt *Interp) lookupProc(name string) *ast.Proc {
	rt.refreshProcs()
	return rt.procs[strings.ToLower(name)]
}
