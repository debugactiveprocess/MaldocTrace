package runtime

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/ast"
)

// exitGoto is the exitWhat value of a pending GoTo: the jump unwinds the
// blocks that do not hold its label, like Exit, until execBlock finds the
// label in an enclosing statement list of the same procedure.
const exitGoto = "goto"

// execBlock runs a statement list and resolves jumps (GoTo, Resume <label>,
// error handlers) whose label is a statement of this list. A jump to a label
// elsewhere leaves the list with rt.exited set, so the enclosing block can
// resolve it. Jumps into a nested block, legal but rare in VBA, are not
// followed.
func (rt *Interp) execBlock(body []ast.Stmt) {
	jumps := 0
	for i := 0; i < len(body); i++ {
		if rt.halted {
			return
		}
		rt.exec(body[i])
		if !rt.exited {
			continue
		}
		if rt.exitWhat != exitGoto {
			return
		}
		j := labelIndex(body, rt.jumpLabel)
		if j < 0 {
			return
		}
		jumps++
		if jumps > rt.lim.MaxLoopIterations {
			// A GoTo loop is a loop: bounded like Do/While.
			rt.note("loop iteration limit reached")
			rt.clearJump()
			return
		}
		rt.clearJump()
		i = j // the label itself is a no-op; execution resumes after it
	}
}

func labelIndex(body []ast.Stmt, label string) int {
	for i, s := range body {
		if l, ok := s.(*ast.Label); ok && strings.EqualFold(l.Name, label) {
			return i
		}
	}
	return -1
}

func (rt *Interp) jump(label string) {
	if label == "" {
		return
	}
	rt.exited = true
	rt.exitWhat = exitGoto
	rt.jumpLabel = label
}

func (rt *Interp) clearJump() {
	rt.exited = false
	rt.exitWhat = ""
	rt.jumpLabel = ""
}

// endBody is called when a procedure or module body has finished: a jump
// whose label was not found stops there, with a note.
func (rt *Interp) endBody() {
	if rt.exited && rt.exitWhat == exitGoto {
		rt.note("GoTo target label not found: " + rt.jumpLabel)
		rt.clearJump()
	}
}

// raiseError handles Err.Raise. Simulated operations never fail, so an
// explicit Err.Raise is the only error the emulator sees; it is what code uses
// to reach an "On Error GoTo" handler on purpose (an anti-emulation trick that
// hides the payload in the handler). Without a handler the error is ignored
// and execution goes on, which keeps the events of the code that follows.
func (rt *Interp) raiseError() {
	if rt.errHandler == "" || rt.inHandler {
		return
	}
	rt.inHandler = true
	rt.jump(rt.errHandler)
}

// isErrRaise reports whether a call statement is Err.Raise.
func isErrRaise(e ast.Expr) bool {
	if c, ok := e.(*ast.Call); ok {
		e = c.Fn
	}
	m, ok := e.(*ast.Member)
	if !ok || !strings.EqualFold(m.Name, "raise") {
		return false
	}
	id, ok := m.Obj.(*ast.Ident)
	return ok && strings.EqualFold(id.Name, "err")
}
