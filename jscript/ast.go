package jscript

// Expr is an expression node; Stmt a statement node.
type (
	Expr interface{}
	Stmt interface{}
)

type opcode uint8

const (
	opNone opcode = iota
	opAdd
	opSub
	opMul
	opDiv
	opMod
	opShl
	opShr
	opUshr
	opBitAnd
	opBitOr
	opBitXor
	opEq
	opNe
	opSeq
	opSne
	opLt
	opGt
	opLe
	opGe
	opIn
	opInstanceof
	opAnd
	opOr
	opNot
	opBitNot
	opNeg
	opPos
	opTypeof
	opVoid
	opDelete
	opInc
	opDec
)

var binaryOps = map[string]struct {
	op   opcode
	prec int
}{
	"||": {opOr, 1}, "&&": {opAnd, 2}, "|": {opBitOr, 3}, "^": {opBitXor, 4}, "&": {opBitAnd, 5},
	"==": {opEq, 6}, "!=": {opNe, 6}, "===": {opSeq, 6}, "!==": {opSne, 6},
	"<": {opLt, 7}, ">": {opGt, 7}, "<=": {opLe, 7}, ">=": {opGe, 7}, "instanceof": {opInstanceof, 7}, "in": {opIn, 7},
	"<<": {opShl, 8}, ">>": {opShr, 8}, ">>>": {opUshr, 8},
	"+": {opAdd, 9}, "-": {opSub, 9}, "*": {opMul, 10}, "/": {opDiv, 10}, "%": {opMod, 10},
}

var assignOps = map[string]opcode{
	"=": opNone, "+=": opAdd, "-=": opSub, "*=": opMul, "/=": opDiv, "%=": opMod,
	"<<=": opShl, ">>=": opShr, ">>>=": opUshr, "&=": opBitAnd, "|=": opBitOr, "^=": opBitXor,
}

type (
	// ConstLit is a number, string, boolean, null or undefined literal.
	ConstLit struct{ V Value }
	// RegexLit is /pattern/flags.
	RegexLit struct{ Pattern, Flags string }
	// Ident is a variable reference.
	Ident struct {
		Name string
		Pos  int
	}
	ThisExpr struct{}
	// ArrayLit elements are nil for elisions ([1,,2]).
	ArrayLit  struct{ Elems []Expr }
	ObjectLit struct {
		Keys []string
		Vals []Expr
	}
	// TemplateLit is `a${b}c`: len(Strs) == len(Exprs)+1.
	TemplateLit struct {
		Strs  []Value
		Exprs []Expr
	}
	// FuncLit is a function expression or declaration.
	FuncLit struct {
		Name   string
		Params []string
		Body   []Stmt
		// Vars and Funcs are the declarations hoisted to the top of the body.
		Vars  []string
		Funcs []*FuncLit
		// UsesArgs is set when the body may reach "arguments" (by name or
		// through eval).
		UsesArgs bool
		Arrow    bool
		Pos, End int
	}
	Unary struct {
		Op opcode
		X  Expr
	}
	Update struct {
		Op     opcode
		Prefix bool
		X      Expr
	}
	Binary struct {
		Op   opcode
		L, R Expr
	}
	Assign struct {
		Op     opcode
		Target Expr
		Value  Expr
	}
	Cond struct{ Test, Then, Else Expr }
	Call struct {
		Fn       Expr
		Args     []Expr
		ArgSpans [][2]int
		Pos, End int
	}
	NewExpr struct {
		Fn       Expr
		Args     []Expr
		ArgSpans [][2]int
		Pos      int
	}
	Member struct {
		Obj  Expr
		Name string
		Pos  int
	}
	Index struct {
		Obj, Idx Expr
		Pos      int
	}
	Seq struct{ Exprs []Expr }
)

type (
	VarDecl struct {
		Names []string
		Inits []Expr // nil entries: no initialiser
	}
	ExprStmt struct{ X Expr }
	Block    struct{ Body []Stmt }
	If       struct {
		Test       Expr
		Then, Else Stmt
	}
	For struct {
		Init         Stmt
		Test, Update Expr
		Body         Stmt
	}
	// ForIn is for (x in obj) and, with Of set, for (x of obj).
	ForIn struct {
		Target Expr
		Obj    Expr
		Body   Stmt
		Of     bool
	}
	While struct {
		Test Expr
		Body Stmt
	}
	DoWhile struct {
		Body Stmt
		Test Expr
	}
	Return   struct{ X Expr }
	Break    struct{ Label string }
	Continue struct{ Label string }
	Throw    struct {
		X   Expr
		Pos int
	}
	Try struct {
		Block     []Stmt
		CatchName string
		HasCatch  bool
		Catch     []Stmt
		Finally   []Stmt
		HasFinal  bool
	}
	SwitchCase struct {
		Test    Expr // nil: default
		Default bool
		Body    []Stmt
	}
	Switch struct {
		Disc  Expr
		Cases []SwitchCase
	}
	Labeled struct {
		Label string
		Body  Stmt
	}
	With struct {
		Obj  Expr
		Body Stmt
	}
	Empty struct{}
)

// Program is a parsed script.
type Program struct {
	Body   []Stmt
	Vars   []string
	Funcs  []*FuncLit
	Errors []ParseError
	Source string
}
