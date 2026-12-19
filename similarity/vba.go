package similarity

import "strings"

// vbaKeep are the words that are not the author's choice: keywords and the
// built-in functions, objects and constants. Every other identifier is
// renamed, except a member name (after a dot), which belongs to an object
// model.
var vbaKeep = set(`
and as boolean byref byte byval call case close const currency date declare dim do double each else elseif empty end
enum eqv erase error event exit explicit false for friend function get global gosub goto if imp implements in input
integer is let lib like line lock long longlong longptr loop lset me mod new next not nothing null object on open
option optional or output paramarray preserve print private property ptrsafe public put raiseevent random read redim
rem resume return rset select set single static step stop string sub then to true type typeof until variant wend
while with withevents write xor alias append binary access shared base compare text class attribute
abs array asc ascb ascw atn cbool cbyte ccur cdate cdbl chdir chdrive choose chr chrb chrw cint clng clnglng clngptr
command cos createobject csng cstr curdir cvar cverr dateadd datediff datepart dateserial datevalue day ddb dir
doevents environ eof eval execute executeglobal exp fileattr filecopy filedatetime filelen filter fix format
formatcurrency formatdatetime formatnumber formatpercent freefile getattr getobject getref hex hour iif instr instrb
instrrev int isarray isdate isempty iserror ismissing isnull isnumeric isobject join kill lbound lcase left leftb len
lenb loadpicture loc lof log ltrim mid midb minute mkdir month monthname msgbox name now oct replace rgb right rightb
rmdir rnd round rtrim second seek sgn shell sin space spc split sqr str strcomp strconv string strreverse switch tab
tan time timer timeserial timevalue trim typename ubound ucase unescape escape val vartype weekday weekdayname year
application activedocument activeworkbook activesheet thisdocument thisworkbook wscript debug err selection
documents workbooks worksheets sheets cells range vbcrlf vbcr vblf vbnewline vbtab vbnullstring vbnullchar
vbhide vbnormalfocus vbminimizedfocus vbmaximizedfocus vbnormalnofocus vbminimizednofocus vbtextcompare
vbbinarycompare vbunicode vbfromunicode vbobjecterror vbbackslash`)

var vbaRules = foldRules{
	concat: set("& +"),
	arith:  set("+ - * / \\ ^ mod xor and or"),
	call: func(ts []token, i int) (int, int) {
		if ts[i].kind != tkWord {
			return 0, 0
		}
		switch ts[i].text {
		case "chr", "chrw", "chrb":
			if n := literalArgs(ts, i+1, 1); n > 0 {
				return n + 1, tkStr
			}
		case "asc", "ascw", "ascb", "len", "cint", "clng", "cbyte", "int", "fix", "val", "abs", "sqr", "round", "cdbl", "csng":
			if n := literalArgs(ts, i+1, 2); n > 0 {
				return n + 1, tkNum
			}
		case "cstr", "strreverse", "lcase", "ucase", "trim", "ltrim", "rtrim", "hex", "oct", "space", "string",
			"replace", "mid", "left", "right", "str":
			if n := literalArgs(ts, i+1, 0); n > 0 {
				return n + 1, tkStr
			}
		}
		return 0, 0
	},
}

// lexVBA tokenises VBA or VBScript. It never fails: text it cannot classify
// becomes operator tokens.
func lexVBA(src string) []token {
	src = clip(src)
	var ts []token
	stmtStart := true
	emit := func(t token) {
		ts = append(ts, t)
		stmtStart = t.kind == tkSep
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\r' || c == '\n':
			emit(token{kind: tkSep})
			i++
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			i++
		case c == '_' && lineContinuation(src, i):
			// " _" at the end of a line joins it with the next one.
			i++
			for i < len(src) && (src[i] == ' ' || src[i] == '\t') {
				i++
			}
			if i < len(src) && src[i] == '\r' {
				i++
			}
			if i < len(src) && src[i] == '\n' {
				i++
			}
		case c == '\'':
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				i++
			}
		case c == '"':
			i++
			for i < len(src) && src[i] != '\n' && src[i] != '\r' {
				if src[i] == '"' {
					if i+1 < len(src) && src[i+1] == '"' {
						i += 2
						continue
					}
					break
				}
				i++
			}
			if i < len(src) && src[i] == '"' {
				i++
			}
			emit(token{kind: tkStr})
		case c == ':':
			if i+1 < len(src) && src[i+1] == '=' {
				emit(token{kind: tkOp, text: ":="})
				i += 2
			} else {
				emit(token{kind: tkSep})
				i++
			}
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]) ||
			c == '&' && i+2 < len(src) && (src[i+1]|0x20 == 'h' || src[i+1]|0x20 == 'o') && isHex(src[i+2]):
			i++
			for i < len(src) && (isAlnum(src[i]) || src[i] == '.') {
				i++
			}
			for i < len(src) && strings.IndexByte("&%!#@^", src[i]) >= 0 && (i+1 >= len(src) || !isAlnum(src[i+1])) {
				i++ // type suffix
			}
			emit(token{kind: tkNum})
		case c == '#' && dateLiteral(src, i) > 0:
			i += dateLiteral(src, i)
			emit(token{kind: tkNum})
		case c == '[':
			j := strings.IndexAny(src[i:], "]\n")
			if j > 0 && src[i+j] == ']' {
				emit(token{kind: tkUser, text: strings.ToLower(src[i : i+j+1])})
				i += j + 1
			} else {
				emit(token{kind: tkOp, text: "["})
				i++
			}
		case isAlpha(c):
			j := i
			for j < len(src) && isAlnum(src[j]) {
				j++
			}
			word := strings.ToLower(src[i:j])
			if j < len(src) && strings.IndexByte("$%&!#@", src[j]) >= 0 && (j+1 >= len(src) || !isAlnum(src[j+1]) && src[j+1] != '"') {
				j++ // type suffix: Chr$, i%
			}
			i = j
			if word == "rem" && stmtStart {
				for i < len(src) && src[i] != '\n' && src[i] != '\r' {
					i++
				}
				continue
			}
			member := len(ts) > 0 && (ts[len(ts)-1].is(tkOp, ".") || ts[len(ts)-1].is(tkOp, "!"))
			if vbaKeep[word] || member {
				emit(token{kind: tkWord, text: word})
			} else {
				emit(token{kind: tkUser, text: word})
			}
		default:
			op := string(c)
			if i+1 < len(src) {
				switch two := src[i : i+2]; two {
				case "<=", ">=", "<>", "=<", "=>", "><":
					op = two
				}
			}
			emit(token{kind: tkOp, text: op})
			i += len(op)
		}
	}
	return ts
}

func isHex(c byte) bool { return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'f' }

// lineContinuation reports whether the underscore at src[i] is a line
// continuation: preceded by a space and followed by the end of the line.
func lineContinuation(src string, i int) bool {
	if i == 0 || src[i-1] != ' ' && src[i-1] != '\t' {
		return false
	}
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case ' ', '\t':
		case '\r', '\n':
			return true
		default:
			return false
		}
	}
	return false
}

// dateLiteral returns the length of a #...# date literal at src[i], or 0.
func dateLiteral(src string, i int) int {
	if i+1 >= len(src) || !isDigit(src[i+1]) {
		return 0
	}
	for j := i + 1; j < len(src) && j < i+40; j++ {
		switch c := src[j]; {
		case c == '#':
			return j + 1 - i
		case c == '\n' || c == '\r':
			return 0
		}
	}
	return 0
}

var (
	vbaModifiers = set("private public friend static global")
	vbaProcWords = set("sub function property")
)

// normaliseVBA returns the statements of each procedure, plus one group
// for the code outside procedures.
func normaliseVBA(src string) [][][]token {
	// First the statements that are code, with constants folded; the
	// identifier counts are taken from them, so a declaration does not
	// count as a use.
	var stmts [][]token
	for _, st := range statements(lexVBA(src)) {
		// Modifiers say nothing about what the code does.
		for len(st) > 1 && st[0].kind == tkWord && vbaModifiers[st[0].text] {
			if st[1].kind == tkUser {
				st = nil // Private x As String: a declaration
				break
			}
			st = st[1:]
		}
		if len(st) == 0 {
			continue
		}
		if st[0].kind == tkWord {
			switch st[0].text {
			case "dim", "const", "option", "attribute", "implements", "withevents":
				continue
			}
		}
		stmts = append(stmts, fold(st, vbaRules))
	}
	count := map[string]int{}
	for _, st := range stmts {
		for name, n := range uses(st) {
			count[name] += n
		}
	}
	var groups [][][]token
	var top, cur [][]token
	inProc := false
	for _, st := range stmts {
		if junkAssignment(st, count, "let", "set") {
			continue
		}
		first := st[0]
		switch {
		case first.kind == tkWord && vbaProcWords[first.text]:
			if inProc && len(cur) > 0 {
				groups = append(groups, cur)
			}
			cur, inProc = [][]token{st}, true
		case inProc && first.is(tkWord, "end") && len(st) > 1 && st[1].kind == tkWord && vbaProcWords[st[1].text]:
			cur = append(cur, st)
			groups = append(groups, cur)
			cur, inProc = nil, false
		case inProc:
			cur = append(cur, st)
		default:
			top = append(top, st)
		}
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}
	if len(top) > 0 {
		groups = append(groups, top)
	}
	return groups
}

// junkAssignment reports a statement "x = literal" whose variable appears
// nowhere else: padding that builders add between the real statements.
// prefixes are optional leading keywords (Let, Set, var).
func junkAssignment(st []token, count map[string]int, prefixes ...string) bool {
	for _, p := range prefixes {
		if len(st) > 0 && st[0].is(tkWord, p) {
			st = st[1:]
			break
		}
	}
	if len(st) < 3 || st[0].kind != tkUser || !st[1].is(tkOp, "=") {
		return false
	}
	return count[st[0].text] == 1 && literalOnly(st[2:])
}
