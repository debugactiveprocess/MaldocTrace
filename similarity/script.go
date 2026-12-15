package similarity

import "strings"

// --- JScript / JavaScript ---------------------------------------------------

var jsKeep = set(`
break case catch continue default delete do else finally for function if in instanceof new return switch this throw
try typeof var void while with const let class true false null undefined nan infinity arguments
activexobject wscript getobject enumerator vbarray string number boolean array object date math regexp error function
json eval parseint parsefloat isnan isfinite escape unescape encodeuri encodeuricomponent decodeuri decodeuricomponent
window document settimeout setinterval alert navigator location self top parent`)

var jsRules = foldRules{
	concat: set("+"),
	arith:  set("+ - * / % ^ & | << >> >>>"),
	call: func(ts []token, i int) (int, int) {
		// String.fromCharCode(104, 116)
		if ts[i].is(tkWord, "string") && i+2 < len(ts) && ts[i+1].is(tkOp, ".") && ts[i+2].is(tkWord, "fromcharcode") {
			if n := literalArgs(ts, i+3, 0); n > 0 {
				return n + 3, tkStr
			}
		}
		if ts[i].kind == tkWord {
			switch ts[i].text {
			case "unescape", "decodeuricomponent", "decodeuri", "escape":
				if n := literalArgs(ts, i+1, 1); n > 0 {
					return n + 1, tkStr
				}
			case "parseint", "parsefloat", "number":
				if n := literalArgs(ts, i+1, 2); n > 0 {
					return n + 1, tkNum
				}
			}
		}
		return 0, 0
	},
}

// lexJS tokenises JScript. A "/" starts a regular expression when it cannot
// be a division (after an operator or at the start of a statement).
func lexJS(src string) []token {
	src = clip(src)
	var ts []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				i = len(src)
			} else {
				i += j + 4
			}
		case c == '"' || c == '\'' || c == '`':
			i = skipQuoted(src, i, c, '\\')
			ts = append(ts, token{kind: tkStr})
		case c == '/' && (len(ts) == 0 || !ts[len(ts)-1].operand()):
			j := i + 1
			for j < len(src) && src[j] != '/' && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			for j++; j < len(src) && isAlpha(src[j]); j++ {
			}
			i = j
			ts = append(ts, token{kind: tkStr})
		case isDigit(c) || c == '.' && i+1 < len(src) && isDigit(src[i+1]):
			i++
			for i < len(src) && (isAlnum(src[i]) || src[i] == '.') {
				i++
			}
			ts = append(ts, token{kind: tkNum})
		case isAlpha(c) || c == '$':
			j := i
			for j < len(src) && (isAlnum(src[j]) || src[j] == '$') {
				j++
			}
			word := src[i:j]
			i = j
			low := strings.ToLower(word)
			member := len(ts) > 0 && ts[len(ts)-1].is(tkOp, ".")
			if member || jsKeep[low] {
				ts = append(ts, token{kind: tkWord, text: low})
			} else {
				ts = append(ts, token{kind: tkUser, text: word})
			}
		case c == ';':
			ts = append(ts, token{kind: tkSep})
			i++
		case c == '{':
			ts = append(ts, token{kind: tkOp, text: "{"}, token{kind: tkSep})
			i++
		case c == '}':
			ts = append(ts, token{kind: tkSep}, token{kind: tkOp, text: "}"}, token{kind: tkSep})
			i++
		default:
			op := string(c)
			for _, m := range []string{">>>=", "===", "!==", ">>>", "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "=>"} {
				if strings.HasPrefix(src[i:], m) {
					op = m
					break
				}
			}
			ts = append(ts, token{kind: tkOp, text: op})
			i += len(op)
		}
	}
	return ts
}

// skipQuoted returns the index after the string that starts at src[i] with
// the given quote; esc is the escape character.
func skipQuoted(src string, i int, quote, esc byte) int {
	for i++; i < len(src); i++ {
		switch src[i] {
		case esc:
			i++
		case quote:
			return i + 1
		}
	}
	return len(src)
}

// normaliseJS returns one group per top-level function and one for the
// remaining code.
func normaliseJS(src string) [][][]token {
	var stmts [][]token
	for _, st := range statements(lexJS(src)) {
		// "var x" with no value is a declaration.
		if st[0].is(tkWord, "var") && len(st) == 2 {
			continue
		}
		stmts = append(stmts, fold(st, jsRules))
	}
	count := map[string]int{}
	for _, st := range stmts {
		for name, n := range uses(st) {
			count[name] += n
		}
	}
	var groups [][][]token
	var top, cur [][]token
	depth, inFunc := 0, false
	for _, st := range stmts {
		open := st[len(st)-1].is(tkOp, "{")
		closing := st[0].is(tkOp, "}")
		if depth == 0 && !inFunc && st[0].is(tkWord, "function") && open {
			inFunc = true
		}
		if closing && depth > 0 {
			depth--
		}
		if !junkAssignment(st, count, "var", "let", "const") {
			if inFunc {
				cur = append(cur, st)
			} else {
				top = append(top, st)
			}
		}
		if open {
			depth++
		}
		if inFunc && depth == 0 {
			groups = append(groups, cur)
			cur, inFunc = nil, false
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

// --- PowerShell -------------------------------------------------------------

var psAutomatic = set(`$_ $args $env $error $false $true $null $input $pshome $psversiontable $pid $host $home $this
$matches $myinvocation $psscriptroot $pscommandpath $executioncontext $shellid $lastexitcode $psitem $pwd $ofs`)

var psRules = foldRules{
	wordArgs: true,
	concat:   set("+"),
	arith:    set("+ - * / % -bxor -band -bor -shl -shr"),
	call: func(ts []token, i int) (int, int) {
		// [char]104, [char]0x68
		if ts[i].is(tkOp, "[") && i+3 < len(ts) && ts[i+1].kind == tkWord && ts[i+2].is(tkOp, "]") && ts[i+3].kind == tkNum {
			switch ts[i+1].text {
			case "char", "string":
				return 4, tkStr
			case "int", "byte", "int32", "long":
				return 4, tkNum
			}
		}
		// "{0}{1}" -f "a", "b"
		if ts[i].kind == tkStr && i+2 < len(ts) && ts[i+1].is(tkWord, "-f") && literal(ts[i+2]) {
			n := 3
			for i+n+1 < len(ts) && ts[i+n].is(tkOp, ",") && literal(ts[i+n+1]) {
				n += 2
			}
			return n, tkStr
		}
		// "abc".Replace("b", "x") and the other string methods on literals.
		if ts[i].kind == tkStr && i+2 < len(ts) && ts[i+1].is(tkOp, ".") && ts[i+2].kind == tkWord {
			switch ts[i+2].text {
			case "replace", "tolower", "toupper", "trim", "substring", "insert", "remove", "normalize", "tostring":
				if i+4 < len(ts) && ts[i+3].is(tkOp, "(") && ts[i+4].is(tkOp, ")") {
					return 5, tkStr
				}
				if n := literalArgs(ts, i+3, 0); n > 0 {
					return n + 3, tkStr
				}
			}
		}
		return 0, 0
	},
}

// lexPS tokenises PowerShell. Backticks inside words (i`ex) are removed and
// everything is lower-cased, since the language ignores both.
func lexPS(src string) []token {
	src = clip(src)
	var ts []token
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n' || c == ';':
			ts = append(ts, token{kind: tkSep})
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '`' && i+1 < len(src) && (src[i+1] == '\n' || src[i+1] == '\r'):
			i += 2 // line continuation
			if i < len(src) && src[i] == '\n' {
				i++
			}
		case c == '<' && i+1 < len(src) && src[i+1] == '#':
			j := strings.Index(src[i+2:], "#>")
			if j < 0 {
				i = len(src)
			} else {
				i += j + 4
			}
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '@' && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\''):
			end := "\n" + src[i+1:i+2] + "@"
			j := strings.Index(src[i+2:], end)
			if j < 0 {
				i = len(src)
			} else {
				i += j + 2 + len(end)
			}
			ts = append(ts, token{kind: tkStr})
		case c == '"':
			i = skipPSString(src, i, '"')
			ts = append(ts, token{kind: tkStr})
		case c == '\'':
			i = skipPSString(src, i, '\'')
			ts = append(ts, token{kind: tkStr})
		case c == '$':
			j := i + 1
			if j < len(src) && src[j] == '{' {
				if k := strings.IndexByte(src[j:], '}'); k > 0 {
					j += k + 1
				}
			} else {
				for j < len(src) && (isAlnum(src[j]) || src[j] == ':' && j+1 < len(src) && isAlpha(src[j+1]) || src[j] == '?') {
					j++
				}
			}
			name := strings.ToLower(src[i:j])
			i = j
			scope := name
			if k := strings.IndexByte(name, ':'); k > 0 {
				scope = name[:k] // $env:temp, $global:x
			}
			switch {
			case scope == "$env":
				ts = append(ts, token{kind: tkWord, text: name})
			case psAutomatic[name]:
				ts = append(ts, token{kind: tkWord, text: name})
			case len(name) == 1:
				ts = append(ts, token{kind: tkOp, text: "$"})
			default:
				ts = append(ts, token{kind: tkUser, text: name})
			}
		case isDigit(c):
			i++
			for i < len(src) && (isAlnum(src[i]) || src[i] == '.' && i+1 < len(src) && isDigit(src[i+1])) {
				i++
			}
			ts = append(ts, token{kind: tkNum})
		case isAlpha(c) || c == '-' && i+1 < len(src) && isAlpha(src[i+1]):
			j := i + 1
			var w strings.Builder
			w.WriteByte(c)
			for j < len(src) && (isAlnum(src[j]) || src[j] == '-' || src[j] == '`' && j+1 < len(src) && isAlnum(src[j+1])) {
				if src[j] != '`' {
					w.WriteByte(src[j])
				}
				j++
			}
			i = j
			ts = append(ts, token{kind: tkWord, text: strings.ToLower(w.String())})
		default:
			ts = append(ts, token{kind: tkOp, text: string(c)})
			i++
		}
	}
	return ts
}

// skipPSString skips a PowerShell string: the quote is escaped by doubling
// it and, in double quotes, by a backtick.
func skipPSString(src string, i int, quote byte) int {
	for i++; i < len(src); i++ {
		switch {
		case src[i] == '`' && quote == '"':
			i++
		case src[i] == quote:
			if i+1 < len(src) && src[i+1] == quote {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(src)
}

func normalisePS(src string) [][][]token {
	var stmts [][]token
	for _, st := range statements(lexPS(src)) {
		stmts = append(stmts, fold(st, psRules))
	}
	count := map[string]int{}
	for _, st := range stmts {
		for name, n := range uses(st) {
			count[name] += n
		}
	}
	var out [][]token
	for _, st := range stmts {
		if !junkAssignment(st, count) {
			out = append(out, st)
		}
	}
	return [][][]token{out}
}

// --- Excel 4.0 macro formulas -----------------------------------------------

var xlmRules = foldRules{
	concat: set("&"),
	arith:  set("+ - * / ^"),
	call: func(ts []token, i int) (int, int) {
		if ts[i].kind != tkWord {
			return 0, 0
		}
		switch ts[i].text {
		case "char", "mid", "left", "right", "concatenate", "text", "t", "lower", "upper", "trim", "substitute", "rept":
			if n := literalArgs(ts, i+1, 0); n > 0 {
				return n + 1, tkStr
			}
		case "code", "len", "value", "int", "n", "abs", "round", "mod", "sum", "bitxor", "bitand", "bitor":
			if n := literalArgs(ts, i+1, 0); n > 0 {
				return n + 1, tkNum
			}
		}
		return 0, 0
	},
}

// lexXLM tokenises formulas, one per line. Cell references and defined
// names are where the formulas sit, which builders randomise: both become
// the same placeholder. Function names are kept.
func lexXLM(src string) []token {
	src = clip(src)
	var ts []token
	ref := token{kind: tkWord, text: "R"}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			ts = append(ts, token{kind: tkSep})
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '"':
			for i++; i < len(src); i++ {
				if src[i] == '"' {
					if i+1 < len(src) && src[i+1] == '"' {
						i++
						continue
					}
					break
				}
			}
			i++
			ts = append(ts, token{kind: tkStr})
		case c == '\'':
			// 'Sheet name'! prefix
			j := strings.IndexByte(src[i+1:], '\'')
			if j < 0 {
				i = len(src)
			} else {
				i += j + 2
			}
		case isDigit(c):
			for i < len(src) && (isDigit(src[i]) || src[i] == '.' || src[i]|0x20 == 'e' && i+1 < len(src) && isDigit(src[i+1])) {
				i++
			}
			ts = append(ts, token{kind: tkNum})
		case isAlpha(c) || c == '$':
			j := i
			for j < len(src) && (isAlnum(src[j]) || src[j] == '$' || src[j] == '.' || src[j] == '[' || src[j] == ']' ||
				src[j] == '-' && j > i && src[j-1] == '[') {
				j++
			}
			word := strings.ToLower(src[i:j])
			i = j
			switch {
			case i < len(src) && src[i] == '!':
				i++ // sheet prefix
			case i < len(src) && src[i] == '(':
				ts = append(ts, token{kind: tkWord, text: word})
			default:
				// A cell reference or a defined name.
				if n := len(ts); n >= 2 && ts[n-1].is(tkOp, ":") && ts[n-2] == ref {
					ts = ts[:n-1] // A1:B2 is one reference
				} else {
					ts = append(ts, ref)
				}
			}
		default:
			ts = append(ts, token{kind: tkOp, text: string(c)})
			i++
		}
	}
	return ts
}

// normaliseXLM sorts the formulas: their position in the sheet is random,
// so their order is not part of the code.
func normaliseXLM(src string) [][][]token {
	var lines []string
	byLine := map[string][]token{}
	for _, st := range statements(lexXLM(src)) {
		st = fold(st, xlmRules)
		var k strings.Builder
		for _, t := range st {
			k.WriteByte(byte('0' + t.kind))
			k.WriteString(t.text)
			k.WriteByte(' ')
		}
		if _, ok := byLine[k.String()]; !ok {
			lines = append(lines, k.String())
		}
		byLine[k.String()] = st
	}
	sortStrings(lines)
	var out [][]token
	for _, l := range lines {
		out = append(out, byLine[l])
	}
	return [][][]token{out}
}
