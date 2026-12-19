package similarity

// foldRules describes the constant expressions of a language.
type foldRules struct {
	// concat joins two literals into a string; arith combines two numbers.
	concat, arith map[string]bool
	// call recognises a call on literals at ts[i:] that yields a literal
	// (Chr(104), String.fromCharCode(104, 116)); it returns the number of
	// tokens it covers and the kind of the result.
	call func(ts []token, i int) (n int, kind int)
	// wordArgs is set for a language where a parenthesis after a bare word
	// groups an argument (PowerShell: Start-Sleep (2 + 3)) and only a
	// member name is followed by a call's parentheses.
	wordArgs bool
}

func literal(t token) bool { return t.kind == tkStr || t.kind == tkNum }

// fold collapses constant sub-expressions to one literal, repeatedly, so
// "ht" & Chr(116) & Chr(100 + 12) becomes a single string placeholder.
func fold(ts []token, r foldRules) []token {
	for changed := true; changed; {
		changed = false
		out := make([]token, 0, len(ts))
		for i := 0; i < len(ts); {
			t := ts[i]
			if r.call != nil {
				if n, kind := r.call(ts, i); n > 0 {
					out = append(out, token{kind: kind})
					i += n
					changed = true
					continue
				}
			}
			// ( literal ), unless the parentheses are a call's.
			if t.is(tkOp, "(") && i+2 < len(ts) && literal(ts[i+1]) && ts[i+2].is(tkOp, ")") {
				n := len(out)
				group := n == 0 || !out[n-1].operand()
				if !group && r.wordArgs && out[n-1].kind == tkWord {
					group = n < 2 || !out[n-2].is(tkOp, ".") && !out[n-2].is(tkOp, ":")
				}
				if group {
					out = append(out, ts[i+1])
					i += 3
					changed = true
					continue
				}
			}
			// A sign in front of a number.
			if (t.is(tkOp, "-") || t.is(tkOp, "+")) && i+1 < len(ts) && ts[i+1].kind == tkNum {
				if n := len(out); n == 0 || !out[n-1].operand() {
					out = append(out, ts[i+1])
					i += 2
					changed = true
					continue
				}
			}
			// literal op literal.
			if literal(t) && i+2 < len(ts) && literal(ts[i+2]) && (ts[i+1].kind == tkOp || ts[i+1].kind == tkWord) {
				op := ts[i+1].text
				str := t.kind == tkStr || ts[i+2].kind == tkStr
				switch {
				case str && r.concat[op]:
					ts[i+2] = token{kind: tkStr}
					i += 2
					changed = true
					continue
				case !str && (r.arith[op] || r.concat[op]):
					kind := tkNum
					if !r.arith[op] {
						kind = tkStr // 1 & 2 in VBA is the string "12"
					}
					ts[i+2] = token{kind: kind}
					i += 2
					changed = true
					continue
				}
			}
			out = append(out, t)
			i++
		}
		ts = out
	}
	return ts
}

// literalArgs reports the number of tokens of "( lit , lit ... )" starting
// at ts[i], or 0. max bounds the arguments (0 for any number).
func literalArgs(ts []token, i, max int) int {
	if i >= len(ts) || !ts[i].is(tkOp, "(") {
		return 0
	}
	j, args := i+1, 0
	for j < len(ts) {
		if !literal(ts[j]) {
			return 0
		}
		args++
		j++
		if j < len(ts) && ts[j].is(tkOp, ")") {
			if max > 0 && args > max {
				return 0
			}
			return j + 1 - i
		}
		if j >= len(ts) || !ts[j].is(tkOp, ",") {
			return 0
		}
		j++
	}
	return 0
}
