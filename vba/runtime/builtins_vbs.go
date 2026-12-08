package runtime

import (
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/debugactiveprocess/MaldocTrace/vba/lexer"
)

// Built-ins used by VBScript loaders (type tests, InStrRev, dates, Rnd,
// Timer). Values that depend on the machine are fixed and deterministic: the
// clock starts at a constant date and Timer advances one second per call, so
// wait loops end and two runs give the same report.

// simEpoch is the simulated "now": 2026-01-15 09:30:00, as an OLE date.
const simEpoch = 46037.395833333336

// zeroArgBuiltins may be called without arguments (and without parentheses).
var zeroArgBuiltins = map[string]bool{
	"doevents": true, "array": true, "now": true, "date": true, "time": true,
	"timer": true, "rnd": true, "randomize": true,
}

func init() {
	for name, f := range map[string]builtinFunc{
		"isarray": builtinIsArray, "isobject": builtinIsObject, "isempty": builtinIsEmpty,
		"isnull": builtinIsNull, "isnumeric": builtinIsNumeric, "typename": builtinTypeName,
		"vartype": builtinVarType, "instrrev": builtinInStrRev, "strcomp": builtinStrComp,
		"round": builtinRound, "sqr": builtinMath(math.Sqrt), "exp": builtinMath(math.Exp),
		"log": builtinMath(math.Log), "atn": builtinMath(math.Atan), "sin": builtinMath(math.Sin),
		"cos": builtinMath(math.Cos), "tan": builtinMath(math.Tan),
		"rnd": builtinRnd, "randomize": builtinRandomize, "timer": builtinTimer,
		"now": builtinNow, "date": builtinDate, "time": builtinTime,
		"year": builtinDatePart("year"), "month": builtinDatePart("month"), "day": builtinDatePart("day"),
		"hour": builtinDatePart("hour"), "minute": builtinDatePart("minute"), "second": builtinDatePart("second"),
		"weekday": builtinDatePart("weekday"), "cdate": builtinCDate, "filter": builtinFilter,
		"rgb": builtinRGB, "escape": builtinEscape, "unescape": builtinUnescape,
	} {
		builtins[name] = f
	}
}

func builtinIsArray(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VBool(len(args) > 0 && args[0].Kind == KindArray)
}

func builtinIsObject(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VBool(len(args) > 0 && (args[0].Kind == KindObject || args[0].Kind == KindNothing))
}

func builtinIsEmpty(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VBool(len(args) > 0 && args[0].Kind == KindEmpty)
}

func builtinIsNull(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VBool(len(args) > 0 && args[0].Kind == KindNull)
}

func builtinIsNumeric(rt *Interp, args []Value, _ lexer.Pos) Value {
	if len(args) == 0 || args[0].Kind == KindEmpty {
		return VBool(len(args) > 0)
	}
	_, ok := args[0].CoerceFloat()
	return VBool(ok)
}

func builtinTypeName(rt *Interp, args []Value, _ lexer.Pos) Value {
	v := arg(args, 0, VEmpty)
	switch v.Kind {
	case KindEmpty:
		return VString("Empty")
	case KindNull:
		return VString("Null")
	case KindNothing:
		return VString("Nothing")
	case KindBool:
		return VString("Boolean")
	case KindInt:
		return VString("Long")
	case KindFloat:
		return VString("Double")
	case KindString:
		return VString("String")
	case KindArray:
		return VString("Variant()")
	case KindObject:
		return VString(v.Obj.TypeName())
	case KindError:
		return VString("Error")
	}
	return NewUnknown("TypeName of an unknown value")
}

func builtinVarType(rt *Interp, args []Value, _ lexer.Pos) Value {
	switch arg(args, 0, VEmpty).Kind {
	case KindEmpty:
		return VInt(0)
	case KindNull:
		return VInt(1)
	case KindInt:
		return VInt(3)
	case KindFloat:
		return VInt(5)
	case KindString:
		return VInt(8)
	case KindObject, KindNothing:
		return VInt(9)
	case KindError:
		return VInt(10)
	case KindBool:
		return VInt(11)
	case KindArray:
		return VInt(8204)
	}
	return NewUnknown("VarType of an unknown value")
}

// InStrRev(string, find[, start]) returns a character position.
func builtinInStrRev(rt *Interp, args []Value, _ lexer.Pos) Value {
	s, sub := argStr(args, 0), argStr(args, 1)
	n := rt.runeLen(s)
	start := n
	if v, ok := argInt(args, 2); ok && v > 0 && v < n {
		start = v
	}
	head := s[:rt.runeOffset(s, start)]
	pos := strings.LastIndex(head, sub)
	if pos < 0 || (sub == "" && n == 0) {
		return VInt(0)
	}
	return VInt(int64(utf8.RuneCountInString(head[:pos])) + 1)
}

func builtinStrComp(rt *Interp, args []Value, _ lexer.Pos) Value {
	a, b := argStr(args, 0), argStr(args, 1)
	if n, _ := argInt(args, 2); n == 1 {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	switch {
	case a < b:
		return VInt(-1)
	case a > b:
		return VInt(1)
	}
	return VInt(0)
}

func builtinRound(rt *Interp, args []Value, _ lexer.Pos) Value {
	f, ok := arg(args, 0, VEmpty).CoerceFloat()
	if !ok {
		return NewUnknown("Round of a non-numeric value")
	}
	d, _ := argInt(args, 1)
	if d <= 0 {
		return VInt(roundBankers(f))
	}
	p := math.Pow(10, float64(d))
	return VFloat(float64(roundBankers(f*p)) / p)
}

func builtinMath(fn func(float64) float64) builtinFunc {
	return func(rt *Interp, args []Value, _ lexer.Pos) Value {
		f, ok := arg(args, 0, VEmpty).CoerceFloat()
		if !ok {
			return NewUnknown("math function of a non-numeric value")
		}
		return VFloat(fn(f))
	}
}

// Rnd is 0: deterministic, and the first choice in every random pick.
func builtinRnd(rt *Interp, args []Value, _ lexer.Pos) Value { return VFloat(0) }

func builtinRandomize(rt *Interp, args []Value, _ lexer.Pos) Value { return VEmpty }

func builtinTimer(rt *Interp, args []Value, _ lexer.Pos) Value {
	rt.clock++
	return VFloat(34200 + float64(rt.clock))
}

func builtinNow(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VFloat(simEpoch + float64(rt.clock)/86400)
}

func builtinDate(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VFloat(math.Floor(simEpoch))
}

func builtinTime(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VFloat(simEpoch - math.Floor(simEpoch) + float64(rt.clock)/86400)
}

func oleToTime(v Value) (time.Time, bool) {
	f, ok := v.CoerceFloat()
	if !ok {
		if t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(v.CoerceString())); err == nil {
			return t, true
		}
		return time.Time{}, false
	}
	base := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	return base.Add(time.Duration(f * 86400 * float64(time.Second))).Round(time.Second), true
}

func builtinDatePart(part string) builtinFunc {
	return func(rt *Interp, args []Value, _ lexer.Pos) Value {
		t, ok := oleToTime(arg(args, 0, VEmpty))
		if !ok {
			return NewUnknown(part + " of a value that is not a date")
		}
		switch part {
		case "year":
			return VInt(int64(t.Year()))
		case "month":
			return VInt(int64(t.Month()))
		case "day":
			return VInt(int64(t.Day()))
		case "hour":
			return VInt(int64(t.Hour()))
		case "minute":
			return VInt(int64(t.Minute()))
		case "second":
			return VInt(int64(t.Second()))
		}
		return VInt(int64(t.Weekday()) + 1)
	}
}

func builtinCDate(rt *Interp, args []Value, _ lexer.Pos) Value {
	v := arg(args, 0, VEmpty)
	if f, ok := v.CoerceFloat(); ok {
		return VFloat(f)
	}
	t, err := time.Parse("2006-01-02 15:04:05", strings.TrimSpace(v.CoerceString()))
	if err != nil {
		return NewUnknown("CDate of an unsupported date format")
	}
	return VFloat(t.Sub(time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)).Hours() / 24)
}

func builtinFilter(rt *Interp, args []Value, _ lexer.Pos) Value {
	src := arg(args, 0, VEmpty)
	if src.Kind != KindArray {
		return NewUnknown("Filter of a non-array")
	}
	match := argStr(args, 1)
	include := true
	if len(args) > 2 {
		include = args[2].Truthy() || args[2].Kind == KindEmpty
	}
	var out []Value
	for _, e := range src.Arr {
		if strings.Contains(e.CoerceString(), match) == include {
			out = append(out, e)
		}
	}
	return VArray(out)
}

func builtinRGB(rt *Interp, args []Value, _ lexer.Pos) Value {
	r, _ := argInt(args, 0)
	g, _ := argInt(args, 1)
	b, _ := argInt(args, 2)
	return VInt(r&0xFF | (g&0xFF)<<8 | (b&0xFF)<<16)
}

func builtinEscape(rt *Interp, args []Value, _ lexer.Pos) Value {
	var sb strings.Builder
	for _, r := range argStr(args, 0) {
		switch {
		case r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@*_+-./", r)):
			sb.WriteRune(r)
		case r < 256:
			sb.WriteString("%" + strings.ToUpper(hex2(int(r))))
		default:
			sb.WriteString("%u" + strings.ToUpper(hex2(int(r>>8))+hex2(int(r&0xFF))))
		}
	}
	return VString(sb.String())
}

func builtinUnescape(rt *Interp, args []Value, _ lexer.Pos) Value {
	s := argStr(args, 0)
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
				if n, ok := parseHex(s[i+2 : i+6]); ok {
					sb.WriteRune(rune(n))
					i += 5
					continue
				}
			}
			if i+2 < len(s) {
				if n, ok := parseHex(s[i+1 : i+3]); ok {
					sb.WriteRune(rune(n))
					i += 2
					continue
				}
			}
		}
		sb.WriteByte(s[i])
	}
	return VString(sb.String())
}

func hex2(n int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[n>>4&0xF], digits[n&0xF]})
}

func parseHex(s string) (int, bool) {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			n = n*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			n = n*16 + int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n*16 + int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return n, true
}
