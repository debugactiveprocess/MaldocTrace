package jscript

import (
	"math"
	"strconv"
	"strings"
)

func (rt *Interp) thisNum(this Value) float64 {
	switch x := this.(type) {
	case float64:
		return x
	case *Object:
		if f, ok := x.prim.(float64); ok {
			return f
		}
	}
	return rt.toNum(this)
}

func (rt *Interp) setupNumber() {
	p := rt.numberProto
	c := rt.ctor("Number", 1, p, func(rt *Interp, this Value, args []Value) Value {
		if len(args) == 0 {
			return 0.0
		}
		return rt.toNum(args[0])
	}, func(rt *Interp, args []Value) Value {
		f := 0.0
		if len(args) > 0 {
			f = rt.toNum(args[0])
		}
		return &Object{class: "Number", proto: rt.numberProto, prim: f}
	})
	c.setHidden("MAX_VALUE", math.MaxFloat64)
	c.setHidden("MIN_VALUE", 5e-324)
	c.setHidden("NaN", math.NaN())
	c.setHidden("POSITIVE_INFINITY", math.Inf(1))
	c.setHidden("NEGATIVE_INFINITY", math.Inf(-1))
	c.setHidden("MAX_SAFE_INTEGER", 9007199254740991.0)
	rt.method(c, "isInteger", 1, func(rt *Interp, this Value, args []Value) Value {
		f, ok := arg(args, 0).(float64)
		return ok && f == math.Trunc(f) && !math.IsInf(f, 0)
	})
	rt.method(c, "isNaN", 1, func(rt *Interp, this Value, args []Value) Value {
		f, ok := arg(args, 0).(float64)
		return ok && math.IsNaN(f)
	})
	c.setHidden("parseInt", rt.global.get("parseInt"))
	c.setHidden("parseFloat", rt.global.get("parseFloat"))
	rt.method(p, "toString", 1, func(rt *Interp, this Value, args []Value) Value {
		f := rt.thisNum(this)
		radix := 10
		if len(args) > 0 && !isUndefined(args[0]) {
			radix = int(toInteger(rt.toNum(args[0])))
			if radix < 2 || radix > 36 {
				return rt.throwError("RangeError", "Invalid procedure call or argument")
			}
		}
		return numToRadix(f, radix)
	})
	rt.method(p, "toLocaleString", 0, func(rt *Interp, this Value, args []Value) Value { return numToString(rt.thisNum(this)) })
	rt.method(p, "valueOf", 0, func(rt *Interp, this Value, args []Value) Value { return rt.thisNum(this) })
	rt.method(p, "toFixed", 1, func(rt *Interp, this Value, args []Value) Value {
		f := rt.thisNum(this)
		d := int(toInteger(rt.toNum(arg(args, 0))))
		if d < 0 || d > 100 {
			return rt.throwError("RangeError", "The number of fractional digits is out of range")
		}
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) >= 1e21 {
			return numToString(f)
		}
		return strconv.FormatFloat(f, 'f', d, 64)
	})
	rt.method(p, "toPrecision", 1, func(rt *Interp, this Value, args []Value) Value {
		f := rt.thisNum(this)
		if len(args) == 0 || isUndefined(args[0]) || math.IsNaN(f) || math.IsInf(f, 0) {
			return numToString(f)
		}
		d := int(toInteger(rt.toNum(args[0])))
		if d < 1 || d > 100 {
			return rt.throwError("RangeError", "The precision is out of range")
		}
		s := strconv.FormatFloat(f, 'g', d, 64)
		if strings.Contains(s, "e") {
			s = strings.Replace(strings.Replace(s, "e+0", "e+", 1), "e-0", "e-", 1)
		} else if n := len(strings.TrimLeft(strings.Replace(s, ".", "", 1), "-0")); n < d && f != 0 {
			if !strings.Contains(s, ".") {
				s += "."
			}
			s += strings.Repeat("0", d-n)
		}
		return s
	})
	rt.method(p, "toExponential", 1, func(rt *Interp, this Value, args []Value) Value {
		f := rt.thisNum(this)
		d := -1
		if len(args) > 0 && !isUndefined(args[0]) {
			d = int(min(max(toInteger(rt.toNum(args[0])), 0), 100))
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return numToString(f)
		}
		s := strconv.FormatFloat(f, 'e', d, 64)
		return strings.Replace(strings.Replace(s, "e+0", "e+", 1), "e-0", "e-", 1)
	})
}

// random returns a deterministic pseudo-random number in [0, 1), so that
// two analyses of the same script give the same report.
func (rt *Interp) random() float64 {
	rt.rnd ^= rt.rnd << 13
	rt.rnd ^= rt.rnd >> 7
	rt.rnd ^= rt.rnd << 17
	return float64(rt.rnd>>11) / (1 << 53)
}

func (rt *Interp) setupMath() {
	m := &Object{class: "Math", proto: rt.objectProto}
	rt.global.setHidden("Math", m)
	for k, v := range map[string]float64{"PI": math.Pi, "E": math.E, "LN2": math.Ln2, "LN10": math.Ln10,
		"LOG2E": math.Log2E, "LOG10E": math.Log10E, "SQRT2": math.Sqrt2, "SQRT1_2": math.Sqrt2 / 2} {
		m.setHidden(k, v)
	}
	for name, fn := range map[string]func(float64) float64{
		"abs": math.Abs, "acos": math.Acos, "asin": math.Asin, "atan": math.Atan, "ceil": math.Ceil,
		"cos": math.Cos, "exp": math.Exp, "floor": math.Floor, "log": math.Log, "sin": math.Sin,
		"sqrt": math.Sqrt, "tan": math.Tan, "trunc": math.Trunc, "log2": math.Log2, "log10": math.Log10,
		"round": func(f float64) float64 { return math.Floor(f + 0.5) },
		"sign": func(f float64) float64 {
			switch {
			case f > 0:
				return 1
			case f < 0:
				return -1
			}
			return f
		},
	} {
		fn := fn
		rt.method(m, name, 1, func(rt *Interp, this Value, args []Value) Value { return fn(rt.toNum(arg(args, 0))) })
	}
	rt.method(m, "atan2", 2, func(rt *Interp, this Value, args []Value) Value {
		return math.Atan2(rt.toNum(arg(args, 0)), rt.toNum(arg(args, 1)))
	})
	rt.method(m, "pow", 2, func(rt *Interp, this Value, args []Value) Value {
		return math.Pow(rt.toNum(arg(args, 0)), rt.toNum(arg(args, 1)))
	})
	rt.method(m, "random", 0, func(rt *Interp, this Value, args []Value) Value { return rt.random() })
	minmax := func(sign float64) nativeFn {
		return func(rt *Interp, this Value, args []Value) Value {
			r := math.Inf(int(-sign))
			for _, a := range args {
				f := rt.toNum(a)
				if math.IsNaN(f) {
					return f
				}
				if sign > 0 && f > r || sign < 0 && f < r {
					r = f
				}
			}
			return r
		}
	}
	rt.method(m, "max", 2, minmax(1))
	rt.method(m, "min", 2, minmax(-1))
}
