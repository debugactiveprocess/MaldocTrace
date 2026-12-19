package jscript

import (
	"math"
	"strconv"
	"strings"
)

// maxJSONDepth bounds the nesting JSON.parse and JSON.stringify follow.
const maxJSONDepth = 200

func (rt *Interp) setupJSON() {
	j := &Object{class: "JSON", proto: rt.objectProto}
	rt.global.setHidden("JSON", j)
	rt.method(j, "parse", 2, func(rt *Interp, this Value, args []Value) Value {
		p := &jsonParser{rt: rt, s: rt.toText(arg(args, 0))}
		p.space()
		v := p.value(0)
		p.space()
		if p.bad || p.i < len(p.s) {
			return rt.throwError("SyntaxError", "Invalid character")
		}
		return v
	})
	rt.method(j, "stringify", 3, func(rt *Interp, this Value, args []Value) Value {
		indent := ""
		switch x := arg(args, 2).(type) {
		case float64:
			indent = strings.Repeat(" ", int(min(max(x, 0), 10)))
		case string:
			indent = x[:min(len(x), 10)]
		}
		var b strings.Builder
		if !rt.jsonWrite(&b, arg(args, 0), indent, "", 0) {
			return Undefined
		}
		rt.checkLen(b.Len())
		rt.charge(b.Len())
		return fromGo(b.String())
	})
}

type jsonParser struct {
	rt  *Interp
	s   string
	i   int
	bad bool
}

func (p *jsonParser) space() {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *jsonParser) value(depth int) Value {
	if p.i >= len(p.s) || depth > maxJSONDepth {
		p.bad = true
		return Undefined
	}
	p.rt.tick()
	switch c := p.s[p.i]; {
	case c == '{':
		p.i++
		o := p.rt.newObject()
		for {
			p.space()
			if p.i < len(p.s) && p.s[p.i] == '}' && len(o.keys) == 0 {
				p.i++
				return o
			}
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				p.bad = true
				return o
			}
			k := p.str()
			p.space()
			if p.bad || p.i >= len(p.s) || p.s[p.i] != ':' {
				p.bad = true
				return o
			}
			p.i++
			p.space()
			p.rt.put(o, propKey(k), p.value(depth+1))
			p.space()
			if p.bad || p.i >= len(p.s) {
				p.bad = true
				return o
			}
			if p.s[p.i] == '}' {
				p.i++
				return o
			}
			if p.s[p.i] != ',' {
				p.bad = true
				return o
			}
			p.i++
		}
	case c == '[':
		p.i++
		var elems []Value
		for {
			p.space()
			if p.i < len(p.s) && p.s[p.i] == ']' && len(elems) == 0 {
				p.i++
				break
			}
			elems = append(elems, p.value(depth+1))
			p.space()
			if p.bad || p.i >= len(p.s) || len(elems) > maxArrayLen {
				p.bad = true
				break
			}
			if p.s[p.i] == ']' {
				p.i++
				break
			}
			if p.s[p.i] != ',' {
				p.bad = true
				break
			}
			p.i++
		}
		p.rt.charge(16 * len(elems))
		return p.rt.newArray(elems)
	case c == '"':
		return p.str()
	case c == '-' || c >= '0' && c <= '9':
		n := decimalPrefix(p.s[p.i:])
		if n == 0 {
			p.bad = true
			return Undefined
		}
		f, _ := strconv.ParseFloat(p.s[p.i:p.i+n], 64)
		p.i += n
		return f
	}
	for lit, v := range map[string]Value{"true": true, "false": false, "null": Null} {
		if strings.HasPrefix(p.s[p.i:], lit) {
			p.i += len(lit)
			return v
		}
	}
	p.bad = true
	return Undefined
}

func (p *jsonParser) str() Value {
	p.i++ // opening quote
	var u []uint16
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			if u == nil && isASCII(p.s[start:p.i]) {
				p.i++
				return p.s[start : p.i-1]
			}
			p.i++
			return fromUnits(u)
		case c == '\\':
			if u == nil {
				u = strUnits(fromGo(p.s[start:p.i]))
			}
			var n int
			u, n = readEscape(p.s, p.i+1, u)
			p.i += 1 + n
			continue
		}
		if u != nil || c >= 0x80 {
			if u == nil {
				u = strUnits(fromGo(p.s[start:p.i]))
			}
			j := p.i + 1
			for j < len(p.s) && p.s[j] >= 0x80 && p.s[j] < 0xC0 {
				j++
			}
			u = append(u, strUnits(fromGo(p.s[p.i:j]))...)
			p.i = j
			continue
		}
		p.i++
	}
	p.bad = true
	return ""
}

func jsonQuote(b *strings.Builder, v Value) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for i, n := 0, strLen(v); i < n; i++ {
		c := strUnit(v, i)
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(byte(c))
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0xD800 && c <= 0xDFFF:
			b.WriteString(`\u`)
			for s := 12; s >= 0; s -= 4 {
				b.WriteByte(hex[c>>uint(s)&15])
			}
		default:
			b.WriteRune(rune(c))
		}
	}
	b.WriteByte('"')
}

// jsonWrite serialises v; it returns false for values JSON leaves out.
func (rt *Interp) jsonWrite(b *strings.Builder, v Value, indent, cur string, depth int) bool {
	rt.tick()
	if b.Len() > maxStringLen {
		rt.checkLen(b.Len())
	}
	if o, ok := v.(*Object); ok && o.com == nil {
		if f, isFn := o.get("toJSON").(*Object); isFn && f.fn != nil {
			v = rt.callFunction(f, o, nil)
		} else if o.prim != nil && o.class != "Date" {
			v = o.prim
		}
	}
	switch x := v.(type) {
	case nullType:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			b.WriteString("null")
		} else {
			b.WriteString(numToString(x))
		}
	case string, *wstr:
		jsonQuote(b, x)
	case *Object:
		if x.fn != nil || x.com != nil || x.rtv != nil {
			return false
		}
		if depth > maxJSONDepth {
			rt.throwError("TypeError", "Circular reference in value argument not supported")
		}
		next := cur + indent
		sep, open, close := ",", "", ""
		if indent != "" {
			sep, open, close = ",\n"+next, "\n"+next, "\n"+cur
		}
		if x.isArr {
			b.WriteByte('[')
			for i, e := range x.arr {
				if i > 0 {
					b.WriteString(sep)
				} else {
					b.WriteString(open)
				}
				if e == nil || !rt.jsonWrite(b, e, indent, next, depth+1) {
					b.WriteString("null")
				}
			}
			if len(x.arr) > 0 {
				b.WriteString(close)
			}
			b.WriteByte(']')
			return true
		}
		b.WriteByte('{')
		n := 0
		for _, k := range x.ownKeys() {
			mark := b.Len()
			if n > 0 {
				b.WriteString(sep)
			} else {
				b.WriteString(open)
			}
			jsonQuote(b, keyValue(k))
			b.WriteByte(':')
			if indent != "" {
				b.WriteByte(' ')
			}
			if !rt.jsonWrite(b, rt.objGet(x, k), indent, next, depth+1) {
				s := b.String()[:mark]
				b.Reset()
				b.WriteString(s)
				continue
			}
			n++
		}
		if n > 0 {
			b.WriteString(close)
		}
		b.WriteByte('}')
	default:
		return false
	}
	return true
}
