package jscript

import (
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// JScript strings are sequences of UTF-16 code units, and loaders keep
// binary data in them (one byte per character). A string whose units are
// all below 256 is held as a Go string with one byte per unit, which keeps
// charCodeAt, length and concatenation cheap; any other string is a *wstr.
// A *wstr always has at least one unit above 255, so the two forms never
// represent the same string.
type wstr struct{ u []uint16 }

// wideKeyPrefix marks property keys made from wide strings.
const wideKeyPrefix = "\x00\x01w"

func isString(v Value) bool {
	switch v.(type) {
	case string, *wstr:
		return true
	}
	return false
}

// fromUnits builds a string value from UTF-16 code units.
func fromUnits(u []uint16) Value {
	for _, c := range u {
		if c > 0xFF {
			return &wstr{u: u}
		}
	}
	b := make([]byte, len(u))
	for i, c := range u {
		b[i] = byte(c)
	}
	return string(b)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// fromGo converts UTF-8 text (source code, host values) to a string value.
func fromGo(s string) Value {
	if isASCII(s) {
		return s
	}
	u := make([]uint16, 0, len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			u = append(u, uint16(s[i]))
		} else {
			u = appendRune(u, r)
		}
		i += size
	}
	return fromUnits(u)
}

// toGo converts a string value to UTF-8 text.
func toGo(v Value) string {
	switch s := v.(type) {
	case string:
		if isASCII(s) {
			return s
		}
		var b strings.Builder
		b.Grow(len(s) + len(s)/2)
		for i := 0; i < len(s); i++ {
			b.WriteRune(rune(s[i]))
		}
		return b.String()
	case *wstr:
		return string(utf16.Decode(s.u))
	}
	return ""
}

func strLen(v Value) int {
	switch s := v.(type) {
	case string:
		return len(s)
	case *wstr:
		return len(s.u)
	}
	return 0
}

func strUnit(v Value, i int) uint16 {
	switch s := v.(type) {
	case string:
		return uint16(s[i])
	case *wstr:
		return s.u[i]
	}
	return 0
}

func strUnits(v Value) []uint16 {
	switch s := v.(type) {
	case string:
		u := make([]uint16, len(s))
		for i := 0; i < len(s); i++ {
			u[i] = uint16(s[i])
		}
		return u
	case *wstr:
		return s.u
	}
	return nil
}

// strSub returns the units [i, j) of a string value.
func strSub(v Value, i, j int) Value {
	switch s := v.(type) {
	case string:
		return s[i:j]
	case *wstr:
		return fromUnits(s.u[i:j:j])
	}
	return ""
}

func strJoin2(a, b Value) Value {
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return as + bs
	}
	au, bu := strUnits(a), strUnits(b)
	u := make([]uint16, 0, len(au)+len(bu))
	return &wstr{u: append(append(u, au...), bu...)}
}

func strEqual(a, b Value) bool {
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case *wstr:
		y, ok := b.(*wstr)
		if !ok || len(x.u) != len(y.u) {
			return false
		}
		for i := range x.u {
			if x.u[i] != y.u[i] {
				return false
			}
		}
		return true
	}
	return false
}

// strCompare orders two strings by code units.
func strCompare(a, b Value) int {
	if x, ok := a.(string); ok {
		if y, ok := b.(string); ok {
			return strings.Compare(x, y)
		}
	}
	x, y := strUnits(a), strUnits(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	return len(x) - len(y)
}

// strIndex finds needle in s from unit offset from, or -1.
func strIndex(s, needle Value, from int) int {
	n := strLen(s)
	if from < 0 {
		from = 0
	}
	if from > n {
		return -1
	}
	if x, ok := s.(string); ok {
		y, ok := needle.(string)
		if !ok {
			return -1
		}
		if i := strings.Index(x[from:], y); i >= 0 {
			return i + from
		}
		return -1
	}
	x, y := strUnits(s), strUnits(needle)
	for i := from; i+len(y) <= len(x); i++ {
		if unitsEqual(x[i:i+len(y)], y) {
			return i
		}
	}
	return -1
}

// strLastIndex finds the last occurrence starting at or before from.
func strLastIndex(s, needle Value, from int) int {
	x, y := strUnits(s), strUnits(needle)
	if from > len(x)-len(y) {
		from = len(x) - len(y)
	}
	for i := from; i >= 0; i-- {
		if unitsEqual(x[i:i+len(y)], y) {
			return i
		}
	}
	return -1
}

func unitsEqual(a, b []uint16) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// propKey returns the property name a string value stands for.
func propKey(v Value) string {
	switch s := v.(type) {
	case string:
		return s
	case *wstr:
		return wideKeyPrefix + toGo(s)
	}
	return ""
}

// keyValue is the inverse of propKey.
func keyValue(k string) Value {
	if strings.HasPrefix(k, wideKeyPrefix) {
		return fromGo(k[len(wideKeyPrefix):])
	}
	return k
}

// keyText renders a property name as UTF-8 for host calls and messages.
func keyText(k string) string { return toGo(keyValue(k)) }

func isJSSpace(c uint16) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\v', '\f', 0xA0, 0xFEFF, 0x2028, 0x2029, 0x1680, 0x3000:
		return true
	}
	return c >= 0x2000 && c <= 0x200A
}

func strTrim(v Value, left, right bool) Value {
	i, j := 0, strLen(v)
	for left && i < j && isJSSpace(strUnit(v, i)) {
		i++
	}
	for right && j > i && isJSSpace(strUnit(v, j-1)) {
		j--
	}
	return strSub(v, i, j)
}

// utf8Offsets converts a string value to UTF-8 and returns, for every byte
// offset where a rune starts (and the end), the matching unit offset. It is
// used to run Go regular expressions over a string.
func utf8Offsets(v Value) (string, []int) {
	if s, ok := v.(string); ok && isASCII(s) {
		return s, nil
	}
	u := strUnits(v)
	var b strings.Builder
	offs := make([]int, 0, len(u)+1)
	for i := 0; i < len(u); i++ {
		r := rune(u[i])
		n := 1
		if utf16.IsSurrogate(r) && i+1 < len(u) {
			if d := utf16.DecodeRune(r, rune(u[i+1])); d != utf8.RuneError {
				r, n = d, 2
			}
		}
		if utf16.IsSurrogate(r) {
			r = utf8.RuneError
		}
		start := b.Len()
		b.WriteRune(r)
		for k := start; k < b.Len(); k++ {
			offs = append(offs, i)
		}
		i += n - 1
	}
	offs = append(offs, len(u))
	return b.String(), offs
}
