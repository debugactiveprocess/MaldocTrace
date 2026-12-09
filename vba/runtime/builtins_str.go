package runtime

import (
	"strconv"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/debugactiveprocess/MaldocTrace/vba/lexer"
)

func builtinMid(rt *Interp, args []Value, _ lexer.Pos) Value {
	s := argStr(args, 0)
	start, _ := argInt(args, 1)
	ln := int64(-1)
	if v, ok := argInt(args, 2); ok {
		ln = v
	}
	if start < 1 {
		start = 1
	}
	start--
	n := rt.runeLen(s)
	if start >= n {
		return VString("")
	}
	end := n
	if ln >= 0 && start+ln < end {
		end = start + ln
	}
	return VString(rt.runeSlice(s, start, end))
}

func builtinLeft(rt *Interp, args []Value, _ lexer.Pos) Value {
	s := argStr(args, 0)
	n, _ := argInt(args, 1)
	if n < 0 {
		return VString("")
	}
	return VString(rt.runeSlice(s, 0, min(n, rt.runeLen(s))))
}

func builtinRight(rt *Interp, args []Value, _ lexer.Pos) Value {
	s := argStr(args, 0)
	n, _ := argInt(args, 1)
	if n < 0 {
		return VString("")
	}
	total := rt.runeLen(s)
	if total < n {
		n = total
	}
	return VString(rt.runeSlice(s, total-n, total))
}

func builtinLen(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VInt(rt.runeLen(argStr(args, 0)))
}

// builtinLenB is LenB. For a Byte array (an HTTP ResponseBody, a stream's
// Read) it is the number of bytes. Strings keep the character count Len
// gives: the string builtins work on characters, not UTF-16 bytes, so
// loops bounded by LenB stay consistent with MidB/AscB.
func builtinLenB(rt *Interp, args []Value, pos lexer.Pos) Value {
	if len(args) > 0 && args[0].Kind == KindArray {
		return VInt(int64(len(args[0].Arr)))
	}
	return builtinLen(rt, args, pos)
}

// Decoding loops call Mid, Len and InStr once per character of the same large
// string. Converting it to []rune on every call made them quadratic in time and
// in garbage, so character positions are computed in place, with an O(1) path
// for ASCII text: whether a string is ASCII is remembered for the last large
// string checked (strings are immutable, so its data pointer and length
// identify it).
func (rt *Interp) isASCII(s string) bool {
	if len(s) < 256 {
		return asciiOnly(s)
	}
	p := unsafe.StringData(s)
	if rt.asciiPtr == p && rt.asciiLen == len(s) {
		return rt.asciiOK
	}
	ok := asciiOnly(s)
	rt.asciiPtr, rt.asciiLen, rt.asciiOK = p, len(s), ok
	return ok
}

func asciiOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// runeLen is len([]rune(s)).
func (rt *Interp) runeLen(s string) int64 {
	if rt.isASCII(s) {
		return int64(len(s))
	}
	return int64(utf8.RuneCountInString(s))
}

// runeOffset is the byte offset of the character at index i (0-based) of s,
// or len(s) past the end.
func (rt *Interp) runeOffset(s string, i int64) int {
	if rt.isASCII(s) {
		return int(min(i, int64(len(s))))
	}
	n := int64(0)
	for off := range s {
		if n == i {
			return off
		}
		n++
	}
	return len(s)
}

// runeSlice is string([]rune(s)[start:end]) for 0 <= start <= end <= runeLen(s).
func (rt *Interp) runeSlice(s string, start, end int64) string {
	if rt.isASCII(s) {
		return s[start:end]
	}
	sub := s[rt.runeOffset(s, start):rt.runeOffset(s, end)]
	if !utf8.ValidString(sub) {
		sub = string([]rune(sub)) // invalid bytes become U+FFFD, as []rune does
	}
	return sub
}

func builtinTrim(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VString(strings.TrimSpace(argStr(args, 0)))
}
func builtinLTrim(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VString(strings.TrimLeft(argStr(args, 0), " \t\r\n"))
}
func builtinRTrim(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VString(strings.TrimRight(argStr(args, 0), " \t\r\n"))
}
func builtinLCase(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VString(strings.ToLower(argStr(args, 0)))
}
func builtinUCase(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VString(strings.ToUpper(argStr(args, 0)))
}

func builtinInStr(rt *Interp, args []Value, _ lexer.Pos) Value {
	start := int64(1)
	idx := 0
	if len(args) >= 3 {
		if v, ok := args[0].CoerceInt(); ok && args[0].Kind != KindString {
			start = v
			idx = 1
		}
	}
	s := argStr(args, idx)
	sub := argStr(args, idx+1)
	if start < 1 {
		start = 1
	}
	if start > rt.runeLen(s) {
		return VInt(0)
	}
	tail := s[rt.runeOffset(s, start-1):]
	pos := strings.Index(tail, sub)
	if pos < 0 {
		return VInt(0)
	}
	// A character position, not a byte offset.
	return VInt(start + rt.runeLen(tail[:pos]))
}

func builtinCStr(rt *Interp, args []Value, _ lexer.Pos) Value {
	if len(args) == 0 {
		return VString("")
	}
	return VString(args[0].CoerceString())
}

func builtinCInt(rt *Interp, args []Value, _ lexer.Pos) Value {
	n, ok := args[0].CoerceInt()
	if !ok {
		return VError(13)
	}
	return VInt(n)
}
func builtinCLng(rt *Interp, args []Value, _ lexer.Pos) Value {
	n, ok := args[0].CoerceInt()
	if !ok {
		return VError(13)
	}
	return VInt(n)
}
func builtinCByte(rt *Interp, args []Value, _ lexer.Pos) Value {
	n, ok := args[0].CoerceInt()
	if !ok {
		return VError(13)
	}
	if n < 0 {
		n += 256
	}
	return VInt(n & 0xFF)
}
func builtinCDbl(rt *Interp, args []Value, _ lexer.Pos) Value {
	f, ok := args[0].CoerceFloat()
	if !ok {
		return VError(13)
	}
	return VFloat(f)
}
func builtinCBool(rt *Interp, args []Value, _ lexer.Pos) Value {
	return VBool(args[0].Truthy())
}

func builtinVal(rt *Interp, args []Value, _ lexer.Pos) Value {
	s := strings.TrimSpace(argStr(args, 0))
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	j := i
	if j < len(s) && (s[j] == '+' || s[j] == '-' || s[j] == '.') {
		j++
	}
	for j < len(s) && isDigitByte(s[j]) {
		j++
	}
	if j < len(s) && s[j] == '.' {
		j++
		for j < len(s) && isDigitByte(s[j]) {
			j++
		}
	}
	num := s[i:j]
	if num == "" || num == "+" || num == "-" || num == "." {
		return VInt(0)
	}
	if n, err := strconv.ParseFloat(num, 64); err == nil {
		return VFloat(n)
	}
	return VInt(0)
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }
