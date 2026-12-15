package jscript

import (
	"math"
	"strconv"
	"strings"
)

// numToString formats a number as JScript's ToString does.
func numToString(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	if f == math.Trunc(f) && math.Abs(f) < 1e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	neg := ""
	if f < 0 {
		neg, f = "-", -f
	}
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	k, n := len(digits), exp+1
	switch {
	case k <= n && n <= 21:
		return neg + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return neg + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return neg + "0." + strings.Repeat("0", -n) + digits
	}
	sign := "+"
	if n-1 < 0 {
		sign = "-"
	}
	out := digits[:1]
	if k > 1 {
		out += "." + digits[1:]
	}
	return neg + out + "e" + sign + strconv.Itoa(int(math.Abs(float64(n-1))))
}

// numToRadix formats a number in the given radix (Number.prototype.toString).
func numToRadix(f float64, radix int) string {
	if radix == 10 || math.IsNaN(f) || math.IsInf(f, 0) {
		return numToString(f)
	}
	neg := f < 0
	if neg {
		f = -f
	}
	ip := math.Floor(f)
	frac := f - ip
	var s string
	if ip < 1<<63 {
		s = strconv.FormatUint(uint64(ip), radix)
	} else {
		var b []byte
		for ip >= 1 && len(b) < 1100 {
			d := int(math.Mod(ip, float64(radix)))
			b = append(b, "0123456789abcdefghijklmnopqrstuvwxyz"[d])
			ip = math.Floor(ip / float64(radix))
		}
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		s = string(b)
	}
	if frac > 0 {
		s += "."
		for i := 0; i < 52 && frac > 0; i++ {
			frac *= float64(radix)
			d := int(frac)
			s += string("0123456789abcdefghijklmnopqrstuvwxyz"[d])
			frac -= float64(d)
		}
	}
	if neg {
		s = "-" + s
	}
	return s
}

// decimalPrefix returns the length of the longest prefix of s that is a
// decimal literal ([+-] digits [. digits] [e [+-] digits]).
func decimalPrefix(s string) int {
	i := 0
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	digits := i - start
	if i < len(s) && s[i] == '.' {
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		digits += j - i - 1
		if digits > 0 {
			i = j
		}
	}
	if digits == 0 {
		return 0
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && s[j] >= '0' && s[j] <= '9' {
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			i = j
		}
	}
	return i
}

// strToNum implements ToNumber for strings.
func strToNum(v Value) float64 {
	t := strTrim(v, true, true)
	s, ok := t.(string)
	if !ok {
		return math.NaN()
	}
	if s == "" {
		return 0
	}
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		for i := 2; i < len(s); i++ {
			c := s[i] | 0x20
			if !(s[i] >= '0' && s[i] <= '9' || c >= 'a' && c <= 'f') {
				return math.NaN()
			}
		}
		return parseBigRadix(s[2:], 16)
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if decimalPrefix(s) != len(s) {
		return math.NaN()
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) {
		return math.NaN()
	}
	return f
}

// parseFloatPrefix implements the global parseFloat.
func parseFloatPrefix(v Value) float64 {
	s, ok := strTrim(v, true, false).(string)
	if !ok {
		return math.NaN()
	}
	for _, p := range []string{"Infinity", "+Infinity"} {
		if strings.HasPrefix(s, p) {
			return math.Inf(1)
		}
	}
	if strings.HasPrefix(s, "-Infinity") {
		return math.Inf(-1)
	}
	n := decimalPrefix(s)
	if n == 0 {
		return math.NaN()
	}
	f, _ := strconv.ParseFloat(s[:n], 64)
	return f
}

// parseIntPrefix implements the global parseInt.
func parseIntPrefix(v Value, radix int) float64 {
	s, ok := strTrim(v, true, false).(string)
	if !ok {
		s = ""
	}
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg = s[0] == '-'
		s = s[1:]
	}
	hex := len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')
	switch {
	case radix == 0 && hex:
		radix, s = 16, s[2:]
	case radix == 0:
		radix = 10
	case radix == 16 && hex:
		s = s[2:]
	case radix < 2 || radix > 36:
		return math.NaN()
	}
	f, n := 0.0, 0
	for ; n < len(s); n++ {
		c := s[n]
		d := 99
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c|0x20 >= 'a' && c|0x20 <= 'z':
			d = int(c|0x20-'a') + 10
		}
		if d >= radix {
			break
		}
		f = f*float64(radix) + float64(d)
	}
	if n == 0 {
		return math.NaN()
	}
	if neg {
		f = -f
	}
	return f
}

func toInt32f(f float64) int32 { return int32(toUint32f(f)) }

func toUint32f(f float64) uint32 {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	if f >= 0 && f < 4294967296 {
		return uint32(f)
	}
	m := math.Mod(math.Trunc(f), 4294967296)
	if m < 0 {
		m += 4294967296
	}
	return uint32(m)
}

// toInteger truncates towards zero; NaN is 0.
func toInteger(f float64) float64 {
	if math.IsNaN(f) {
		return 0
	}
	return math.Trunc(f)
}

// clampIndex converts a relative index (negative counts from the end) to
// an offset in [0, n].
func clampIndex(f float64, n int) int {
	f = toInteger(f)
	if f < 0 {
		f += float64(n)
		if f < 0 {
			return 0
		}
	}
	if f > float64(n) {
		return n
	}
	return int(f)
}

// isArrayIndex reports a canonical array index ("0", "17", not "01").
func isArrayIndex(s string) bool {
	_, ok := arrayIndex(s)
	return ok
}

func arrayIndex(s string) (int, bool) {
	if s == "" || len(s) > 10 || s[0] == '0' && len(s) > 1 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	if n >= 1<<32-1 {
		return 0, false
	}
	return n, true
}
