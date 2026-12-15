package jscript

import "unsafe"

// appendString returns a+b. The result lives in a buffer with spare
// capacity, remembered by its address: when the same string is extended
// again (s += x in a loop) the new piece is appended in place. Strings are
// immutable, so earlier values that share the buffer stay valid: they only
// see their own prefix.
func (rt *Interp) appendString(a, b string) string {
	n := len(a) + len(b)
	p := unsafe.StringData(a)
	if buf, ok := rt.concatBufs[p]; ok && len(buf) == len(a) && cap(buf)-len(buf) >= len(b) {
		buf = append(buf, b...)
		rt.concatBufs[p] = buf
		return unsafe.String(p, len(buf))
	}
	buf := make([]byte, n, 2*n)
	rt.charge(2 * n)
	copy(buf, a)
	copy(buf[len(a):], b)
	if rt.concatBufs == nil || len(rt.concatBufs) >= 16 {
		rt.concatBufs = map[*byte][]byte{}
	}
	q := &buf[0]
	rt.concatBufs[q] = buf
	return unsafe.String(q, n)
}
