package pdf

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
)

// MaxStream bounds the decoded size of one stream.
const MaxStream = 32 << 20

var errUnsupported = errors.New("unsupported filter")

// filters returns the filter names and their parameters for a stream.
func filters(d Dict) ([]string, []Dict) {
	var names []string
	var parms []Dict
	switch f := d["Filter"].(type) {
	case Name:
		names = []string{string(f)}
	case Array:
		for _, x := range f {
			if n, ok := x.(Name); ok {
				names = append(names, string(n))
			}
		}
	}
	switch p := d["DecodeParms"].(type) {
	case Dict:
		parms = []Dict{p}
	case Array:
		for _, x := range p {
			dp, _ := x.(Dict)
			parms = append(parms, dp)
		}
	}
	for len(parms) < len(names) {
		parms = append(parms, nil)
	}
	return names, parms
}

// Decode applies the stream's filters. Image filters (DCT, JPX, JBIG2,
// CCITT) end decoding: the data is returned as is, with an error naming
// the filter. Corrupt compressed data returns what was decoded before the
// error.
func Decode(raw []byte, d Dict) ([]byte, error) {
	names, parms := filters(d)
	data := raw
	for i, f := range names {
		var err error
		switch f {
		case "FlateDecode", "Fl":
			data, err = inflate(data)
		case "ASCIIHexDecode", "AHx":
			data = asciiHex(data)
		case "ASCII85Decode", "A85":
			data, err = ascii85(data)
		case "LZWDecode", "LZW":
			early := 1
			if parms[i] != nil {
				if v, ok := parms[i]["EarlyChange"].(int64); ok {
					early = int(v)
				}
			}
			data, err = lzw(data, early)
		case "RunLengthDecode", "RL":
			data = runLength(data)
		case "Crypt":
			// Identity crypt filter: already handled by decryption.
		default:
			return data, fmt.Errorf("%w %s", errUnsupported, f)
		}
		if err != nil && len(data) == 0 {
			return data, fmt.Errorf("%s: %w", f, err)
		}
		if (f == "FlateDecode" || f == "Fl" || f == "LZWDecode" || f == "LZW") && parms[i] != nil {
			data = predict(data, parms[i])
		}
	}
	return data, nil
}

func inflate(b []byte) ([]byte, error) {
	read := func(r io.Reader) ([]byte, error) {
		return io.ReadAll(io.LimitReader(r, MaxStream))
	}
	if zr, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
		out, err := read(zr)
		if len(out) > 0 || err == nil {
			return out, nil
		}
	}
	// Raw deflate (a missing or broken zlib header).
	for _, skip := range []int{0, 2} {
		if skip > len(b) {
			break
		}
		out, _ := read(flate.NewReader(bytes.NewReader(b[skip:])))
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, errors.New("invalid deflate data")
}

func asciiHex(b []byte) []byte {
	out := make([]byte, 0, len(b)/2)
	hi, have := byte(0), false
	for _, c := range b {
		if c == '>' {
			break
		}
		v, ok := hexDigit(c)
		if !ok {
			continue
		}
		if have {
			out = append(out, hi<<4|v)
			have = false
		} else {
			hi, have = v, true
		}
	}
	if have {
		out = append(out, hi<<4)
	}
	return out
}

func ascii85(b []byte) ([]byte, error) {
	b = bytes.TrimSpace(b)
	b = bytes.TrimPrefix(b, []byte("<~"))
	if i := bytes.Index(b, []byte("~>")); i >= 0 {
		b = b[:i]
	}
	var out []byte
	var group [5]byte
	n := 0
	for _, c := range b {
		switch {
		case isSpace(c):
			continue
		case c == 'z' && n == 0:
			out = append(out, 0, 0, 0, 0)
			continue
		case c < '!' || c > 'u':
			return out, errors.New("invalid ASCII85 character")
		}
		group[n] = c - '!'
		n++
		if n == 5 {
			v := uint32(0)
			for _, g := range group {
				v = v*85 + uint32(g)
			}
			out = append(out, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
			n = 0
		}
		if len(out) > MaxStream {
			return out, errors.New("stream too large")
		}
	}
	if n > 1 {
		for i := n; i < 5; i++ {
			group[i] = 84
		}
		v := uint32(0)
		for _, g := range group {
			v = v*85 + uint32(g)
		}
		tail := []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		out = append(out, tail[:n-1]...)
	}
	return out, nil
}

// lzw decodes PDF LZW data (MSB-first codes, 9 to 12 bits, clear 256,
// end 257), with the EarlyChange convention.
func lzw(b []byte, early int) ([]byte, error) {
	var out []byte
	dict := make([][]byte, 258, 4096)
	reset := func() {
		dict = dict[:258]
		for i := 0; i < 256; i++ {
			dict[i] = []byte{byte(i)}
		}
	}
	reset()
	width := 9
	var bitBuf uint32
	bits := 0
	var prev []byte
	for i := 0; ; {
		for bits < width && i < len(b) {
			bitBuf = bitBuf<<8 | uint32(b[i])
			bits += 8
			i++
		}
		if bits < width {
			return out, nil
		}
		code := int(bitBuf>>(bits-width)) & (1<<width - 1)
		bits -= width
		switch {
		case code == 256:
			reset()
			width = 9
			prev = nil
			continue
		case code == 257:
			return out, nil
		}
		var entry []byte
		switch {
		case code < len(dict):
			entry = dict[code]
		case code == len(dict) && prev != nil:
			entry = append(append([]byte{}, prev...), prev[0])
		default:
			return out, errors.New("invalid LZW code")
		}
		out = append(out, entry...)
		if len(out) > MaxStream {
			return out, errors.New("stream too large")
		}
		if prev != nil && len(dict) < 4096 {
			dict = append(dict, append(append([]byte{}, prev...), entry[0]))
		}
		prev = entry
		if n := len(dict) + early; n >= 1<<width && width < 12 {
			width++
		}
	}
}

func runLength(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		switch {
		case n == 128:
			return out
		case n < 128:
			end := min(i+n+1, len(b))
			out = append(out, b[i:end]...)
			i = end
		default:
			if i < len(b) {
				out = append(out, bytes.Repeat([]byte{b[i]}, 257-n)...)
				i++
			}
		}
		if len(out) > MaxStream {
			return out
		}
	}
	return out
}

// predict reverses a PNG (Predictor >= 10) or TIFF (2) predictor.
func predict(b []byte, parms Dict) []byte {
	pred, _ := parms["Predictor"].(int64)
	if pred < 2 {
		return b
	}
	cols, _ := parms["Columns"].(int64)
	colors, _ := parms["Colors"].(int64)
	bpc, _ := parms["BitsPerComponent"].(int64)
	if cols <= 0 {
		cols = 1
	}
	if colors <= 0 {
		colors = 1
	}
	if bpc <= 0 {
		bpc = 8
	}
	bpp := int(max((colors*bpc+7)/8, 1))
	row := int((cols*colors*bpc + 7) / 8)
	if row <= 0 || row > 1<<20 {
		return b
	}
	if pred == 2 {
		if bpc != 8 {
			return b
		}
		out := append([]byte{}, b...)
		for r := 0; r+row <= len(out); r += row {
			for i := bpp; i < row; i++ {
				out[r+i] += out[r+i-bpp]
			}
		}
		return out
	}
	var out []byte
	prev := make([]byte, row)
	for i := 0; i+1+row <= len(b); i += row + 1 {
		ft := b[i]
		cur := append([]byte{}, b[i+1:i+1+row]...)
		for j := range cur {
			var a, c byte
			if j >= bpp {
				a = cur[j-bpp]
				c = prev[j-bpp]
			}
			up := prev[j]
			switch ft {
			case 1:
				cur[j] += a
			case 2:
				cur[j] += up
			case 3:
				cur[j] += byte((int(a) + int(up)) / 2)
			case 4:
				cur[j] += paeth(a, up, c)
			}
		}
		out = append(out, cur...)
		prev = cur
	}
	return out
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
