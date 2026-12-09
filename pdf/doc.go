package pdf

import (
	"bytes"
	"errors"
	"regexp"
	"sort"
	"strconv"
)

// Limits for one document.
const (
	maxObjects    = 200000
	maxObjStms    = 4096
	maxTotalBytes = 256 << 20 // decoded bytes across all streams
)

// Document is a parsed PDF.
type Document struct {
	Version string
	// Objects maps object numbers to their latest definition (incremental
	// updates redefine objects; the last one wins).
	Objects    map[int]Object
	gens       map[int]int
	Trailer    Dict
	Encryption *Encryption
	ObjStms    int
	Notes      []string

	budget int
	cache  map[int][]byte
}

var (
	reObj     = regexp.MustCompile(`(\d{1,10})[\x00\t\n\f\r ]+(\d{1,5})[\x00\t\n\f\r ]+obj\b`)
	reTrailer = regexp.MustCompile(`trailer[\x00\t\n\f\r ]*<<`)
)

// ErrNotPDF is returned when no PDF header is found.
var ErrNotPDF = errors.New("not a PDF")

// IsPDF reports a PDF header in the first kilobyte (readers accept leading
// junk before it).
func IsPDF(b []byte) bool {
	return bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-"))
}

// Parse reads every object of a PDF.
func Parse(b []byte) (*Document, error) {
	i := bytes.Index(b[:min(len(b), 1024)], []byte("%PDF-"))
	if i < 0 {
		return nil, ErrNotPDF
	}
	d := &Document{Objects: map[int]Object{}, gens: map[int]int{}, budget: maxTotalBytes, cache: map[int][]byte{}}
	if i+8 <= len(b) {
		d.Version = string(bytes.TrimSpace(b[i+5 : i+8]))
	}
	locs := reObj.FindAllSubmatchIndex(b, -1)
	if len(locs) > maxObjects {
		locs = locs[:maxObjects]
		d.note("object limit reached")
	}
	var xrefStreams []Dict
	for k, m := range locs {
		num, _ := strconv.Atoi(string(b[m[2]:m[3]]))
		gen, _ := strconv.Atoi(string(b[m[4]:m[5]]))
		end := len(b)
		if k+1 < len(locs) {
			end = locs[k+1][0]
		}
		p := &parser{b: b[:end], pos: m[1]}
		o, _ := p.object()
		if sd, ok := o.(Dict); ok {
			p.skipSpace()
			if bytes.HasPrefix(b[p.pos:end], []byte("stream")) {
				o = &Stream{Dict: sd, Raw: streamData(b[:end], p.pos+len("stream"), sd)}
				if sd.Name("Type") == "XRef" {
					xrefStreams = append(xrefStreams, sd)
				}
			}
		}
		d.Objects[num] = o
		d.gens[num] = gen
	}
	// Trailers: classic ones and those of cross-reference streams; the
	// last one with a /Root describes the current document, /Encrypt and
	// /ID may come from any.
	var trailers []Dict
	for _, m := range reTrailer.FindAllIndex(b, -1) {
		p := &parser{b: b, pos: m[1]}
		trailers = append(trailers, p.dict())
	}
	trailers = append(trailers, xrefStreams...)
	d.Trailer = Dict{}
	for _, t := range trailers {
		for k, v := range t {
			if _, seen := d.Trailer[k]; !seen || k == "Root" || k == "Info" {
				d.Trailer[k] = v
			}
		}
	}
	if d.Trailer["Root"] == nil {
		// No trailer: find the catalog.
		for n, o := range d.Objects {
			if dd, ok := o.(Dict); ok && dd.Name("Type") == "Catalog" {
				d.Trailer["Root"] = Ref{n, d.gens[n]}
			}
		}
	}

	// Decryption, before object streams are opened.
	if encObj := d.Trailer["Encrypt"]; encObj != nil {
		encNum := -1
		if r, ok := encObj.(Ref); ok {
			encNum = r.Num
		}
		enc, _ := d.Resolve(encObj).(Dict)
		var id []byte
		if a, ok := d.Trailer["ID"].(Array); ok && len(a) > 0 {
			id = strOf(a[0])
		}
		if enc != nil {
			dec, info := newDecrypter(enc, id)
			d.Encryption = info
			if dec != nil {
				for n, o := range d.Objects {
					if n == encNum {
						continue
					}
					d.Objects[n] = dec.decryptObject(o, n, d.gens[n])
				}
			}
		}
	}

	// Object streams: their objects fill numbers not defined directly.
	nums := make([]int, 0, len(d.Objects))
	for n := range d.Objects {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		s, ok := d.Objects[n].(*Stream)
		if !ok || s.Dict.Name("Type") != "ObjStm" {
			continue
		}
		if d.ObjStms >= maxObjStms {
			d.note("object stream limit reached")
			break
		}
		d.ObjStms++
		d.openObjStm(n, s)
	}
	return d, nil
}

func (d *Document) note(s string) {
	if len(d.Notes) < 32 {
		d.Notes = append(d.Notes, s)
	}
}

// streamData returns the bytes between "stream" and "endstream", using
// /Length when it is a direct number that lands on "endstream".
func streamData(b []byte, pos int, sd Dict) []byte {
	if pos < len(b) && b[pos] == '\r' {
		pos++
	}
	if pos < len(b) && b[pos] == '\n' {
		pos++
	}
	if pos > len(b) {
		return nil
	}
	if n, ok := sd["Length"].(int64); ok && n >= 0 && pos+int(n) <= len(b) {
		rest := bytes.TrimLeft(b[pos+int(n):min(len(b), pos+int(n)+32)], "\r\n \t")
		if bytes.HasPrefix(rest, []byte("endstream")) {
			return b[pos : pos+int(n)]
		}
	}
	end := bytes.Index(b[pos:], []byte("endstream"))
	if end < 0 {
		return b[pos:]
	}
	data := b[pos : pos+end]
	// The EOL before "endstream" is not part of the data.
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	return data
}

func (d *Document) openObjStm(num int, s *Stream) {
	data, err := d.decodeStream(num, s)
	if err != nil && len(data) == 0 {
		d.note("object stream " + strconv.Itoa(num) + ": " + err.Error())
		return
	}
	n := intOf(s.Dict["N"])
	first := intOf(s.Dict["First"])
	if n <= 0 || n > 100000 || first <= 0 || first > len(data) {
		return
	}
	p := &parser{b: data[:first]}
	type entry struct{ num, off int }
	var entries []entry
	for i := 0; i < n; i++ {
		a, ok1 := p.object()
		b, ok2 := p.object()
		an, isA := a.(int64)
		bn, isB := b.(int64)
		if !ok1 || !ok2 || !isA || !isB {
			break
		}
		entries = append(entries, entry{int(an), int(bn)})
	}
	for _, e := range entries {
		if e.off < 0 || first+e.off >= len(data) {
			continue
		}
		if _, exists := d.Objects[e.num]; exists {
			continue
		}
		pp := &parser{b: data, pos: first + e.off}
		o, ok := pp.object()
		if ok {
			d.Objects[e.num] = o
		}
	}
}

// Resolve follows references (a bounded number of hops).
func (d *Document) Resolve(o Object) Object {
	for i := 0; i < 32; i++ {
		r, ok := o.(Ref)
		if !ok {
			return o
		}
		o = d.Objects[r.Num]
	}
	return nil
}

// decodeStream decodes a stream object's data, once.
func (d *Document) decodeStream(num int, s *Stream) ([]byte, error) {
	if num >= 0 {
		if c, ok := d.cache[num]; ok {
			return c, nil
		}
	}
	if d.budget <= 0 {
		return nil, errors.New("decoded size budget exhausted")
	}
	// /Length and /DecodeParms may be indirect.
	sd := Dict{}
	for k, v := range s.Dict {
		if k == "Filter" || k == "DecodeParms" {
			v = d.Resolve(v)
			if a, ok := v.(Array); ok {
				r := make(Array, len(a))
				for i, x := range a {
					r[i] = d.Resolve(x)
				}
				v = r
			}
		}
		sd[k] = v
	}
	out, err := Decode(s.Raw, sd)
	if len(out) > d.budget {
		out = out[:d.budget]
	}
	d.budget -= len(out)
	if num >= 0 && len(d.cache) < 4096 {
		d.cache[num] = out
	}
	return out, err
}

// StreamData returns the decoded data of a stream object (resolving o).
func (d *Document) StreamData(o Object) ([]byte, error) {
	num := -1
	if r, ok := o.(Ref); ok {
		num = r.Num
	}
	s, ok := d.Resolve(o).(*Stream)
	if !ok {
		return nil, errors.New("not a stream")
	}
	return d.decodeStream(num, s)
}
