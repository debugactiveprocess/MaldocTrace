package pdf

import (
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
)

// Script is JavaScript the document carries, with what runs it.
type Script struct {
	Object  int    // object number of the action or the script stream
	Trigger string // e.g. "document open (/OpenAction)"
	Source  string // "JS string", "JS stream", "XFA"
	Code    string
	Lang    string // JavaScript, or FormCalc for XFA scripts without a content type
}

// Launch is a /Launch action: a program or file the viewer opens.
type Launch struct {
	Object  int
	Trigger string
	File    string
	Params  string
	Dir     string
	Op      string
}

// Link is an action that sends the reader or the form data elsewhere.
type Link struct {
	Object  int
	Trigger string
	Kind    string // URI, SubmitForm, GoToR, GoToE, ImportData
	Target  string
	// Coverage is the share of the page the link annotation covers (0 when
	// the action is not a link annotation): a phishing lure is often one
	// clickable rectangle over the whole page.
	Coverage float64
	// ImagePage is set when the link's page is drawn from images with no
	// font: a picture of a document.
	ImagePage bool
}

// File is an embedded file stream.
type File struct {
	Object int
	Name   string
	Data   []byte
	Err    string
}

// Content is what Extract finds.
type Content struct {
	Scripts  []Script
	Launches []Launch
	Links    []Link
	Files    []File
	Info     map[string]string
	Pages    int
	// Triggers lists the automatic actions: actions that run without a
	// click (on open, on page view...), as "trigger: action type".
	Triggers []string
}

const (
	maxScripts = 256
	maxCode    = 4 << 20
	maxWalk    = 500000
)

var aaNames = map[string]string{
	"O": "page open", "C": "page close or calculate", "WC": "document will close", "WS": "document will save",
	"DS": "document did save", "WP": "document will print", "DP": "document did print", "E": "mouse enter",
	"X": "mouse exit", "D": "mouse down", "U": "mouse up", "Fo": "focus", "Bl": "blur", "PO": "page open",
	"PC": "page close", "PV": "page visible", "PI": "page invisible", "K": "keystroke", "F": "format", "V": "validate",
}

// trigger describes, from the keys leading to an action, what runs it.
func trigger(path []string) (string, bool) {
	for i, k := range path {
		switch k {
		case "OpenAction":
			return "document open (/OpenAction)", true
		case "Names":
			if i+1 < len(path) && path[i+1] == "JavaScript" {
				return "document-level script (/Names/JavaScript, runs on open)", true
			}
		case "AA":
			if i+1 < len(path) {
				a := path[i+1]
				auto := a == "O" || a == "PO" || a == "PV" || a == "WC" || a == "WP" || a == "DP" || a == "WS" || a == "DS" || a == "PC" || a == "PI"
				return fmt.Sprintf("additional action /AA/%s (%s)", a, aaNames[a]), auto
			}
		}
	}
	for _, k := range path {
		if k == "Annots" || k == "A" {
			return "link or annotation click (/A)", false
		}
	}
	return "action (" + strings.Join(path, "/") + ")", false
}

type walker struct {
	d       *Document
	c       *Content
	visited map[int]bool
	steps   int
	names   map[int]string // embedded file stream -> name
	seenJS  map[string]bool
	// The page being walked and the coverage of the annotation being
	// walked, for link actions.
	pageBox   [4]float64
	pageImage bool
	cov       float64
}

// Extract finds the scripts, actions and embedded files of the document.
func (d *Document) Extract() *Content {
	c := &Content{Info: map[string]string{}}
	w := &walker{d: d, c: c, visited: map[int]bool{}, names: map[int]string{}, seenJS: map[string]bool{}}
	if info, ok := d.Resolve(d.Trailer["Info"]).(Dict); ok {
		for _, k := range []string{"Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate"} {
			if s, ok := d.Resolve(info[k]).(String); ok {
				if t := strings.TrimSpace(Text(s)); t != "" {
					c.Info[k] = cut(t, 512)
				}
			}
		}
	}
	w.walk(d.Trailer["Root"], []string{"Catalog"}, -1)
	// Objects not reachable from the catalog still hold scripts a script
	// can reach (this.getField, getAnnots) or that a broken file hides.
	nums := make([]int, 0, len(d.Objects))
	for n := range d.Objects {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for _, n := range nums {
		if !w.visited[n] {
			w.walk(Ref{n, d.gens[n]}, []string{fmt.Sprintf("object %d", n)}, -1)
		}
	}
	w.xfa()
	w.files(nums)
	return c
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func (w *walker) walk(o Object, path []string, obj int) {
	w.steps++
	if w.steps > maxWalk || len(path) > 48 {
		return
	}
	if r, ok := o.(Ref); ok {
		if w.visited[r.Num] {
			return
		}
		w.visited[r.Num] = true
		obj = r.Num
		o = w.d.Objects[r.Num]
	}
	switch v := o.(type) {
	case Array:
		for _, x := range v {
			w.walk(x, path, obj)
		}
	case *Stream:
		w.dict(v.Dict, path, obj)
	case Dict:
		w.dict(v, path, obj)
	}
}

func (w *walker) dict(v Dict, path []string, obj int) {
	if v.Name("Type") == "Page" {
		w.c.Pages++
		saved, savedImg := w.pageBox, w.pageImage
		w.pageBox, w.pageImage = w.mediaBox(v), w.imageOnly(v)
		defer func() { w.pageBox, w.pageImage = saved, savedImg }()
	}
	if v.Name("Subtype") == "Link" && v["Rect"] != nil {
		saved := w.cov
		w.cov = coverage(w.rect(v["Rect"]), w.pageBox)
		defer func() { w.cov = saved }()
	}
	w.action(v, path, obj)
	if ef, ok := w.d.Resolve(v["EF"]).(Dict); ok {
		name := ""
		for _, k := range []string{"UF", "F", "DOS", "Unix", "Mac"} {
			if s, ok := w.d.Resolve(v[k]).(String); ok && len(s) > 0 {
				name = Text(s)
				break
			}
		}
		for _, k := range []string{"F", "UF"} {
			if r, ok := ef[k].(Ref); ok && name != "" {
				w.names[r.Num] = name
			}
		}
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch k {
		case "Parent", "P", "Prev", "Last", "First", "Dest", "Resources", "Font", "XObject", "ColorSpace", "ExtGState", "Pattern", "Shading":
			continue
		}
		w.walk(v[k], append(path[:len(path):len(path)], k), obj)
	}
}

func (w *walker) text(o Object) string {
	switch v := w.d.Resolve(o).(type) {
	case String:
		return Text(v)
	case Dict:
		// A file specification.
		for _, k := range []string{"UF", "F", "DOS", "Unix"} {
			if s, ok := w.d.Resolve(v[k]).(String); ok {
				return Text(s)
			}
		}
	case Name:
		return string(v)
	}
	return ""
}

func (w *walker) action(v Dict, path []string, obj int) {
	s := v.Name("S")
	if s == "" && v["JS"] == nil {
		return
	}
	trig, auto := trigger(path)
	if auto && s != "" {
		w.c.Triggers = append(w.c.Triggers, trig+": "+s)
	}
	switch {
	case s == "JavaScript" || v["JS"] != nil:
		if len(w.c.Scripts) >= maxScripts {
			return
		}
		js := v["JS"]
		code, src := "", "JS string"
		target := obj
		if r, ok := js.(Ref); ok {
			target = r.Num
		}
		switch x := w.d.Resolve(js).(type) {
		case String:
			code = Text(x)
		case *Stream:
			data, err := w.d.StreamData(js)
			if err != nil && len(data) == 0 {
				return
			}
			code, src = Text(String(data)), "JS stream"
		}
		code = cut(code, maxCode)
		if strings.TrimSpace(code) == "" || w.seenJS[code] {
			return
		}
		w.seenJS[code] = true
		w.c.Scripts = append(w.c.Scripts, Script{Object: target, Trigger: trig, Source: src, Code: code, Lang: "JavaScript"})
	case s == "Launch":
		l := Launch{Object: obj, Trigger: trig, File: w.text(v["F"])}
		if win, ok := w.d.Resolve(v["Win"]).(Dict); ok {
			if f := w.text(win["F"]); f != "" {
				l.File = f
			}
			l.Params, l.Dir, l.Op = w.text(win["P"]), w.text(win["D"]), w.text(win["O"])
		}
		if l.File != "" && len(w.c.Launches) < 64 {
			w.c.Launches = append(w.c.Launches, l)
		}
	case s == "URI":
		if u := w.text(v["URI"]); u != "" && len(w.c.Links) < 1024 {
			w.c.Links = append(w.c.Links, Link{Object: obj, Trigger: trig, Kind: "URI", Target: u, Coverage: w.cov, ImagePage: w.pageImage && w.cov > 0})
		}
	case s == "SubmitForm" || s == "GoToR" || s == "GoToE" || s == "ImportData":
		if t := w.text(v["F"]); t != "" && len(w.c.Links) < 1024 {
			w.c.Links = append(w.c.Links, Link{Object: obj, Trigger: trig, Kind: s, Target: t})
		}
	}
}

var (
	reXFAScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	reCDATA     = regexp.MustCompile(`(?s)<!\[CDATA\[(.*?)\]\]>`)
)

// xfa extracts the scripts of an XFA form.
func (w *walker) xfa() {
	root, _ := w.d.Resolve(w.d.Trailer["Root"]).(Dict)
	form, _ := w.d.Resolve(root["AcroForm"]).(Dict)
	if form == nil {
		return
	}
	var parts []Object
	switch x := w.d.Resolve(form["XFA"]).(type) {
	case Array:
		for i := 1; i < len(x); i += 2 {
			parts = append(parts, x[i])
		}
	case *Stream:
		parts = append(parts, form["XFA"])
	}
	var xml strings.Builder
	for _, p := range parts {
		data, _ := w.d.StreamData(p)
		xml.Write(data)
		if xml.Len() > maxCode {
			break
		}
	}
	for _, m := range reXFAScript.FindAllStringSubmatch(xml.String(), maxScripts) {
		code := m[2]
		if c := reCDATA.FindStringSubmatch(code); c != nil {
			code = c[1]
		} else {
			code = html.UnescapeString(code)
		}
		if strings.TrimSpace(code) == "" || w.seenJS[code] || len(w.c.Scripts) >= maxScripts {
			continue
		}
		w.seenJS[code] = true
		lang := "FormCalc"
		if strings.Contains(strings.ToLower(m[1]), "javascript") {
			lang = "JavaScript"
		}
		w.c.Scripts = append(w.c.Scripts, Script{Object: -1, Trigger: "XFA form event", Source: "XFA", Code: cut(code, maxCode), Lang: lang})
	}
}

// files collects the embedded file streams.
func (w *walker) files(nums []int) {
	for _, n := range nums {
		s, ok := w.d.Objects[n].(*Stream)
		if !ok || s.Dict.Name("Type") != "EmbeddedFile" && w.names[n] == "" {
			continue
		}
		f := File{Object: n, Name: w.names[n]}
		data, err := w.d.decodeStream(n, s)
		f.Data = data
		if err != nil {
			f.Err = err.Error()
		}
		if f.Name == "" {
			f.Name = fmt.Sprintf("embedded-%d.bin", n)
		}
		if len(w.c.Files) < 256 {
			w.c.Files = append(w.c.Files, f)
		}
	}
}

func num(o Object) (float64, bool) {
	switch v := o.(type) {
	case int64:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}

func (w *walker) rect(o Object) [4]float64 {
	var r [4]float64
	a, ok := w.d.Resolve(o).(Array)
	if !ok || len(a) < 4 {
		return r
	}
	for i := 0; i < 4; i++ {
		r[i], _ = num(w.d.Resolve(a[i]))
	}
	if r[0] > r[2] {
		r[0], r[2] = r[2], r[0]
	}
	if r[1] > r[3] {
		r[1], r[3] = r[3], r[1]
	}
	return r
}

// mediaBox returns the page's MediaBox, inherited from the page tree;
// US Letter when none is given.
func (w *walker) mediaBox(page Dict) [4]float64 {
	d := page
	for i := 0; i < 16 && d != nil; i++ {
		if d["MediaBox"] != nil {
			if r := w.rect(d["MediaBox"]); r[2] > r[0] && r[3] > r[1] {
				return r
			}
		}
		d, _ = w.d.Resolve(d["Parent"]).(Dict)
	}
	return [4]float64{0, 0, 612, 792}
}

// coverage is the share of page covered by rect.
func coverage(rect, page [4]float64) float64 {
	pa := (page[2] - page[0]) * (page[3] - page[1])
	if pa <= 0 {
		return 0
	}
	x := max(0, min(rect[2], page[2])-max(rect[0], page[0]))
	y := max(0, min(rect[3], page[3])-max(rect[1], page[1]))
	return x * y / pa
}

// imageOnly reports a page whose resources (inherited from the page tree)
// draw images and declare no font.
func (w *walker) imageOnly(page Dict) bool {
	d := page
	for i := 0; i < 16 && d != nil; i++ {
		if res, ok := w.d.Resolve(d["Resources"]).(Dict); ok {
			if fonts, ok := w.d.Resolve(res["Font"]).(Dict); ok && len(fonts) > 0 {
				return false
			}
			xo, _ := w.d.Resolve(res["XObject"]).(Dict)
			for _, x := range xo {
				if s, ok := w.d.Resolve(x).(*Stream); ok && s.Dict.Name("Subtype") == "Image" {
					return true
				}
			}
			return false
		}
		d, _ = w.d.Resolve(d["Parent"]).(Dict)
	}
	return false
}
