package jscript

import (
	"regexp"
	"strings"
)

// A minimal window/document for the scripts of HTML applications (HTA):
// enough for a loader to resize and close its window, write markup and
// schedule its next step. There is no page: elements are inert objects.

type timer struct {
	id   float64
	fn   Value
	args []Value
}

// maxTimers bounds the callbacks one script may schedule.
const maxTimers = 256

type domDocument struct {
	written strings.Builder
}

var reWrittenScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)(?:</script\s*>|$)`)

// EnableDOM defines window, document and the timer functions.
func (rt *Interp) EnableDOM() {
	g := rt.global
	rt.document = &domDocument{}
	for _, name := range []string{"window", "self", "top", "parent", "frames"} {
		g.setHidden(name, g)
	}
	delete(g.props, "WScript")
	delete(g.props, "WSH")
	noop := func(*Interp, Value, []Value) Value { return Undefined }
	for _, name := range []string{"close", "resizeTo", "resizeBy", "moveTo", "moveBy", "focus", "blur", "scrollTo", "alert",
		"attachEvent", "detachEvent", "addEventListener", "removeEventListener", "clearTimeout", "clearInterval", "execCommand"} {
		rt.method(g, name, 2, noop)
	}
	rt.method(g, "confirm", 1, func(*Interp, Value, []Value) Value { return true })
	rt.method(g, "prompt", 2, func(*Interp, Value, []Value) Value { return "" })
	set := func(rt *Interp, this Value, args []Value) Value {
		if len(rt.timers) >= maxTimers {
			rt.note("timer limit reached: later setTimeout callbacks are not run")
			return 0.0
		}
		t := timer{id: float64(len(rt.timers) + 1), fn: arg(args, 0)}
		if len(args) > 2 {
			t.args = append(t.args, args[2:]...)
		}
		rt.timers = append(rt.timers, t)
		return t.id
	}
	rt.method(g, "setTimeout", 2, set)
	rt.method(g, "setInterval", 2, set)
	rt.method(g, "clearTimeout", 1, func(rt *Interp, this Value, args []Value) Value {
		id := rt.toNum(arg(args, 0))
		for i := range rt.timers {
			if rt.timers[i].id == id {
				rt.timers[i].fn = nil
			}
		}
		return Undefined
	})
	rt.method(g, "execScript", 2, func(rt *Interp, this Value, args []Value) Value {
		if lang := strings.ToLower(rt.toText(arg(args, 1))); len(args) > 1 && !strings.Contains(lang, "j") && !strings.Contains(lang, "ecma") {
			rt.recordOther("VBScript", rt.toText(arg(args, 0)), "execScript")
			return Undefined
		}
		return rt.evalCode(arg(args, 0), "execScript", rt.pos, false)
	})

	nav := rt.newObject()
	rt.put(nav, "userAgent", "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0)")
	rt.put(nav, "appName", "Microsoft Internet Explorer")
	rt.put(nav, "appVersion", "4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0)")
	rt.put(nav, "platform", "Win32")
	rt.put(nav, "userLanguage", "en-US")
	rt.put(nav, "cpuClass", "x64")
	g.setHidden("navigator", nav)
	screen := rt.newObject()
	for k, v := range map[string]float64{"width": 1920, "height": 1080, "availWidth": 1920, "availHeight": 1040, "colorDepth": 24} {
		rt.put(screen, k, v)
	}
	g.setHidden("screen", screen)
	loc := rt.newObject()
	rt.put(loc, "href", "")
	rt.put(loc, "protocol", "file:")
	rt.put(loc, "pathname", "")
	rt.put(loc, "search", "")
	rt.put(loc, "hash", "")
	for _, name := range []string{"replace", "reload", "assign"} {
		rt.method(loc, name, 1, noop)
	}
	g.setHidden("location", loc)

	doc := rt.newObject()
	g.setHidden("document", doc)
	rt.put(doc, "location", loc)
	rt.put(doc, "title", "")
	rt.put(doc, "cookie", "")
	rt.put(doc, "readyState", "complete")
	rt.put(doc, "parentWindow", g)
	write := func(nl string) nativeFn {
		return func(rt *Interp, this Value, args []Value) Value {
			var b strings.Builder
			for _, a := range args {
				b.WriteString(rt.toText(a))
			}
			b.WriteString(nl)
			rt.documentWrite(b.String())
			return Undefined
		}
	}
	rt.method(doc, "write", 1, write(""))
	rt.method(doc, "writeln", 1, write("\n"))
	for _, name := range []string{"open", "close", "clear", "attachEvent", "addEventListener"} {
		rt.method(doc, name, 1, noop)
	}
	element := func(rt *Interp, this Value, args []Value) Value { return rt.newElement(rt.toText(arg(args, 0))) }
	for _, name := range []string{"getElementById", "createElement", "querySelector", "createTextNode"} {
		rt.method(doc, name, 1, element)
	}
	for _, name := range []string{"getElementsByTagName", "getElementsByName", "getElementsByClassName", "querySelectorAll"} {
		rt.method(doc, name, 1, func(rt *Interp, this Value, args []Value) Value {
			return rt.newArray([]Value{rt.newElement(rt.toText(arg(args, 0)))})
		})
	}
	for _, name := range []string{"body", "documentElement", "head"} {
		rt.put(doc, name, rt.newElement(name))
	}
}

// newElement returns an inert page element.
func (rt *Interp) newElement(name string) *Object {
	e := rt.newObject()
	e.class = "HTMLElement"
	rt.put(e, "id", fromGo(name))
	rt.put(e, "tagName", fromGo(strings.ToUpper(name)))
	for _, k := range []string{"innerHTML", "innerText", "value", "text", "src", "href", "className"} {
		rt.put(e, k, "")
	}
	rt.put(e, "style", rt.newObject())
	self := func(rt *Interp, this Value, args []Value) Value { return arg(args, 0) }
	for _, k := range []string{"appendChild", "removeChild", "insertBefore"} {
		rt.method(e, k, 1, self)
	}
	noop := func(*Interp, Value, []Value) Value { return Undefined }
	for _, k := range []string{"setAttribute", "removeAttribute", "click", "focus", "attachEvent", "addEventListener", "submit"} {
		rt.method(e, k, 2, noop)
	}
	rt.method(e, "getAttribute", 1, func(rt *Interp, this Value, args []Value) Value {
		if o, ok := this.(*Object); ok {
			return o.get(rt.toKey(arg(args, 0)))
		}
		return Null
	})
	return e
}

// documentWrite keeps the markup a script writes into its page and runs
// the JScript it contains, as the browser would when parsing it.
func (rt *Interp) documentWrite(html string) {
	if rt.document == nil || html == "" {
		return
	}
	d := rt.document
	if d.written.Len()+len(html) > 8<<20 {
		rt.limit("JScriptMemory", "document.write output limit reached")
		return
	}
	d.written.WriteString(html)
	rt.charge(len(html))
	if !strings.Contains(strings.ToLower(html), "<script") && len(strings.TrimSpace(html)) >= 8 {
		rt.recordOther("HTML", html, "document.write")
		return
	}
	for _, m := range reWrittenScript.FindAllStringSubmatch(html, 16) {
		attrs := strings.ToLower(m[1])
		if strings.Contains(attrs, "vbs") {
			rt.recordOther("VBScript", m[2], "document.write")
			continue
		}
		rt.evalCode(fromGo(m[2]), "document.write", rt.pos, false)
	}
}

// recordOther records code or markup the script produced that the JScript
// interpreter does not run (VBScript, HTML).
func (rt *Interp) recordOther(lang, text, via string) {
	rt.evalLang = lang
	rt.recordEval(&Program{Body: []Stmt{&Empty{}, &Empty{}}}, text, via, rt.pos)
	rt.evalLang = ""
}

// DocumentHTML returns everything the script wrote with document.write.
func (rt *Interp) DocumentHTML() string {
	if rt.document == nil {
		return ""
	}
	return rt.document.written.String()
}

// runTimers runs the callbacks scheduled with setTimeout/setInterval, once
// each, in the order they were set, and then a window.onload handler.
func (rt *Interp) runTimers() {
	if rt.inTimers {
		return
	}
	rt.inTimers = true
	defer func() { rt.inTimers = false }()
	if f, ok := rt.global.props["onload"].(*Object); ok && f.fn != nil && !rt.onloadRan {
		rt.onloadRan = true
		rt.callFunction(f, rt.global, nil)
	}
	for i := 0; i < len(rt.timers); i++ {
		t := rt.timers[i]
		rt.timers[i].fn = nil
		switch f := t.fn.(type) {
		case *Object:
			if f.fn != nil {
				rt.clock += 1000
				rt.callFunction(f, rt.global, t.args)
			}
		case string, *wstr:
			rt.clock += 1000
			rt.evalCode(f, "setTimeout", 0, false)
		}
	}
}
