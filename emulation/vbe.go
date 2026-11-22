package emulation

import (
	"strconv"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// VBE object model: VBProject -> VBComponents -> VBComponent -> CodeModule.
//
// Macro viruses and self-decrypting macros read and rewrite VBA source
// through it. The model keeps one virtual code module per component, backed
// by the module's real source for the analysed document and by an empty
// module for the global template (Normal.dotm), so a macro that copies
// itself there, or decrypts its own body and then calls it, runs as it
// would in Office. Nothing is written anywhere: the writes are recorded.

// Project names used in events.
const (
	ProjectDocument = "ActiveDocument"
	ProjectNormal   = "NormalTemplate"
)

// CodeModule is a virtual VBA code module. Lines exclude the Attribute
// header, as in the VBE (CodeModule.Lines(1, 1) is the first line after it).
type CodeModule struct {
	Project string
	Name    string
	header  []string
	lines   []string
	version int
	// original is the stored source and origLines its lines. peak is the
	// module at the moment the most of its lines differed from the stored
	// ones (the decrypted body in place, before the macro wipes it again).
	original  string
	origLines []string
	peak      []string
	peakDiff  int
	// reread is set when the interpreter re-read the module after it was
	// rewritten: code written into it was then run.
	reread bool
}

// Reread reports whether the interpreter re-read this module's procedures
// after the macro rewrote it.
func (c *CodeModule) Reread() bool { return c.reread }

// IsRevealed reports a line of VBA written at run time that carries code
// absent from the stored source: not blank, not an empty comment, and not
// text that already appears in it.
func IsRevealed(line, stored string) bool {
	t := strings.TrimSpace(line)
	return t != "" && t != "'" && !strings.Contains(stored, line)
}

// maxSnapshotLines bounds the modules whose decoded state is tracked.
const maxSnapshotLines = 20_000

// track updates the decoded snapshot after a write.
func (c *CodeModule) track() {
	if c.original == "" || len(c.lines) > maxSnapshotLines {
		return
	}
	diff, revealed := 0, false
	for i, l := range c.lines {
		if t := strings.TrimSpace(l); t == "" || t == "'" {
			continue
		}
		if i >= len(c.origLines) || l != c.origLines[i] {
			diff++
			revealed = revealed || IsRevealed(l, c.original)
		}
	}
	if revealed && diff > c.peakDiff {
		c.peakDiff = diff
		c.peak = append(c.peak[:0], c.lines...)
	}
}

// Decoded returns the module source as it ran with the most code revealed
// (lines after the Attribute header, CRLF-terminated) and how many of its
// lines are not in the stored source. It is empty when the macro revealed
// nothing in this module.
func (c *CodeModule) Decoded() (string, int) {
	if c.peak == nil {
		return "", 0
	}
	n := 0
	for _, l := range c.peak {
		if IsRevealed(l, c.original) {
			n++
		}
	}
	return strings.Join(c.peak, "\r\n") + "\r\n", n
}

// SourceVersion implements runtime.SourceProvider.
func (c *CodeModule) SourceVersion() int { return c.version }

// Source implements runtime.SourceProvider: the module text as the parser
// reads it, Attribute header included so line numbers match the original.
func (c *CodeModule) Source() string {
	c.reread = true
	all := append(append([]string{}, c.header...), c.lines...)
	return strings.Join(all, "\r\n")
}

// Lines returns the module body lines (after the Attribute header).
func (c *CodeModule) Lines() []string { return append([]string(nil), c.lines...) }

// Modified reports whether the module was rewritten at run time.
func (c *CodeModule) Modified() bool { return c.version > 0 }

func splitLines(code string) []string {
	code = strings.ReplaceAll(code, "\r\n", "\n")
	code = strings.ReplaceAll(code, "\r", "\n")
	code = strings.TrimSuffix(code, "\n")
	if code == "" {
		return nil
	}
	return strings.Split(code, "\n")
}

func newCodeModule(project, name, code string) *CodeModule {
	c := &CodeModule{Project: project, Name: name}
	all := splitLines(code)
	n := 0
	for n < len(all) && strings.HasPrefix(strings.TrimSpace(all[n]), "Attribute ") {
		n++
	}
	c.header = all[:n]
	c.lines = all[n:]
	if project == ProjectDocument {
		c.original = code
		c.origLines = append([]string(nil), c.lines...)
	}
	return c
}

// CodeWrite is one line of VBA source written through the VBE at run time.
type CodeWrite struct {
	Project string
	Module  string
	Method  string
	Line    int
	Text    string
}

// CodeInsert is a block of VBA source inserted into a module through the VBE
// (InsertLines, AddFromString): the code a macro virus copies into the
// global template or another project. Event is the event that reports it.
type CodeInsert struct {
	Project string
	Module  string
	Method  string
	Line    int
	Lines   int
	Text    string
	Event   *runtime.Event
}

// CodeInserts returns the source blocks inserted through the VBE.
func (h *Host) CodeInserts() []CodeInsert { return h.codeInserts }

// RegisterModuleSource gives a module of the analysed document its virtual
// code module and returns it (to attach as the interpreter's live source).
func (h *Host) RegisterModuleSource(name, code string) *CodeModule {
	c := newCodeModule(ProjectDocument, name, code)
	h.docModules = append(h.docModules, c)
	return c
}

// CodeModules returns every virtual code module (document, then template).
func (h *Host) CodeModules() []*CodeModule {
	out := append([]*CodeModule(nil), h.docModules...)
	return append(out, h.normalModules...)
}

// CodeWrites returns the source lines written through the VBE.
func (h *Host) CodeWrites() []CodeWrite { return h.codeWrites }

func (h *Host) projectModules(project string) []*CodeModule {
	if project == ProjectNormal {
		if h.normalModules == nil {
			// A clean Normal.dotm: one empty ThisDocument module.
			h.normalModules = []*CodeModule{newCodeModule(ProjectNormal, "ThisDocument", "")}
		}
		return h.normalModules
	}
	// VBComponents(1) is the document module (ThisDocument/ThisWorkbook),
	// listed first by the VBE.
	mods := append([]*CodeModule(nil), h.docModules...)
	for i, m := range mods {
		if low := strings.ToLower(m.Name); i > 0 && (low == "thisdocument" || low == "thisworkbook") {
			copy(mods[1:i+1], mods[:i])
			mods[0] = m
			break
		}
	}
	return mods
}

type vbProject struct {
	h       *Host
	project string
}

func (o *vbProject) TypeName() string { return "VBProject" }
func (o *vbProject) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "vbcomponents":
		return runtime.VObject(&vbComponents{h: o.h, project: o.project})
	case "name":
		if o.project == ProjectNormal {
			return runtime.VString("Normal")
		}
		return runtime.VString("Project")
	case "protection":
		return runtime.VInt(0)
	}
	return runtime.VEmpty
}
func (o *vbProject) Set(name string, v runtime.Value) {}
func (o *vbProject) Call(name string, args []runtime.Value) runtime.Value {
	if strings.EqualFold(name, "vbcomponents") {
		c := &vbComponents{h: o.h, project: o.project}
		if len(args) == 0 {
			return runtime.VObject(c)
		}
		return c.Call("item", args)
	}
	return runtime.VUnknown
}

type vbComponents struct {
	h       *Host
	project string
}

func (o *vbComponents) TypeName() string { return "VBComponents" }
func (o *vbComponents) Get(name string) runtime.Value {
	if strings.EqualFold(name, "count") {
		return runtime.VInt(int64(len(o.h.projectModules(o.project))))
	}
	return runtime.VEmpty
}
func (o *vbComponents) Set(name string, v runtime.Value) {}
func (o *vbComponents) Call(name string, args []runtime.Value) runtime.Value {
	mods := o.h.projectModules(o.project)
	switch strings.ToLower(name) {
	case "", "item":
		if len(args) == 0 {
			return runtime.VUnknown
		}
		if args[0].Kind == runtime.KindString {
			for _, m := range mods {
				if strings.EqualFold(m.Name, args[0].Str) {
					return runtime.VObject(&vbComponent{h: o.h, m: m})
				}
			}
			return runtime.NewUnknown("VBComponents item " + args[0].Str + " not in the project")
		}
		if n, ok := args[0].CoerceInt(); ok && n >= 1 && int(n) <= len(mods) {
			return runtime.VObject(&vbComponent{h: o.h, m: mods[n-1]})
		}
		return runtime.NewUnknown("VBComponents index out of range")
	case "import", "add":
		o.h.rec("vba_component_"+strings.ToLower(name), args, map[string]string{"project": o.project})
		if strings.EqualFold(name, "add") {
			m := newCodeModule(o.project, "Module"+strconv.Itoa(len(mods)+1), "")
			if o.project == ProjectNormal {
				o.h.normalModules = append(o.h.normalModules, m)
			} else {
				o.h.docModules = append(o.h.docModules, m)
			}
			return runtime.VObject(&vbComponent{h: o.h, m: m})
		}
		return runtime.VEmpty
	case "remove":
		o.h.rec("vba_component_remove", args, map[string]string{"project": o.project})
		return runtime.VEmpty
	}
	return runtime.VUnknown
}

type vbComponent struct {
	h *Host
	m *CodeModule
}

func (o *vbComponent) TypeName() string { return "VBComponent" }
func (o *vbComponent) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "codemodule":
		return runtime.VObject(&codeModuleObject{h: o.h, m: o.m})
	case "name":
		return runtime.VString(o.m.Name)
	case "type":
		if strings.EqualFold(o.m.Name, "ThisDocument") || strings.EqualFold(o.m.Name, "ThisWorkbook") {
			return runtime.VInt(100) // vbext_ct_Document
		}
		return runtime.VInt(1) // vbext_ct_StdModule
	}
	return runtime.VEmpty
}
func (o *vbComponent) Set(name string, v runtime.Value) {}
func (o *vbComponent) Call(name string, args []runtime.Value) runtime.Value {
	switch strings.ToLower(name) {
	case "codemodule":
		return o.Get(name)
	case "export":
		o.h.rec("vba_component_export", args, map[string]string{"project": o.m.Project, "module": o.m.Name})
		return runtime.VEmpty
	}
	return runtime.VUnknown
}

type codeModuleObject struct {
	h *Host
	m *CodeModule
}

func (o *codeModuleObject) TypeName() string { return "CodeModule" }
func (o *codeModuleObject) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "countoflines":
		return runtime.VInt(int64(len(o.m.lines)))
	case "countofdeclarationlines":
		return runtime.VInt(0)
	case "name":
		return runtime.VString(o.m.Name)
	}
	return runtime.VEmpty
}
func (o *codeModuleObject) Set(name string, v runtime.Value) {}

// maxModuleLines bounds a virtual module grown by repeated inserts.
const maxModuleLines = 100_000

func (o *codeModuleObject) Call(name string, args []runtime.Value) runtime.Value {
	m := o.m
	intArg := func(i int, def int) (int, bool) {
		if i >= len(args) {
			return def, true
		}
		if args[i].IsUnknown() {
			return 0, false
		}
		n, ok := args[i].CoerceInt()
		return int(n), ok
	}
	switch low := strings.ToLower(name); low {
	case "countoflines":
		return o.Get(name)
	case "find":
		// Find(Target, StartLine, StartColumn, EndLine, EndColumn, ...):
		// macro viruses use it to look for their marker before infecting.
		if len(args) == 0 || args[0].IsUnknown() {
			return runtime.NewUnknown("CodeModule.Find with an unresolved target")
		}
		target := args[0].CoerceString()
		start, ok1 := intArg(1, 1)
		end, ok2 := intArg(3, len(m.lines))
		if !ok1 || !ok2 {
			return runtime.NewUnknown("CodeModule.Find with an unresolved range")
		}
		start, end = max(start, 1), min(end, len(m.lines))
		for i := start; i <= end; i++ {
			if strings.Contains(strings.ToLower(m.lines[i-1]), strings.ToLower(target)) {
				return runtime.VBool(true)
			}
		}
		return runtime.VBool(false)
	case "lines":
		start, ok1 := intArg(0, 1)
		count, ok2 := intArg(1, 1)
		if !ok1 || !ok2 {
			return runtime.NewUnknown("CodeModule.Lines with unresolved range")
		}
		if start < 1 || count < 0 || start > len(m.lines)+1 {
			return runtime.VString("")
		}
		end := min(start-1+count, len(m.lines))
		return runtime.VString(strings.Join(m.lines[start-1:end], "\r\n"))
	case "replaceline":
		n, ok := intArg(0, 0)
		if !ok || len(args) < 2 || args[1].IsUnknown() {
			o.h.Note("CodeModule.ReplaceLine with unresolved arguments not applied")
			return runtime.VEmpty
		}
		if n < 1 || n > len(m.lines) {
			return runtime.VEmpty
		}
		text := args[1].CoerceString()
		repl := splitLines(text)
		if len(repl) == 0 {
			repl = []string{""}
		}
		m.lines = append(m.lines[:n-1], append(repl, m.lines[n:]...)...)
		o.write(low, n, repl)
	case "insertlines":
		n, ok := intArg(0, 1)
		if !ok || len(args) < 2 || args[1].IsUnknown() {
			o.h.Note("CodeModule.InsertLines with unresolved arguments not applied")
			o.h.rec("vba_code_write", args, map[string]string{"project": m.Project, "module": m.Name, "method": "InsertLines", "note": "unresolved"})
			return runtime.VEmpty
		}
		o.insert(low, n, args[1].CoerceString())
	case "addfromstring":
		if len(args) < 1 || args[0].IsUnknown() {
			o.h.Note("CodeModule.AddFromString with an unresolved string not applied")
			o.h.rec("vba_code_write", args, map[string]string{"project": m.Project, "module": m.Name, "method": "AddFromString", "note": "unresolved"})
			return runtime.VEmpty
		}
		o.insert(low, len(m.lines)+1, args[0].CoerceString())
	case "addfromfile":
		o.h.rec("vba_code_write", args, map[string]string{"project": m.Project, "module": m.Name, "method": "AddFromFile"})
	case "deletelines":
		start, ok1 := intArg(0, 1)
		count, ok2 := intArg(1, 1)
		if !ok1 || !ok2 {
			o.h.Note("CodeModule.DeleteLines with unresolved range not applied")
			return runtime.VEmpty
		}
		if start < 1 || start > len(m.lines) || count <= 0 {
			return runtime.VEmpty
		}
		end := min(start-1+count, len(m.lines))
		m.lines = append(m.lines[:start-1], m.lines[end:]...)
		m.version++
		o.h.recordCodeWrite(m, "DeleteLines", start, nil, end-start+1)
	default:
		return runtime.VUnknown
	}
	return runtime.VEmpty
}

func (o *codeModuleObject) insert(method string, at int, text string) {
	m := o.m
	ins := splitLines(text)
	if len(ins) == 0 {
		return
	}
	if len(m.lines)+len(ins) > maxModuleLines {
		o.h.Note("virtual code module size limit reached; insert not applied")
		return
	}
	at = max(1, min(at, len(m.lines)+1))
	m.lines = append(m.lines[:at-1], append(ins, m.lines[at-1:]...)...)
	e := o.write(method, at, ins)
	o.h.codeInserts = append(o.h.codeInserts, CodeInsert{Project: m.Project, Module: m.Name, Method: e.Extra["method"],
		Line: at, Lines: len(ins), Text: strings.Join(ins, "\r\n") + "\r\n", Event: e})
}

func (o *codeModuleObject) write(method string, at int, lines []string) *runtime.Event {
	o.m.version++
	o.m.track()
	name := map[string]string{"replaceline": "ReplaceLine", "insertlines": "InsertLines", "addfromstring": "AddFromString"}[method]
	return o.h.recordCodeWrite(o.m, name, at, lines, len(lines))
}

// recordCodeWrite keeps the written lines and records one event per call
// site and method: a decryption loop that rewrites 20 lines is one event
// with a count, not 20.
func (h *Host) recordCodeWrite(m *CodeModule, method string, at int, lines []string, count int) *runtime.Event {
	for i, l := range lines {
		h.codeWrites = append(h.codeWrites, CodeWrite{Project: m.Project, Module: m.Name, Method: method, Line: at + i, Text: l})
	}
	site := ""
	if n := len(h.contexts); n > 0 {
		c := h.contexts[n-1]
		site = c.Module + "." + c.Proc + ":" + strconv.Itoa(c.Line)
	}
	key := m.Project + "/" + m.Name + "/" + method + "/" + site
	if e := h.codeWriteEvents[key]; e != nil {
		calls, _ := strconv.Atoi(e.Extra["calls"])
		total, _ := strconv.Atoi(e.Extra["lines"])
		e.Extra["calls"] = strconv.Itoa(calls + 1)
		e.Extra["lines"] = strconv.Itoa(total + count)
		e.Extra["last_line"] = strconv.Itoa(at + max(count, 1) - 1)
		return e
	}
	if h.codeWriteEvents == nil {
		h.codeWriteEvents = map[string]*runtime.Event{}
	}
	typ := "vba_code_write"
	if m.Project == ProjectNormal {
		typ = "vba_template_infection"
	}
	first := 0
	for first < len(lines)-1 && strings.TrimSpace(lines[first]) == "" {
		first++ // a copied module starts with blank lines; show its code
	}
	preview := strings.Join(lines[first:], "\r\n")
	if len(preview) > 512 {
		preview = preview[:512] + "…"
	}
	e := &runtime.Event{Type: typ, Raw: []string{preview}, Resolved: []string{preview}, Simulated: true, Extra: map[string]string{
		"project": m.Project, "module": m.Name, "method": method,
		"first_line": strconv.Itoa(at), "last_line": strconv.Itoa(at + max(count, 1) - 1),
		"calls": "1", "lines": strconv.Itoa(count),
	}}
	h.Record(e)
	h.codeWriteEvents[key] = e
	return e
}

// templateObject is NormalTemplate (Word's global template).
type templateObject struct{ h *Host }

func (o *templateObject) TypeName() string { return "NormalTemplate" }
func (o *templateObject) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "vbproject":
		return runtime.VObject(&vbProject{h: o.h, project: ProjectNormal})
	case "name":
		return runtime.VString("Normal.dotm")
	case "fullname", "path":
		return runtime.VString("")
	case "saved":
		return runtime.VBool(false)
	}
	return runtime.VEmpty
}
func (o *templateObject) Set(name string, v runtime.Value) {}
func (o *templateObject) Call(name string, args []runtime.Value) runtime.Value {
	switch strings.ToLower(name) {
	case "save":
		o.h.rec("template_save", args, map[string]string{"project": ProjectNormal})
		return runtime.VEmpty
	case "vbproject":
		return o.Get(name)
	}
	return runtime.VUnknown
}

// optionsObject is Word's Options: setting changes are recorded, the ones
// that turn off macro-virus protection or prompts included.
type optionsObject struct{ h *Host }

func (o *optionsObject) TypeName() string { return "Options" }
func (o *optionsObject) Get(name string) runtime.Value {
	if v, ok := o.h.options[strings.ToLower(name)]; ok {
		return v
	}
	switch strings.ToLower(name) {
	case "virusprotection", "savenormalprompt", "confirmconversions":
		return runtime.VBool(true)
	}
	return runtime.VEmpty
}
func (o *optionsObject) Set(name string, v runtime.Value) {
	if o.h.options == nil {
		o.h.options = map[string]runtime.Value{}
	}
	o.h.options[strings.ToLower(name)] = v
	typ := "set_application_option"
	switch strings.ToLower(name) {
	case "virusprotection", "savenormalprompt", "confirmconversions":
		if !v.IsUnknown() && !v.Truthy() {
			typ = "security_setting_disabled"
		}
	}
	o.h.Record(&runtime.Event{Type: typ, Raw: []string{name, v.CoerceString()}, Resolved: []string{name, v.CoerceString()}, Simulated: true,
		Extra: map[string]string{"setting": "Options." + name, "value": v.CoerceString()}})
}
func (o *optionsObject) Call(name string, args []runtime.Value) runtime.Value {
	return runtime.VUnknown
}
