package emulation

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// DefaultScriptPath is WScript.ScriptFullName when the caller does not give
// the script's own path.
const DefaultScriptPath = `C:\Users\user\AppData\Local\Temp\script.vbs`

// ScriptContext describes how a Windows Script Host script was started: its
// own path (WScript.ScriptFullName), its arguments (WScript.Arguments) and
// files it can read back, such as its own source or the script that launched
// it. Loaders hide their next stage in comment lines and read their own file
// (or the one passed as an argument) to rebuild it.
type ScriptContext struct {
	Path  string
	Args  []string
	Files map[string]string
}

// SetScript configures the WSH context of the emulated script.
func (h *Host) SetScript(c ScriptContext) {
	h.script = c
	for p, text := range c.Files {
		h.addReadable(p, text)
	}
}

func (h *Host) scriptPath() string {
	if h.script.Path != "" {
		return h.script.Path
	}
	return DefaultScriptPath
}

// normPath makes the simulated profile path and %TEMP% the same key.
func normPath(p string) string {
	p = strings.ToLower(strings.TrimSpace(strings.Trim(p, `"`)))
	p = strings.ReplaceAll(p, "/", `\`)
	for _, pre := range []string{`c:\users\user\appdata\local\temp`, `%tmp%`} {
		if strings.HasPrefix(p, pre) {
			p = "%temp%" + p[len(pre):]
		}
	}
	return p
}

func (h *Host) addReadable(path, text string) {
	if h.readable == nil {
		h.readable = map[string]string{}
	}
	h.readable[normPath(path)] = text
}

// fileText returns the content a script reads from path: what it wrote
// there itself, or a file it can read back (its own source, its launcher).
func (h *Host) fileText(path string) (string, bool) {
	if t := h.textFile(path); t != "" {
		return t, true
	}
	if t, ok := h.readable[normPath(path)]; ok {
		return t, true
	}
	return "", false
}

// FileText returns what the script reads from path (see fileText).
func (h *Host) FileText(path string) (string, bool) { return h.fileText(path) }

// SelfReads lists the files the script read back from the readable set,
// with the number of lines it took from each.
func (h *Host) SelfReads() map[string]int { return h.selfReads }

func (h *Host) noteRead(path string) {
	if _, ok := h.readable[normPath(path)]; !ok {
		return
	}
	if h.selfReads == nil {
		h.selfReads = map[string]int{}
	}
	h.selfReads[path]++
}

// wscriptArgs is the WScript.Arguments collection.
type wscriptArgs struct{ args []string }

func (o *wscriptArgs) TypeName() string { return "WshArguments" }
func (o *wscriptArgs) Get(n string) runtime.Value {
	switch strings.ToLower(n) {
	case "count", "length":
		return runtime.VInt(int64(len(o.args)))
	case "_items":
		var out []runtime.Value
		for _, a := range o.args {
			out = append(out, runtime.VString(a))
		}
		return runtime.VArray(out)
	}
	return runtime.VEmpty
}
func (o *wscriptArgs) Set(n string, v runtime.Value) {}
func (o *wscriptArgs) Call(n string, a []runtime.Value) runtime.Value {
	switch strings.ToLower(n) {
	case "", "item":
		if len(a) > 0 {
			if i, ok := a[0].CoerceInt(); ok && i >= 0 && int(i) < len(o.args) {
				return runtime.VString(o.args[i])
			}
		}
		return runtime.VEmpty
	case "unnamed", "named":
		return runtime.VObject(o)
	}
	return o.Get(n)
}
