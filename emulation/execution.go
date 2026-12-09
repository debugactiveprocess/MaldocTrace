package emulation

import (
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
	"strings"
)

type shellApplication struct{ h *Host }

func (o *shellApplication) TypeName() string { return "Shell.Application" }
func (o *shellApplication) Get(n string) runtime.Value {
	return runtime.NewUnknown("unsupported Shell.Application property " + n)
}
func (o *shellApplication) Set(n string, v runtime.Value) {}
func (o *shellApplication) Call(n string, a []runtime.Value) runtime.Value {
	if strings.EqualFold(n, "ShellExecute") || strings.EqualFold(n, "Open") || strings.EqualFold(n, "Explore") {
		o.h.rec("shell_execute", a, nil)
		return runtime.VEmpty
	}
	return runtime.VUnknown
}

type wmiObject struct {
	h       *Host
	process bool
}

func (o *wmiObject) TypeName() string {
	if o.process {
		return "Win32_Process"
	}
	return "WMI.Services"
}
func (o *wmiObject) Get(n string) runtime.Value {
	return runtime.NewUnknown("unsupported WMI property " + n)
}
func (o *wmiObject) Set(n string, v runtime.Value) {}
func (o *wmiObject) Call(n string, a []runtime.Value) runtime.Value {
	if !o.process && strings.EqualFold(n, "Get") && strings.EqualFold(argString(a, 0), "Win32_Process") {
		return runtime.VObject(&wmiObject{h: o.h, process: true})
	}
	if !o.process && strings.EqualFold(n, "Get") && argString(a, 0) != "" {
		// Another class (Win32_ProcessStartup...): an instance whose
		// properties the script fills in.
		return runtime.VObject(&wmiParams{h: o.h, class: argString(a, 0)})
	}
	if o.process && strings.EqualFold(n, "Create") {
		o.h.rec("wmi_process_create", a, nil)
		return runtime.VInt(0)
	}
	if o.process {
		switch strings.ToLower(n) {
		case "methods_":
			// Methods_("Create").InParameters.SpawnInstance_()
			return runtime.VObject(&wmiParams{h: o.h, class: "Win32_Process.Create"})
		case "execmethod_":
			// ExecMethod_("Create", params): the command line is a
			// property of the input parameters object.
			if strings.EqualFold(argString(a, 0), "Create") && len(a) > 1 {
				if p, ok := a[1].Obj.(*wmiParams); ok {
					args := []runtime.Value{p.prop("commandline")}
					if cwd := p.prop("currentdirectory"); !cwd.IsEmpty() {
						args = append(args, cwd)
					}
					o.h.rec("wmi_process_create", args, nil)
					return runtime.VObject(&wmiParams{h: o.h, class: "__PARAMETERS", props: map[string]runtime.Value{"returnvalue": runtime.VInt(0), "processid": runtime.VInt(4242)}})
				}
			}
			o.h.rec("wmi_process_create", a[min(1, len(a)):], nil)
			return runtime.VObject(&wmiParams{h: o.h, class: "__PARAMETERS"})
		}
	}
	if !o.process {
		switch strings.ToLower(n) {
		case "instancesof", "execquery":
			return o.h.wmiQuery(argString(a, 0))
		}
	}
	return runtime.VUnknown
}

// wmiLocator is WbemScripting.SWbemLocator: ConnectServer returns the
// same services object as GetObject("winmgmts:...").
type wmiLocator struct{ h *Host }

func (o *wmiLocator) TypeName() string { return "SWbemLocator" }
func (o *wmiLocator) Get(n string) runtime.Value {
	return runtime.NewUnknown("unsupported SWbemLocator property " + n)
}
func (o *wmiLocator) Set(n string, v runtime.Value) {}
func (o *wmiLocator) Call(n string, a []runtime.Value) runtime.Value {
	if strings.EqualFold(n, "ConnectServer") {
		o.h.recStr("wmi_connect", argString(a, 1), nil)
		return runtime.VObject(&wmiObject{h: o.h})
	}
	return runtime.VUnknown
}

// wmiParams is a WMI object whose properties the script sets: a
// Win32_ProcessStartup instance, or the input parameters of a method.
type wmiParams struct {
	h     *Host
	class string
	props map[string]runtime.Value
}

func (o *wmiParams) TypeName() string { return "SWbemObject" }
func (o *wmiParams) prop(n string) runtime.Value {
	if v, ok := o.props[strings.ToLower(n)]; ok {
		return v
	}
	return runtime.VEmpty
}
func (o *wmiParams) Get(n string) runtime.Value {
	switch strings.ToLower(n) {
	case "inparameters", "spawninstance_":
		return runtime.VObject(&wmiParams{h: o.h, class: o.class})
	}
	if v, ok := o.props[strings.ToLower(n)]; ok {
		return v
	}
	return runtime.VEmpty
}
func (o *wmiParams) Set(n string, v runtime.Value) {
	if o.props == nil {
		o.props = map[string]runtime.Value{}
	}
	if len(o.props) < 64 {
		o.props[strings.ToLower(n)] = v
	}
}
func (o *wmiParams) Call(n string, a []runtime.Value) runtime.Value {
	switch strings.ToLower(n) {
	case "spawninstance_", "inparameters":
		return runtime.VObject(&wmiParams{h: o.h, class: o.class})
	}
	return o.Get(n)
}
