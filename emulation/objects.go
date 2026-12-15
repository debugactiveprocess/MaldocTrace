package emulation

import (
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

func (h *Host) rec(t string, args []runtime.Value, extra map[string]string) {
	res := make([]string, len(args))
	for i, a := range args {
		res[i] = a.CoerceString()
	}
	h.Record(&runtime.Event{Type: t, Raw: res, Resolved: res, Simulated: true, Extra: extra})
}

func (h *Host) recStr(t string, s string, extra map[string]string) {
	h.Record(&runtime.Event{Type: t, Raw: []string{s}, Resolved: []string{s}, Simulated: true, Extra: extra})
}

type wshShell struct{ h *Host }

func (o *wshShell) TypeName() string { return "WScript.Shell" }
func (o *wshShell) Get(name string) runtime.Value {
	if strings.EqualFold(name, "Environment") {
		return runtime.VObject(&wshEnvironment{h: o.h})
	}
	return runtime.VEmpty
}
func (o *wshShell) Set(name string, v runtime.Value) {}
func (o *wshShell) Call(name string, args []runtime.Value) runtime.Value {
	switch strings.ToLower(name) {
	case "run":
		o.h.recStr("wscript_shell_run", argString(args, 0), nil)
		return runtime.VInt(0)
	case "exec":
		o.h.recStr("wscript_shell_exec", argString(args, 0), nil)
		return runtime.VObject(&execProcess{h: o.h})
	case "specialfolders":
		name := argString(args, 0)
		o.h.recStr("special_folder", name, nil)
		return runtime.VString(specialFolder(name))
	case "expandenvironmentstrings":
		s := argString(args, 0)
		o.h.recStr("expand_environment", s, nil)
		return runtime.VString(s)
	case "regread":
		o.h.recStr("registry_read", argString(args, 0), nil)
		return runtime.VString("")
	case "regwrite":
		o.h.rec("registry_write", args, nil)
		return runtime.VEmpty
	case "regdelete":
		o.h.recStr("registry_delete", argString(args, 0), nil)
		return runtime.VEmpty
	case "popup":
		o.h.recStr("wscript_popup", argString(args, 0), nil)
		return runtime.VInt(0)
	case "sendkeys":
		o.h.recStr("wscript_sendkeys", argString(args, 0), nil)
		return runtime.VEmpty
	case "environment":
		// shell.Environment("PROCESS")
		return runtime.VObject(&wshEnvironment{h: o.h})
	}
	return runtime.VUnknown
}

type wshEnvironment struct{ h *Host }

func (o *wshEnvironment) TypeName() string { return "WshEnvironment" }
func (o *wshEnvironment) Get(name string) runtime.Value {
	o.h.recStr("environ_read", name, nil)
	return runtime.VString("")
}
func (o *wshEnvironment) Set(name string, v runtime.Value) {}
func (o *wshEnvironment) Call(name string, args []runtime.Value) runtime.Value {
	switch strings.ToLower(name) {
	case "", "item":
		// env("TEMP"): the variable stays symbolic, as with
		// ExpandEnvironmentStrings, unless the script set it.
		v := argString(args, 0)
		o.h.recStr("environ_read", v, nil)
		if set, ok := o.h.envVars[strings.ToLower(v)]; ok {
			return runtime.VString(set)
		}
		return runtime.VString("%" + v + "%")
	case "remove":
		delete(o.h.envVars, strings.ToLower(argString(args, 0)))
		return runtime.VEmpty
	case "count", "length":
		return runtime.VInt(int64(len(o.h.envVars)))
	}
	return runtime.VUnknown
}

// SetIndexed implements env("NAME") = value.
func (o *wshEnvironment) SetIndexed(args []runtime.Value, v runtime.Value) {
	name := argString(args, 0)
	if o.h.envVars == nil {
		o.h.envVars = map[string]string{}
	}
	if len(o.h.envVars) < 1024 {
		o.h.envVars[strings.ToLower(name)] = v.CoerceString()
	}
	o.h.recStr("environ_write", name+"="+v.CoerceString(), nil)
}

type wshNetwork struct{ h *Host }

func (o *wshNetwork) TypeName() string { return "WshNetwork" }
func (o *wshNetwork) Get(name string) runtime.Value {
	o.h.recStr("network_property", name, nil)
	return runtime.VString("")
}
func (o *wshNetwork) Set(name string, v runtime.Value) {}
func (o *wshNetwork) Call(name string, args []runtime.Value) runtime.Value {
	return runtime.VUnknown
}

type execProcess struct{ h *Host }

func (o *execProcess) TypeName() string { return "Exec" }
func (o *execProcess) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "stdout", "stderr":
		return runtime.VObject(&textStream{h: o.h})
	case "status", "exitcode":
		return runtime.VInt(0)
	}
	return runtime.VEmpty
}
func (o *execProcess) Set(name string, v runtime.Value) {}
func (o *execProcess) Call(name string, args []runtime.Value) runtime.Value {
	return runtime.VUnknown
}

// fso simulates Scripting.FileSystemObject.
type fso struct{ h *Host }

func (o *fso) TypeName() string { return "FileSystemObject" }
func (o *fso) Get(name string) runtime.Value {
	// Methods without arguments are often written without parentheses
	// (fso.GetTempName), which reads them as properties.
	if strings.EqualFold(name, "gettempname") {
		return o.Call(name, nil)
	}
	return runtime.VEmpty
}
func (o *fso) Set(name string, v runtime.Value) {}
func (o *fso) Call(name string, args []runtime.Value) runtime.Value {
	switch strings.ToLower(name) {
	case "fileexists":
		o.h.recStr("file_exists", argString(args, 0), nil)
		return runtime.VBool(o.h.fileExists(argString(args, 0)))
	case "folderexists":
		o.h.recStr("folder_exists", argString(args, 0), nil)
		return runtime.VBool(o.h.folderExists(argString(args, 0)))
	case "getfile", "getfolder":
		o.h.recStr("get_file", argString(args, 0), nil)
		return runtime.VObject(&folderObject{h: o.h, path: argString(args, 0)})
	case "opentextfile", "createtextfile":
		o.h.recStr("file_open", argString(args, 0), nil)
		ts := &textStream{h: o.h, path: argString(args, 0)}
		if strings.EqualFold(name, "opentextfile") {
			// IOMode 1 (ForReading) is the default.
			if mode, ok := argInt(args, 1); !ok || mode == 1 {
				ts.reader = true
				ts.text, _ = o.h.fileText(ts.path)
			}
		}
		if !ts.reader {
			o.h.markFile(ts.path, true)
		}
		return runtime.VObject(ts)
	case "copyfile":
		o.h.rec("file_copy", args, nil)
		o.h.copyFile(argString(args, 0), argString(args, 1), false)
		return runtime.VEmpty
	case "movefile":
		o.h.rec("file_move", args, nil)
		o.h.copyFile(argString(args, 0), argString(args, 1), true)
		return runtime.VEmpty
	case "deletefile":
		o.h.rec("file_delete", args, nil)
		o.h.markFile(argString(args, 0), false)
		return runtime.VEmpty
	case "deletefolder":
		o.h.rec("folder_delete", args, nil)
		return runtime.VEmpty
	case "copyfolder":
		o.h.rec("folder_copy", args, nil)
		return runtime.VEmpty
	case "createfolder":
		o.h.rec("folder_create", args, nil)
		o.h.markFolder(argString(args, 0))
		return runtime.VEmpty
	case "buildpath":
		return runtime.VString(argString(args, 0) + "\\" + argString(args, 1))
	case "getspecialfolder":
		return runtime.VString("%TEMP%")
	case "getparentfoldername", "getfilename", "getbasename", "getextensionname", "getabsolutepathname":
		return runtime.VString(fsoPathPart(strings.ToLower(name), argString(args, 0)))
	case "gettempname":
		// Windows returns a bare name such as "radB93F1.tmp".
		return runtime.VString("rad5F3A1.tmp")
	case "driveexists":
		return runtime.VBool(false)
	}
	return runtime.VUnknown
}

// __EMU_OBJECTS2__

// fsoPathPart implements the FileSystemObject path helpers on Windows paths.
func fsoPathPart(method, p string) string {
	p = strings.TrimRight(p, `\/`)
	i := strings.LastIndexAny(p, `\/`)
	base := p[i+1:]
	switch method {
	case "getparentfoldername":
		if i < 0 {
			return ""
		}
		return p[:i]
	case "getfilename":
		return base
	case "getbasename":
		if j := strings.LastIndexByte(base, '.'); j > 0 {
			return base[:j]
		}
		return base
	case "getextensionname":
		if j := strings.LastIndexByte(base, '.'); j >= 0 {
			return base[j+1:]
		}
		return ""
	}
	return p
}

// specialFolders maps WshShell.SpecialFolders names to the paths reported
// for them, written with environment variables like the other simulated
// paths.
var specialFolders = map[string]string{
	"desktop":           `%USERPROFILE%\Desktop`,
	"alluserdesktop":    `%PUBLIC%\Desktop`,
	"startup":           `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`,
	"allusersstartup":   `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup`,
	"startmenu":         `%APPDATA%\Microsoft\Windows\Start Menu`,
	"allusersstartmenu": `%ProgramData%\Microsoft\Windows\Start Menu`,
	"programs":          `%APPDATA%\Microsoft\Windows\Start Menu\Programs`,
	"allusersprograms":  `%ProgramData%\Microsoft\Windows\Start Menu\Programs`,
	"mydocuments":       `%USERPROFILE%\Documents`,
	"appdata":           `%APPDATA%`,
	"localappdata":      `%LOCALAPPDATA%`,
	"templates":         `%APPDATA%\Microsoft\Windows\Templates`,
	"favorites":         `%USERPROFILE%\Favorites`,
	"fonts":             `%WINDIR%\Fonts`,
	"recent":            `%APPDATA%\Microsoft\Windows\Recent`,
	"sendto":            `%APPDATA%\Microsoft\Windows\SendTo`,
	"nethood":           `%APPDATA%\Microsoft\Windows\Network Shortcuts`,
	"printhood":         `%APPDATA%\Microsoft\Windows\Printer Shortcuts`,
}

func specialFolder(name string) string {
	if p, ok := specialFolders[strings.ToLower(strings.TrimSpace(name))]; ok {
		return p
	}
	return ""
}
