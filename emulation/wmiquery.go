package emulation

import (
	"regexp"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// Simulated answers to WMI queries (InstancesOf, ExecQuery): a plausible,
// fixed Windows 10 machine. Loaders query services, the operating system or
// running processes before they pick the branch that runs the payload (a
// GuLoader stager builds "powershell" from the 7th letter of a service
// display name that contains "Windows"). Every query is recorded.

var wmiClasses = map[string][]map[string]runtime.Value{
	"win32_service": {
		wmiRow("Name", "WinDefend", "DisplayName", "Microsoft Defender Antivirus Service", "State", "Running", "StartMode", "Auto"),
		wmiRow("Name", "wuauserv", "DisplayName", "Windows Update", "State", "Running", "StartMode", "Manual"),
		wmiRow("Name", "EventLog", "DisplayName", "Windows Event Log", "State", "Running", "StartMode", "Auto"),
		wmiRow("Name", "Spooler", "DisplayName", "Print Spooler", "State", "Running", "StartMode", "Auto"),
	},
	"win32_operatingsystem": {
		wmiRow("Caption", "Microsoft Windows 10 Pro", "Version", "10.0.19045", "BuildNumber", "19045",
			"OSArchitecture", "64-bit", "CSName", "DESKTOP-USER", "Locale", "0409", "OSLanguage", 1033,
			"TotalVisibleMemorySize", 8388608, "LastBootUpTime", "20260115080000.000000+000"),
	},
	"win32_computersystem": {
		wmiRow("Name", "DESKTOP-USER", "Manufacturer", "Dell Inc.", "Model", "OptiPlex 7090", "Domain", "WORKGROUP",
			"UserName", `DESKTOP-USER\user`, "TotalPhysicalMemory", "8589934592", "NumberOfProcessors", 1, "NumberOfLogicalProcessors", 4),
	},
	"win32_process": {
		wmiRow("Name", "explorer.exe", "ProcessId", 4120, "ExecutablePath", `C:\Windows\explorer.exe`),
		wmiRow("Name", "svchost.exe", "ProcessId", 980, "ExecutablePath", `C:\Windows\System32\svchost.exe`),
	},
	"win32_networkadapter": {
		wmiRow("Name", "Intel(R) Ethernet Connection", "NetEnabled", true, "MACAddress", "3C:52:82:4A:7B:11"),
	},
	"win32_networkadapterconfiguration": {
		wmiRow("Description", "Intel(R) Ethernet Connection", "IPEnabled", true, "MACAddress", "3C:52:82:4A:7B:11"),
	},
	"win32_bios": {
		wmiRow("Manufacturer", "Dell Inc.", "SerialNumber", "7XK2LM3", "SMBIOSBIOSVersion", "1.14.0", "Version", "DELL   - 1072009"),
	},
	"win32_processor": {
		wmiRow("Name", "Intel(R) Core(TM) i5-10500 CPU @ 3.10GHz", "NumberOfCores", 4, "NumberOfLogicalProcessors", 4),
	},
	"win32_diskdrive": {
		wmiRow("Model", "SAMSUNG MZVLB512HBJQ", "Size", "512110190592"),
	},
	"antivirusproduct": {
		wmiRow("displayName", "Windows Defender", "productState", 397568),
	},
}

func wmiRow(kv ...any) map[string]runtime.Value {
	m := map[string]runtime.Value{}
	for i := 0; i+1 < len(kv); i += 2 {
		var v runtime.Value
		switch x := kv[i+1].(type) {
		case string:
			v = runtime.VString(x)
		case int:
			v = runtime.VInt(int64(x))
		case bool:
			v = runtime.VBool(x)
		}
		m[strings.ToLower(kv[i].(string))] = v
	}
	return m
}

var reWQLFrom = regexp.MustCompile(`(?i)\bfrom\s+([A-Za-z0-9_]+)`)
var reWQLWhere = regexp.MustCompile(`(?i)\bwhere\s+([A-Za-z0-9_]+)\s*=\s*'([^']*)'`)

// wmiQuery returns the simulated instances of a WQL query or class name.
func (h *Host) wmiQuery(query string) runtime.Value {
	h.recStr("wmi_query", query, nil)
	class := strings.TrimSpace(query)
	if m := reWQLFrom.FindStringSubmatch(query); m != nil {
		class = m[1]
	}
	rows := wmiClasses[strings.ToLower(class)]
	if m := reWQLWhere.FindStringSubmatch(query); m != nil {
		var keep []map[string]runtime.Value
		for _, r := range rows {
			if v, ok := r[strings.ToLower(m[1])]; ok && strings.EqualFold(v.CoerceString(), m[2]) {
				keep = append(keep, r)
			}
		}
		rows = keep
	}
	items := make([]runtime.Value, len(rows))
	for i, r := range rows {
		items[i] = runtime.VObject(&wmiInstance{class: class, props: r})
	}
	return runtime.VObject(&wmiSet{items: items})
}

// wmiSet is an SWbemObjectSet.
type wmiSet struct{ items []runtime.Value }

func (o *wmiSet) TypeName() string { return "SWbemObjectSet" }
func (o *wmiSet) Get(n string) runtime.Value {
	switch strings.ToLower(n) {
	case "count":
		return runtime.VInt(int64(len(o.items)))
	case "_items":
		return runtime.VArray(o.items)
	}
	return runtime.VEmpty
}
func (o *wmiSet) Set(n string, v runtime.Value) {}
func (o *wmiSet) Call(n string, a []runtime.Value) runtime.Value {
	switch strings.ToLower(n) {
	case "itemindex", "":
		if len(a) > 0 {
			if i, ok := a[0].CoerceInt(); ok && i >= 0 && int(i) < len(o.items) {
				return o.items[i]
			}
		}
		return runtime.VNothing
	}
	return o.Get(n)
}

// wmiInstance is one SWbemObject of a simulated query.
type wmiInstance struct {
	class string
	props map[string]runtime.Value
}

func (o *wmiInstance) TypeName() string { return o.class }
func (o *wmiInstance) Get(n string) runtime.Value {
	if v, ok := o.props[strings.ToLower(n)]; ok {
		return v
	}
	return runtime.VNull
}
func (o *wmiInstance) Set(n string, v runtime.Value)                  {}
func (o *wmiInstance) Call(n string, a []runtime.Value) runtime.Value { return o.Get(n) }
