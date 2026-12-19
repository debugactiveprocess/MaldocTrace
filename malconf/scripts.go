package malconf

import (
	"regexp"
	"strings"
)

// --- GuLoader, PowerShell stage ---------------------------------------------
//
// The script stage of a GuLoader chain is a PowerShell command that makes
// itself persistent (a Run value that reads the command back from a value
// under HKCU\SOFTWARE\AppDataLow, through an environment variable that holds
// the path of the 32-bit PowerShell), restarts itself in the 32-bit
// PowerShell under a headless conhost, and then reads a Base64 file from
// %APPDATA%: the bytes after a fixed offset are the next script, the bytes
// before it are the shellcode that script runs.

type guLoaderPS struct{}

func (guLoaderPS) Name() string { return "guloader_powershell" }

var (
	reGuOffset = regexp.MustCompile(`(?i)\.GetString\(\s*\$\w+\s*,\s*(\d{3,9})\s*,\s*\$\w+\.Length\s*-\s*(\d{3,9})\s*\)`)
	reGuFile   = regexp.MustCompile(`(?i)Join-Path\s+\$env:AppData\s+\$(\w+)`)
	reGuRun    = regexp.MustCompile(`(?i)CurrentVersion\\Run['"]?\s+-Name\s+['"]?([\w.-]+)`)
	reGuEnv    = regexp.MustCompile(`(?i)HKCU:\\Environment['"]?\s+-Name\s+['"]?([\w.-]+)`)
	reGuStore  = regexp.MustCompile(`(?i)(HKCU:\\SOFTWARE\\[\w\\]+?)['"]?\s+-Name\s+['"]?([\w.-]+)\s+-Value\s+\$\w+\s+-PropertyType\s+ExpandString`)
)

func (guLoaderPS) Extract(s Stage) *Config {
	if !strings.EqualFold(s.Language, "PowerShell") {
		return nil
	}
	t := s.Text
	low := strings.ToLower(t)
	off := reGuOffset.FindStringSubmatch(t)
	if off == nil || off[1] != off[2] || !strings.Contains(low, "frombase64string") || !strings.Contains(low, "readalltext") {
		return nil
	}
	file := reGuFile.FindStringSubmatch(t)
	if file == nil {
		return nil
	}
	c := &Config{Family: "GuLoader", Confidence: Medium, Settings: map[string]string{
		"stage":         "PowerShell loader",
		"script_offset": off[1],
	}}
	if name := psStringVar(t, file[1]); name != "" {
		c.InstallPath = `%APPDATA%\` + name
		c.Settings["payload_file"] = c.InstallPath
	}
	c.Notes = append(c.Notes, "the file is Base64; its bytes before script_offset are the shellcode, the bytes after it the script that runs the shellcode")
	specific := 0
	if m := reGuRun.FindStringSubmatch(t); m != nil {
		c.Persistence = append(c.Persistence, `registry run value: HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\`+m[1])
		specific++
	}
	for _, m := range reGuStore.FindAllStringSubmatch(t, -1) {
		if strings.Contains(strings.ToLower(m[1]), `currentversion\run`) {
			continue
		}
		c.Persistence = append(c.Persistence, "command stored in registry value: "+strings.Replace(m[1], "HKCU:", "HKCU", 1)+`\`+m[2])
		specific++
	}
	if m := reGuEnv.FindStringSubmatch(t); m != nil {
		c.Persistence = append(c.Persistence, "user environment variable with the PowerShell path: "+m[1])
		c.Settings["environment_variable"] = m[1]
		specific++
	}
	if strings.Contains(low, "--headless") && strings.Contains(low, "conhost") {
		c.Settings["relaunch"] = "32-bit PowerShell under conhost.exe --headless"
		specific++
	}
	if specific >= 3 {
		c.Confidence = High
	}
	return c
}

// psStringVar returns the single-quoted literal assigned to $name.
func psStringVar(text, name string) string {
	re := regexp.MustCompile(`(?i)\$` + regexp.QuoteMeta(name) + `\s*=\s*'([^'\r\n]{1,260})'`)
	if m := re.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// --- PowerShell shellcode runner -------------------------------------------
//
// Not a family: the common script that downloads raw code, copies it into
// executable memory and starts a thread on it (the stager of Metasploit,
// Cobalt Strike, Sliver and others ends up here). The address it downloads
// from is where the implant comes from.

type psShellcodeRunner struct{}

func (psShellcodeRunner) Name() string { return "powershell_shellcode_runner" }

var (
	rePSDownload = regexp.MustCompile(`(?i)\.(DownloadData|DownloadString|OpenRead)\(\s*["'](https?://[^"'\s]{4,})["']\s*\)`)
	rePSAlloc    = regexp.MustCompile(`(?i)\bVirtualAlloc(?:Ex)?\b|\bNtAllocateVirtualMemory\b|\bVirtualProtect\b`)
	rePSRun      = regexp.MustCompile(`(?i)\bCreateThread\b|\bCreateRemoteThread\b|\bQueueUserAPC\b|\bCallWindowProc[AW]?\b|\bEnumSystemLocales[AW]?\b|GetDelegateForFunctionPointer`)
)

func (psShellcodeRunner) Extract(s Stage) *Config {
	if !strings.EqualFold(s.Language, "PowerShell") {
		return nil
	}
	alloc, run := rePSAlloc.FindString(s.Text), rePSRun.FindString(s.Text)
	if alloc == "" || run == "" {
		return nil
	}
	c := &Config{Family: "PowerShell shellcode runner", Confidence: Low, Settings: map[string]string{
		"memory":    alloc,
		"execution": run,
	}}
	seen := map[string]bool{}
	for _, m := range rePSDownload.FindAllStringSubmatch(s.Text, -1) {
		if !seen[m[2]] {
			seen[m[2]] = true
			c.Endpoints = append(c.Endpoints, endpointFromURL("download", m[2]))
		}
	}
	if len(c.Endpoints) == 0 {
		// The code is inside the script; without an address there is no
		// configuration to report.
		return nil
	}
	if strings.Contains(strings.ToLower(s.Text), "servercertificatevalidationcallback") {
		c.Settings["tls"] = "certificate validation disabled"
	}
	return c
}

var reURLParts = regexp.MustCompile(`(?i)^(https?|ftp)://([^/:?#\s]+)(?::(\d{1,5}))?`)

func endpointFromURL(role, u string) Endpoint {
	e := Endpoint{Role: role, URL: u}
	if m := reURLParts.FindStringSubmatch(u); m != nil {
		e.Protocol, e.Host = strings.ToLower(m[1]), strings.ToLower(m[2])
		for _, d := range m[3] {
			e.Port = e.Port*10 + int(d-'0')
		}
		if e.Port > 65535 {
			e.Port = 0
		}
	}
	return e
}
