// Package attack maps what MaldocTrace reports (static findings and
// recovered commands) to MITRE ATT&CK techniques. Only mappings that hold
// for every report of a kind are listed: a finding with no clear technique
// gets none rather than a guess.
package attack

import (
	"regexp"
	"sort"
	"strings"
)

// Names gives the technique (or sub-technique) name of each ID used here.
var Names = map[string]string{
	"T1027":     "Obfuscated Files or Information",
	"T1027.009": "Obfuscated Files or Information: Embedded Payloads",
	"T1027.010": "Obfuscated Files or Information: Command Obfuscation",
	"T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
	"T1036":     "Masquerading",
	"T1036.007": "Masquerading: Double File Extension",
	"T1047":     "Windows Management Instrumentation",
	"T1053.005": "Scheduled Task/Job: Scheduled Task",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.001": "Command and Scripting Interpreter: PowerShell",
	"T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
	"T1059.005": "Command and Scripting Interpreter: Visual Basic",
	"T1059.007": "Command and Scripting Interpreter: JavaScript",
	"T1071.001": "Application Layer Protocol: Web Protocols",
	"T1095":     "Non-Application Layer Protocol",
	"T1105":     "Ingress Tool Transfer",
	"T1127.001": "Trusted Developer Utilities Proxy Execution: MSBuild",
	"T1137.001": "Office Application Startup: Office Template Macros",
	"T1140":     "Deobfuscate/Decode Files or Information",
	"T1197":     "BITS Jobs",
	"T1202":     "Indirect Command Execution",
	"T1203":     "Exploitation for Client Execution",
	"T1204.001": "User Execution: Malicious Link",
	"T1204.002": "User Execution: Malicious File",
	"T1216":     "System Script Proxy Execution",
	"T1218.001": "System Binary Proxy Execution: Compiled HTML File",
	"T1218.003": "System Binary Proxy Execution: CMSTP",
	"T1218.004": "System Binary Proxy Execution: InstallUtil",
	"T1218.005": "System Binary Proxy Execution: Mshta",
	"T1218.007": "System Binary Proxy Execution: Msiexec",
	"T1218.008": "System Binary Proxy Execution: Odbcconf",
	"T1218.009": "System Binary Proxy Execution: Regsvcs/Regasm",
	"T1218.010": "System Binary Proxy Execution: Regsvr32",
	"T1218.011": "System Binary Proxy Execution: Rundll32",
	"T1221":     "Template Injection",
	"T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
	"T1553.005": "Subvert Trust Controls: Mark-of-the-Web Bypass",
	"T1559.002": "Inter-Process Communication: Dynamic Data Exchange",
	"T1564":     "Hide Artifacts",
	"T1564.003": "Hide Artifacts: Hidden Window",
	"T1564.007": "Hide Artifacts: VBA Stomping",
}

// findings maps static finding kinds to techniques.
var findings = map[string][]string{
	"template_injection":      {"T1221"},
	"external_ole":            {"T1203"},
	"ole_link":                {"T1203"},
	"browser_object_url":      {"T1203"},
	"equation_editor_exploit": {"T1203"},
	"dde":                     {"T1559.002"},
	"embedded_ole":            {"T1027.009"},
	"embedded_script":         {"T1027.009"},
	"embedded_executable":     {"T1027.009"},
	"onenote_embedded_file":   {"T1027.009"},
	"onenote_encrypted_data":  {"T1027.013"},
	"embedded_disk_image":     {"T1027.009", "T1553.005"},
	"hidden_macrosheet":       {"T1564"},
	"xlm_auto_open":           {"T1059"},
	"hidden_vba_module":       {"T1564"},
	"vba_stomping":            {"T1564.007"},
	"vba_self_replication":    {"T1137.001"},
	"vba_code_modification":   {"T1027"},
	"self_read_payload":       {"T1027"},
	"script_download_execute": {"T1105", "T1059.007"},
	"hyperlink":               {"T1204.001"},
	"qr_code_lure":            {"T1204.001"},
	"lnk_command":             {"T1204.002"},
	"lnk_padded_arguments":    {"T1027"},
	"lnk_long_arguments":      {"T1027"},
	"lnk_icon_spoofing":       {"T1036"},
	"lnk_target_mismatch":     {"T1036"},
	"lnk_double_extension":    {"T1036.007"},
	"lnk_remote_target":       {"T1204.002"},
	"lnk_overlay":             {"T1027.009"},
	"lnk_minimized":           {"T1564.003"},
	"pdf_javascript":          {"T1059.007"},
	"pdf_js_exploit":          {"T1203", "T1059.007"},
	"pdf_launch":              {"T1204.002"},
	"pdf_auto_action":         {"T1204.001"},
	"pdf_link_lure":           {"T1204.001"},
	"pdf_payload_link":        {"T1204.001"},
	"pdf_embedded_file":       {"T1027.009"},
	"reverse_http":            {"T1071.001"},
	"reverse_https":           {"T1071.001"},
	"reverse_tcp":             {"T1095"},
}

// ForFinding returns the techniques of a static finding kind.
func ForFinding(kind string) []string {
	return append([]string(nil), findings[kind]...)
}

var commandRules = []struct {
	re  *regexp.Regexp
	ids []string
}{
	{regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b`), []string{"T1059.001"}},
	{regexp.MustCompile(`(?i)(?:^|[\s\\/"])cmd(?:\.exe)?\b|%comspec%`), []string{"T1059.003"}},
	{regexp.MustCompile(`(?i)\b[wc]script(?:\.exe)?\b[^|&]*\.(?:js|jse)\b`), []string{"T1059.007"}},
	{regexp.MustCompile(`(?i)\b[wc]script(?:\.exe)?\b[^|&]*\.(?:vbs|vbe|wsf|wsh)\b|//e:vbscript`), []string{"T1059.005"}},
	{regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b`), []string{"T1218.005"}},
	{regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b`), []string{"T1218.011"}},
	{regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b`), []string{"T1218.010"}},
	{regexp.MustCompile(`(?i)\bmsiexec(?:\.exe)?\b`), []string{"T1218.007"}},
	{regexp.MustCompile(`(?i)\bhh(?:\.exe)?\s`), []string{"T1218.001"}},
	{regexp.MustCompile(`(?i)\bcmstp(?:\.exe)?\b`), []string{"T1218.003"}},
	{regexp.MustCompile(`(?i)\binstallutil(?:\.exe)?\b`), []string{"T1218.004"}},
	{regexp.MustCompile(`(?i)\bodbcconf(?:\.exe)?\b`), []string{"T1218.008"}},
	{regexp.MustCompile(`(?i)\breg(?:svcs|asm)(?:\.exe)?\b`), []string{"T1218.009"}},
	{regexp.MustCompile(`(?i)\bmsbuild(?:\.exe)?\b`), []string{"T1127.001"}},
	{regexp.MustCompile(`(?i)\bwinrm\.(?:cmd|vbs)\b|\bpubprn\.vbs\b|\bsyncappvpublishingserver\b`), []string{"T1216"}},
	{regexp.MustCompile(`(?i)\bconhost(?:\.exe)?\s+--headless\b|\bforfiles(?:\.exe)?\b|\bpcalua(?:\.exe)?\b|\bssh(?:\.exe)?\b.*localcommand`), []string{"T1202"}},
	{regexp.MustCompile(`(?i)\bwmic(?:\.exe)?\b`), []string{"T1047"}},
	{regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b.*-(?:url)?cache\b|\bcertutil(?:\.exe)?\b.*-urlcache\b`), []string{"T1105"}},
	{regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b.*-decode(?:hex)?\b`), []string{"T1140"}},
	{regexp.MustCompile(`(?i)\bbitsadmin(?:\.exe)?\b|\bstart-bitstransfer\b`), []string{"T1197"}},
	{regexp.MustCompile(`(?i)\bcurl(?:\.exe)?\s|\bwget\s|\binvoke-webrequest\b|\biwr\s|\binvoke-restmethod\b|\birm\s|\bdownloadstring\b|\bdownloadfile\b|\bdownloaddata\b|\bnet\.webclient\b`), []string{"T1105"}},
	{regexp.MustCompile(`(?i)\bschtasks(?:\.exe)?\b|\bregister-scheduledtask\b`), []string{"T1053.005"}},
	{regexp.MustCompile(`(?i)\\currentversion\\run(?:once)?\b`), []string{"T1547.001"}},
	{regexp.MustCompile(`(?i)\s-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[a-z0-9+/=]{16,}`), []string{"T1027.010"}},
	{regexp.MustCompile(`(?i)-w(?:indowstyle)?\s+(?:h|hid|hidden|1)\b`), []string{"T1564.003"}},
}

// ForCommand returns the techniques a command line uses. receiver is the
// object that launched it (WMI process creation adds T1047).
func ForCommand(cmdline, receiver string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ids []string) {
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if strings.Contains(strings.ToLower(receiver), "win32_process") || strings.Contains(strings.ToLower(receiver), "wmi") {
		add([]string{"T1047"})
	}
	for _, r := range commandRules {
		if r.re.MatchString(cmdline) {
			add(r.ids)
		}
	}
	sort.Strings(out)
	return out
}
