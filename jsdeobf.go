package maldoctrace

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/payload"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

var (
	reJSHTTPObject = regexp.MustCompile(`(?i)\b(?:msxml2\.(?:server)?xmlhttp(?:\.\d\.\d)?|microsoft\.xmlhttp|winhttp\.winhttprequest(?:\.5\.1)?)\b`)
	reJSExec       = regexp.MustCompile(`(?i)\bwscript\.shell\b|\bshell\.application\b`)
	reJSRunner     = regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b|\bcmd(?:\.exe)?\s+/c\b|\bmshta\b|\bwscript\b|\bcscript\b|\brundll32\b|\bregsvr32\b`)
	reJSURL        = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>]+`)
)

// detectObfuscatorIO resolves the encoded string array of a JavaScript
// produced by obfuscator.io (HTA droppers, .js loaders), adds the script with
// the strings in place as a decoded payload, scans it for indicators, and
// reports a download-and-run script when the resolved strings show one.
func detectObfuscatorIO(r *report.Report, module, code string) {
	if !strings.Contains(code, "_0x") {
		return
	}
	res, ok := payload.ResolveObfuscatorIO(code)
	if !ok {
		return
	}
	sum := sha256.Sum256([]byte(res.Script))
	facts := []string{fmt.Sprintf("obfuscator.io string array: %d call sites resolved, array rotated by %d", res.Calls, res.Rotation)}
	enc := []string{"obfuscator.io string array"}
	if res.RC4 {
		facts = append(facts, "strings encoded with Base64 and RC4 (a key per call site)")
		enc = append(enc, "Base64", "RC4")
	}
	p := report.DecodedPayload{ID: fmt.Sprintf("payload-%d", len(r.DecodedPayloads)+1), Kind: "JavaScript with obfuscator.io strings resolved",
		Category: "script", Language: "JavaScript", Content: res.Script, Raw: []byte(res.Script), DerivedFrom: "module:" + module,
		Encoding: enc, Facts: facts, Depth: 1, Status: "decoded", Size: len(res.Script), SHA256: hex.EncodeToString(sum[:])}
	scanEvidence(r, strings.Join(res.Strings, "\n"), "decoded_payload", p.ID, report.Source{Module: module})
	r.DecodedPayloads = append(r.DecodedPayloads, p)

	all := strings.Join(res.Strings, "\n") + "\n" + code
	http := reJSHTTPObject.FindString(all)
	exec := reJSExec.FindString(all)
	runner := reJSRunner.FindString(strings.Join(res.Strings, "\n"))
	if http == "" || exec == "" || runner == "" {
		return
	}
	ev := []string{http, exec, runner}
	if u := reJSURL.FindString(all); u != "" {
		ev = append(ev, u)
	}
	addFinding(r, report.StaticFinding{Kind: "script_download_execute", Severity: "high", Location: "module " + module, Target: runner,
		Detail:   "obfuscated JavaScript downloads content with " + http + " and runs it through " + exec + " (" + runner + "); strings recovered from the obfuscator.io array",
		Evidence: ev})
}
