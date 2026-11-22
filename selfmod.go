package maldoctrace

import (
	"regexp"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/report"
)

// VBA project modification: macros that read or rewrite VBA code through the
// VBE object model (VBProject.VBComponents(...).CodeModule). Legitimate
// documents almost never do this; macro viruses use it to copy themselves
// into Normal.dotm (or Personal.xlsb) and into every document opened later,
// and polymorphic ones to decrypt their own body at run time.
var (
	reVBProject     = regexp.MustCompile(`(?i)\bvbproject\b`)
	reCodeWrite     = regexp.MustCompile(`(?i)\.\s*(insertlines|addfromstring|addfromfile|replaceline|deletelines)\b`)
	reComponentAdd  = regexp.MustCompile(`(?i)\bvbcomponents\b[^\r\n]*\.\s*(import|add)\b`)
	reCopyWrite     = regexp.MustCompile(`(?i)\.\s*(insertlines|addfromstring|addfromfile|import)\b`)
	reGlobalProject = regexp.MustCompile(`(?i)\bnormaltemplate\b|\bnormal\.dot[mx]?\b|\bpersonal\.xls[bm]?\b|\bxlstart\b`)
	reSecurityOff   = regexp.MustCompile(`(?i)\boptions\s*\.\s*(virusprotection|savenormalprompt|confirmconversions)\s*=\s*(false|0)\b|\baccessvbom\b|\benablecancelkey\s*=\s*(wdcanceldisabled|xldisabled|0)\b`)
)

// codeModification is the evidence found in one piece of VBA source.
type codeModification struct {
	writes   []string // distinct CodeModule write methods
	copies   bool     // code inserted or imported (not only rewritten)
	global   bool     // the global template / personal workbook is a target
	security []string // macro-security or user-interrupt settings turned off
}

func scanCodeModification(code string) (codeModification, bool) {
	var cm codeModification
	if !reVBProject.MatchString(code) {
		return cm, false
	}
	seen := map[string]bool{}
	for _, m := range reCodeWrite.FindAllStringSubmatch(code, -1) {
		k := strings.ToLower(m[1])
		if !seen[k] {
			seen[k] = true
			cm.writes = append(cm.writes, k)
		}
	}
	for _, m := range reComponentAdd.FindAllStringSubmatch(code, -1) {
		k := "vbcomponents." + strings.ToLower(m[1])
		if !seen[k] {
			seen[k] = true
			cm.writes = append(cm.writes, k)
		}
	}
	if len(cm.writes) == 0 {
		return cm, false
	}
	cm.copies = reCopyWrite.MatchString(code) || reComponentAdd.MatchString(code)
	cm.global = reGlobalProject.MatchString(code)
	seenSec := map[string]bool{}
	for _, s := range reSecurityOff.FindAllString(code, -1) {
		s = strings.Join(strings.Fields(s), " ")
		if !seenSec[strings.ToLower(s)] {
			seenSec[strings.ToLower(s)] = true
			cm.security = append(cm.security, s)
		}
	}
	return cm, true
}

// detectCodeModification adds a finding for VBA code that rewrites a VBA
// project. source says where the code came from ("module source" or "code
// revealed during emulation"), so a finding on decrypted code is distinct
// from one on the stored source.
func detectCodeModification(r *report.Report, module, code, source string) {
	cm, ok := scanCodeModification(code)
	if !ok {
		return
	}
	ev := append([]string{}, cm.writes...)
	ev = append(ev, cm.security...)
	if cm.copies && cm.global {
		detail := "macro writes VBA code into the global template (Normal.dotm / Personal.xlsb) through the VBE object model, so every document opened afterwards is infected: macro virus self-replication (" + source + ")"
		if len(cm.security) > 0 {
			detail += "; it also turns off macro protection prompts"
		}
		addFinding(r, report.StaticFinding{Kind: "vba_self_replication", Severity: "high", Location: "module " + module, Detail: detail, Evidence: ev})
		return
	}
	// Writing code through the VBE is also what legitimate tools do (Oracle
	// Web ADI copies its modules into the workbooks it creates, form
	// generators build UserForms): on its own it is only a weak signal.
	detail := "macro writes VBA code through the VBE object model (VBProject/CodeModule): used by self-decrypting macros and macro viruses, but also by legitimate tools that generate or copy code (" + source + ")"
	if cm.global {
		detail += "; it also reaches the global template"
	}
	addFinding(r, report.StaticFinding{Kind: "vba_code_modification", Severity: "low", Location: "module " + module, Detail: detail, Evidence: ev})
}
