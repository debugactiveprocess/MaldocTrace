package maldoctrace

import (
	"context"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/debugactiveprocess/MaldocTrace/lnk"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

// shortcutLaunchers are programs a malicious shortcut starts to reach the
// next stage; a shortcut to one of them is a command, not a file link.
var shortcutLaunchers = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true, "mshta.exe": true, "wscript.exe": true,
	"cscript.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "msiexec.exe": true, "conhost.exe": true,
	"forfiles.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "curl.exe": true, "hh.exe": true,
	"wmic.exe": true, "schtasks.exe": true, "cmstp.exe": true, "msbuild.exe": true, "installutil.exe": true,
	"regasm.exe": true, "regsvcs.exe": true, "msxsl.exe": true, "odbcconf.exe": true, "pcalua.exe": true,
	"explorer.exe": true, "finger.exe": true, "ftp.exe": true, "tar.exe": true, "expand.exe": true,
	"bash.exe": true, "wsl.exe": true, "scriptrunner.exe": true, "syncappvpublishingserver.exe": true,
	"ssh.exe": true, "scp.exe": true, "certreq.exe": true, "esentutl.exe": true, "desktopimgdownldr.exe": true,
	"msdt.exe": true, "control.exe": true, "presentationhost.exe": true, "ieexec.exe": true, "mavinject.exe": true,
	"replace.exe": true, "xcopy.exe": true, "robocopy.exe": true, "cipher.exe": true, "attrib.exe": true,
	"mmc.exe": true, "msconfig.exe": true, "appinstaller.exe": true, "winget.exe": true, "node.exe": true,
	"python.exe": true, "pythonw.exe": true, "java.exe": true, "javaw.exe": true, "autoit3.exe": true,
}

// envPrograms are environment variables that name a program.
var envPrograms = map[string]string{"%comspec%": "cmd.exe"}

// shortcutScriptExts are targets Windows runs through a script host.
var shortcutScriptExts = []string{".hta", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".bat", ".cmd", ".ps1", ".scr", ".cpl", ".msi", ".url", ".library-ms", ".search-ms"}

// lureIcons are icon sources that make a shortcut look like a document or
// a browser link.
var lureIcons = []string{".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg",
	".png", ".html", ".htm", ".zip", "msedge.exe", "chrome.exe", "firefox.exe", "iexplore.exe", "acrord32.exe",
	"acrobat.exe", "winword.exe", "excel.exe", "powerpnt.exe", "notepad.exe", "imageres.dll", "shell32.dll", "moricons.dll"}

// lureExts are document extensions placed before ".lnk" in a file name.
var lureExts = []string{".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png", ".mp4", ".html", ".zip", ".rar"}

// Thresholds for argument tricks: the Properties dialog shows the target
// and the start of the arguments in a 260-character field.
const (
	lnkPaddingRun   = 32
	lnkLongArgs     = 1024
	lnkMinOverlay   = 16
	lnkChildOverlay = 64
)

func winBase(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if prog, ok := envPrograms[strings.ToLower(p)]; ok {
		return prog
	}
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

func timeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// analyzeShortcut reports a Windows shortcut: its command, its metadata
// and the tricks used to hide what it runs. The command is analysed like
// an emulated one (PowerShell deobfuscation, -EncodedCommand, indicators).
func analyzeShortcut(ctx context.Context, r *report.Report, data []byte, opts Options) {
	r.Format = "Windows shortcut (LNK)"
	r.Macros = "absent"
	r.Checks = append(r.Checks, "Windows shortcut (MS-SHLLINK)")
	l, err := lnk.Parse(data)
	if err != nil {
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "shortcut not parsed: " + err.Error()})
		return
	}
	for _, n := range l.Notes {
		r.Status = "partial"
		r.Diagnostics = append(r.Diagnostics, report.Diagnostic{Severity: "warning", Stage: "extract", Message: "shortcut: " + n})
	}
	// The target: the first well-formed path, unless another recorded
	// path is a launcher. A crafted link points its ID list at a decoy
	// document and keeps the program in another field; the arguments
	// belong to the program.
	cands := l.Candidates()
	targetPath := l.Target()
	for _, c := range cands {
		if shortcutLaunchers[winBase(c.Path)] {
			targetPath = c.Path
			break
		}
	}
	sc := &report.Shortcut{
		CommandLine: lnk.CommandLine(targetPath, l.Arguments), Target: targetPath, Arguments: l.Arguments, WorkingDir: l.WorkingDir,
		RelativePath: l.RelativePath, Description: l.Name, IconLocation: l.IconPath(), IconIndex: l.IconIndex,
		ShowCommand: l.ShowCommandName(), EnvTarget: l.EnvTarget, IDListPath: l.IDListPath, IDList: l.IDList,
		LocalBasePath: joinLinkPath(l.LocalBasePath, l.CommonPathSuffix), NetworkShare: l.NetworkShare,
		DriveType: l.DriveType, DriveSerial: l.DriveSerial, VolumeLabel: l.VolumeLabel,
		TargetCreated: timeString(l.Created), TargetModified: timeString(l.Modified), TargetAccessed: timeString(l.Accessed),
		TargetSize: l.FileSize, MachineID: l.MachineID, FileDroid: l.FileDroid, VolumeDroid: l.VolumeDroid,
		DroidMAC: l.DroidMAC(), KnownFolderID: l.KnownFolderID, DarwinID: l.DarwinID,
		Flags: l.FlagNames(), ExtraBlocks: l.ExtraBlocks, OverlaySize: l.OverlayLength,
	}
	r.Shortcut = sc
	loc := "shortcut"
	src := report.Source{Module: loc}

	target := winBase(sc.Target)
	launcher := shortcutLaunchers[target]
	args := l.Arguments
	trimmed := strings.TrimSpace(args)

	remote := strings.HasPrefix(sc.Target, `\\`)
	script := false
	for _, e := range shortcutScriptExts {
		if strings.HasSuffix(target, e) {
			script = true
			break
		}
	}

	// The command, reported through the same path as emulated launches:
	// a launcher given arguments, a script, or a file on a remote share.
	// A plain shortcut to a program (the Start menu's "Command Prompt")
	// is described, not reported as a command.
	if sc.CommandLine != "" && (launcher && trimmed != "" || script || remote) {
		r.Events = append(r.Events, report.Event{
			ID: len(r.Events) + 1, Type: "lnk_launch", Receiver: "Shortcut", Method: "Open", Module: loc,
			Raw: []string{sc.CommandLine}, Resolved: []string{sc.CommandLine},
			Extra: map[string]string{"target": sc.Target, "arguments": args, "working_dir": sc.WorkingDir},
		})
	}
	if launcher && trimmed != "" {
		addFinding(r, report.StaticFinding{Kind: "lnk_command", Severity: "high", Location: loc, Target: sc.CommandLine,
			Detail: fmt.Sprintf("the shortcut starts %s with arguments (%d characters)", target, len(trimmed))})
	} else if script {
		addFinding(r, report.StaticFinding{Kind: "lnk_command", Severity: "high", Location: loc, Target: sc.CommandLine,
			Detail: "the shortcut opens a script (" + path.Ext(target) + "), which Windows runs with its script host"})
	}
	// Recorded paths naming different files: the Properties dialog and
	// Explorer show one, Windows runs another.
	bases := map[string]bool{}
	var listed []string
	for _, c := range cands {
		// A folder of another candidate (the share root of a network
		// target) is the same target, not a different file.
		parent := false
		for _, o := range cands {
			if o.Path != c.Path && strings.HasPrefix(strings.ToLower(o.Path), strings.ToLower(strings.TrimRight(c.Path, `\`))+`\`) {
				parent = true
			}
		}
		if parent {
			continue
		}
		if b := winBase(c.Path); !bases[b] {
			bases[b] = true
			listed = append(listed, c.Source+": "+c.Path)
		}
	}
	if len(bases) > 1 {
		addFinding(r, report.StaticFinding{Kind: "lnk_target_mismatch", Severity: "medium", Location: loc, Target: sc.Target,
			Detail: "the shortcut records different target files; the shell shows one and may run another", Evidence: listed})
	}
	if remote {
		addFinding(r, report.StaticFinding{Kind: "lnk_remote_target", Severity: "medium", Location: loc, Target: sc.Target,
			Detail: "the target is on a network share (SMB or WebDAV): the file runs from a remote server"})
	}

	// Arguments hidden from the Properties dialog.
	lead := len(args) - len(strings.TrimLeft(args, " \t\r\n"))
	if lead >= lnkPaddingRun || strings.ContainsAny(trimmed, "\r\n") || strings.Contains(trimmed, strings.Repeat(" ", 2*lnkPaddingRun)) {
		addFinding(r, report.StaticFinding{Kind: "lnk_padded_arguments", Severity: "high", Location: loc, Target: trimmed,
			Detail: fmt.Sprintf("the arguments are padded with whitespace or line breaks (%d leading characters) so the Properties dialog shows none of the command", lead)})
	}
	if len(args) > lnkLongArgs {
		addFinding(r, report.StaticFinding{Kind: "lnk_long_arguments", Severity: "medium", Location: loc,
			Detail: fmt.Sprintf("the arguments are %d characters long, beyond what the Properties dialog displays", len(args))})
	}

	// A document icon on a command.
	if icon := sc.IconLocation; icon != "" && launcher && winBase(icon) != target {
		low := strings.ToLower(icon)
		lure := false
		for _, s := range lureIcons {
			if strings.HasSuffix(low, s) {
				lure = true
				break
			}
		}
		sev, what := "medium", "an icon from another file"
		if lure {
			sev, what = "high", "a document or browser icon"
		}
		addFinding(r, report.StaticFinding{Kind: "lnk_icon_spoofing", Severity: sev, Location: loc, Target: fmt.Sprintf("%s,%d", icon, l.IconIndex),
			Detail: fmt.Sprintf("the shortcut starts %s but shows %s", target, what)})
	}

	// "invoice.pdf.lnk": Explorer hides the .lnk extension.
	low := strings.ToLower(r.File.Name)
	if strings.HasSuffix(low, ".lnk") {
		inner := path.Ext(strings.TrimSuffix(low, ".lnk"))
		for _, e := range lureExts {
			if inner == e {
				addFinding(r, report.StaticFinding{Kind: "lnk_double_extension", Severity: "medium", Location: loc, Target: r.File.Name,
					Detail: "the file name ends in " + e + ".lnk; Explorer hides the .lnk extension, so it reads as a " + e + " file"})
				break
			}
		}
	}
	if l.ShowCommand == 7 && launcher {
		addFinding(r, report.StaticFinding{Kind: "lnk_minimized", Severity: "low", Location: loc,
			Detail: "the program starts minimized, out of the user's sight"})
	}

	// Indicators in every string the shortcut carries.
	id := "shortcut"
	for _, v := range []string{sc.CommandLine, sc.EnvTarget, sc.WorkingDir, sc.IconLocation, sc.NetworkShare, sc.RelativePath, sc.Description} {
		if v != "" {
			scanEvidence(r, v, "static", id, src)
		}
	}
	for _, v := range sc.IDList {
		if strings.Contains(v, "://") {
			scanEvidence(r, v, "static", id, src)
		}
	}

	// Data appended after the shortcut: a payload the command reads back
	// from the .lnk itself (findstr, Get-Content -Tail, certutil).
	if l.OverlayLength >= lnkMinOverlay {
		addFinding(r, report.StaticFinding{Kind: "lnk_overlay", Severity: "medium", Location: loc,
			Detail: fmt.Sprintf("%d bytes are appended after the shortcut structure (offset %d%s); commands often read their payload back from the .lnk file, and random padding gives every copy a new hash",
				l.OverlayLength, l.OverlayOffset, map[bool]string{true: ", with no terminal block", false: ""}[l.Unterminated])})
		if l.OverlayLength >= lnkChildOverlay {
			processChildren(ctx, r, []childFile{{source: "lnk_overlay", name: "overlay.bin",
				location: fmt.Sprintf("overlay@%d", l.OverlayOffset), data: data[l.OverlayOffset:]}}, opts)
		}
	}
}

func joinLinkPath(base, suffix string) string {
	if base == "" || suffix == "" {
		return base
	}
	if strings.HasSuffix(base, `\`) {
		return base + suffix
	}
	return base + `\` + suffix
}
