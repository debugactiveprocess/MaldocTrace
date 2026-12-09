package emulation

import "strings"

// The virtual file system remembers which files and folders the script
// created during the run, so a check such as
//
//	If Not fso.FileExists(tmp) Then Exit Function
//
// placed after the script wrote tmp itself takes the path the script would
// take on a real machine. Paths the script did not create keep reporting
// "does not exist", as before.

// maxVirtualPaths bounds the remembered paths for one analysis.
const maxVirtualPaths = 4096

func (h *Host) markFile(path string, exists bool) {
	k := normPath(path)
	if k == "" {
		return
	}
	if !exists {
		delete(h.vfiles, k)
		return
	}
	if h.vfiles == nil {
		h.vfiles = map[string]bool{}
	}
	if len(h.vfiles) < maxVirtualPaths {
		h.vfiles[k] = true
	}
	if i := strings.LastIndexByte(k, '\\'); i > 0 {
		h.markFolder(k[:i])
	}
}

func (h *Host) markFolder(path string) {
	k := strings.TrimRight(normPath(path), `\`)
	if k == "" {
		return
	}
	if h.vdirs == nil {
		h.vdirs = map[string]bool{}
	}
	if len(h.vdirs) < maxVirtualPaths {
		h.vdirs[k] = true
	}
}

// copyFile records a CopyFile/MoveFile: the destination exists afterwards
// and carries the text the script wrote to the source, if any.
func (h *Host) copyFile(src, dst string, move bool) {
	if src == "" || dst == "" || strings.ContainsAny(src, "*?") {
		return
	}
	if strings.HasSuffix(dst, `\`) || strings.HasSuffix(dst, "/") {
		base := src
		if i := strings.LastIndexAny(base, `\/`); i >= 0 {
			base = base[i+1:]
		}
		dst += base
	}
	if !h.fileExists(src) {
		return
	}
	if t, ok := h.fileText(src); ok && t != "" && h.textFile(dst) == "" {
		h.appendTextFile(dst, t)
	}
	h.markFile(dst, true)
	if move {
		h.markFile(src, false)
	}
}

// fileExists reports a file the script created, wrote, or can read back.
func (h *Host) fileExists(path string) bool {
	k := normPath(path)
	if k == "" {
		return false
	}
	if h.vfiles[k] {
		return true
	}
	if _, ok := h.textFiles[strings.ToLower(path)]; ok {
		return true
	}
	_, ok := h.readable[k]
	return ok
}

// folderExists reports a folder the script created or wrote a file into.
func (h *Host) folderExists(path string) bool {
	k := strings.TrimRight(normPath(path), `\`)
	return k != "" && h.vdirs[k]
}
