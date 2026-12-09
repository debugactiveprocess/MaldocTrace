// Package lnk parses Windows shell link (.lnk) files, as specified in
// [MS-SHLLINK]: the header, the target ID list, LinkInfo, the string data
// and the extra data blocks. It reads untrusted input: every offset and
// length is bounds-checked, and malformed structures end the parse of that
// section with a note instead of an error.
package lnk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Magic is the start of every shell link: HeaderSize 0x4C followed by the
// ShellLink CLSID 00021401-0000-0000-C000-000000000046.
var Magic = []byte{0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}

// IsLNK reports whether b starts with a shell link header.
func IsLNK(b []byte) bool { return bytes.HasPrefix(b, Magic) }

// Link flags ([MS-SHLLINK] 2.1.1).
const (
	HasLinkTargetIDList   = 0x00000001
	HasLinkInfo           = 0x00000002
	HasName               = 0x00000004
	HasRelativePath       = 0x00000008
	HasWorkingDir         = 0x00000010
	HasArguments          = 0x00000020
	HasIconLocation       = 0x00000040
	IsUnicode             = 0x00000080
	ForceNoLinkInfo       = 0x00000100
	HasExpString          = 0x00000200
	RunInSeparateProcess  = 0x00000400
	HasDarwinID           = 0x00001000
	RunAsUser             = 0x00002000
	HasExpIcon            = 0x00004000
	NoPidlAlias           = 0x00008000
	RunWithShimLayer      = 0x00020000
	ForceNoLinkTrack      = 0x00040000
	EnableTargetMetadata  = 0x00080000
	PreferEnvironmentPath = 0x02000000
)

var flagNames = []struct {
	bit  uint32
	name string
}{
	{HasLinkTargetIDList, "HasLinkTargetIDList"}, {HasLinkInfo, "HasLinkInfo"}, {HasName, "HasName"},
	{HasRelativePath, "HasRelativePath"}, {HasWorkingDir, "HasWorkingDir"}, {HasArguments, "HasArguments"},
	{HasIconLocation, "HasIconLocation"}, {IsUnicode, "IsUnicode"}, {ForceNoLinkInfo, "ForceNoLinkInfo"},
	{HasExpString, "HasExpString"}, {RunInSeparateProcess, "RunInSeparateProcess"}, {HasDarwinID, "HasDarwinID"},
	{RunAsUser, "RunAsUser"}, {HasExpIcon, "HasExpIcon"}, {NoPidlAlias, "NoPidlAlias"},
	{RunWithShimLayer, "RunWithShimLayer"}, {ForceNoLinkTrack, "ForceNoLinkTrack"},
	{EnableTargetMetadata, "EnableTargetMetadata"}, {PreferEnvironmentPath, "PreferEnvironmentPath"},
}

// Link is a parsed shell link.
type Link struct {
	Flags          uint32
	FileAttributes uint32
	Created        time.Time
	Accessed       time.Time
	Modified       time.Time
	FileSize       uint32
	IconIndex      int32
	ShowCommand    uint32
	HotKey         uint16

	// IDListPath is the target path rebuilt from the LinkTargetIDList.
	IDListPath string
	// IDList holds the names of the ID list items, in order.
	IDList []string

	// LinkInfo.
	LocalBasePath    string
	CommonPathSuffix string
	NetworkShare     string
	DeviceName       string
	DriveType        string
	DriveSerial      string
	VolumeLabel      string

	// StringData.
	Name         string
	RelativePath string
	WorkingDir   string
	Arguments    string
	IconLocation string

	// ExtraData.
	EnvTarget        string // EnvironmentVariableDataBlock
	IconEnvLocation  string // IconEnvironmentDataBlock
	DarwinID         string
	ShimLayer        string
	MachineID        string // TrackerDataBlock
	VolumeDroid      string
	FileDroid        string
	BirthVolumeDroid string
	BirthFileDroid   string
	droidMAC         string
	KnownFolderID    string
	SpecialFolderID  uint32
	HasSpecialFolder bool
	ExtraBlocks      []string // names of the blocks present, in order

	// Size is the length of the shell link structure; data past it is an
	// overlay (Overlay holds its offset and length).
	Size          int
	OverlayOffset int
	OverlayLength int
	// Unterminated is set when the extra data section has no terminal
	// block: the bytes after the last block are the overlay.
	Unterminated bool

	// Notes are parse problems (truncated or inconsistent sections).
	Notes []string
}

// FlagNames lists the set link flags by name.
func (l *Link) FlagNames() []string {
	var out []string
	for _, f := range flagNames {
		if l.Flags&f.bit != 0 {
			out = append(out, f.name)
		}
	}
	return out
}

// Candidate is one of the paths a shortcut records for its target.
type Candidate struct {
	Source string // env | linkinfo | network | idlist | relative
	Path   string
}

// Candidates lists the target paths the shortcut records, in the order
// Windows prefers them, keeping only well-formed absolute paths (a crafted
// LinkInfo can point into the middle of a string) and dropping repeats.
func (l *Link) Candidates() []Candidate {
	var out []Candidate
	seen := map[string]bool{}
	add := func(src, p string) {
		p = strings.TrimSpace(p)
		k := strings.ToLower(p)
		if p == "" || seen[k] || !absPath(p) {
			return
		}
		seen[k] = true
		out = append(out, Candidate{src, p})
	}
	add("env", l.EnvTarget)
	if l.LocalBasePath != "" {
		add("linkinfo", joinSuffix(l.LocalBasePath, l.CommonPathSuffix))
	}
	if l.NetworkShare != "" {
		add("network", joinSuffix(l.NetworkShare, l.CommonPathSuffix))
	}
	add("idlist", l.IDListPath)
	add("relative", l.RelativePath)
	return out
}

// absPath reports a drive path (C:\...), a UNC path, or a path starting
// with an environment variable.
func absPath(p string) bool {
	switch {
	case len(p) >= 3 && (p[0]|0x20) >= 'a' && (p[0]|0x20) <= 'z' && p[1] == ':' && (p[2] == '\\' || p[2] == '/'):
		return true
	case strings.HasPrefix(p, `\\`), strings.HasPrefix(p, "%"):
		return true
	}
	return false
}

// Target is the path the shortcut starts: the first well-formed candidate
// (environment-variable target, LinkInfo path, network path, ID list path,
// relative path); with none, the first recorded path.
func (l *Link) Target() string {
	if c := l.Candidates(); len(c) > 0 {
		return c[0].Path
	}
	for _, p := range []string{l.EnvTarget, l.LocalBasePath, l.NetworkShare, l.IDListPath, l.RelativePath} {
		if p != "" {
			return p
		}
	}
	return ""
}

// CommandLine is the target followed by the arguments, as Windows runs it.
func (l *Link) CommandLine() string { return CommandLine(l.Target(), l.Arguments) }

// CommandLine joins a target and arguments the way Windows starts them.
func CommandLine(target, args string) string {
	t := target
	if t == "" {
		return ""
	}
	if strings.ContainsAny(t, " \t") {
		t = `"` + t + `"`
	}
	if a := strings.TrimSpace(args); a != "" {
		return t + " " + a
	}
	return t
}

// IconPath is the icon file the shortcut shows (the environment-variable
// form when present).
func (l *Link) IconPath() string {
	if l.IconEnvLocation != "" {
		return l.IconEnvLocation
	}
	return l.IconLocation
}

func joinSuffix(base, suffix string) string {
	if suffix == "" {
		return base
	}
	if strings.HasSuffix(base, `\`) {
		return base + suffix
	}
	return base + `\` + suffix
}

// ShowCommandName names the window state.
func (l *Link) ShowCommandName() string {
	switch l.ShowCommand {
	case 1:
		return "normal"
	case 3:
		return "maximized"
	case 7:
		return "minimized (no activate)"
	}
	return fmt.Sprintf("0x%X", l.ShowCommand)
}

// Limits on what one parse reads.
const (
	maxIDItems   = 64
	maxStringLen = 32768 // characters (Windows accepts long argument strings)
	maxBlocks    = 64
)

// ErrNotLNK is returned for data that is not a shell link.
var ErrNotLNK = errors.New("not a shell link")

// Parse reads a shell link.
func Parse(b []byte) (*Link, error) {
	if len(b) < 0x4C || !IsLNK(b) {
		return nil, ErrNotLNK
	}
	le := binary.LittleEndian
	l := &Link{
		Flags:          le.Uint32(b[20:]),
		FileAttributes: le.Uint32(b[24:]),
		Created:        filetime(le.Uint64(b[28:])),
		Accessed:       filetime(le.Uint64(b[36:])),
		Modified:       filetime(le.Uint64(b[44:])),
		FileSize:       le.Uint32(b[52:]),
		IconIndex:      int32(le.Uint32(b[56:])),
		ShowCommand:    le.Uint32(b[60:]),
		HotKey:         le.Uint16(b[64:]),
	}
	pos := 0x4C
	if l.Flags&HasLinkTargetIDList != 0 {
		if pos+2 > len(b) {
			l.note("truncated LinkTargetIDList")
			l.Size = len(b)
			return l, nil
		}
		n := int(le.Uint16(b[pos:]))
		end := pos + 2 + n
		if end > len(b) {
			l.note("LinkTargetIDList runs past the end of the file")
			end = len(b)
		}
		l.parseIDList(b[pos+2 : end])
		pos = end
	}
	if l.Flags&HasLinkInfo != 0 && l.Flags&ForceNoLinkInfo == 0 {
		if pos+4 > len(b) {
			l.note("truncated LinkInfo")
			l.Size = len(b)
			return l, nil
		}
		n := int(le.Uint32(b[pos:]))
		if n < 0x1C || pos+n > len(b) {
			l.note("invalid LinkInfo size")
			l.Size = len(b)
			return l, nil
		}
		l.parseLinkInfo(b[pos : pos+n])
		pos += n
	} else if l.Flags&HasLinkInfo != 0 {
		// ForceNoLinkInfo: the structure is still present and skipped.
		if pos+4 <= len(b) {
			if n := int(le.Uint32(b[pos:])); n >= 4 && pos+n <= len(b) {
				pos += n
			}
		}
	}
	unicode := l.Flags&IsUnicode != 0
	for _, s := range []struct {
		flag uint32
		dst  *string
		name string
	}{
		{HasName, &l.Name, "Name"}, {HasRelativePath, &l.RelativePath, "RelativePath"},
		{HasWorkingDir, &l.WorkingDir, "WorkingDir"}, {HasArguments, &l.Arguments, "Arguments"},
		{HasIconLocation, &l.IconLocation, "IconLocation"},
	} {
		if l.Flags&s.flag == 0 {
			continue
		}
		v, next, ok := stringData(b, pos, unicode)
		if !ok {
			l.note("truncated StringData " + s.name)
			l.Size = len(b)
			return l, nil
		}
		*s.dst = v
		pos = next
	}
	pos = l.parseExtraData(b, pos)
	l.Size = pos
	if pos < len(b) {
		l.OverlayOffset = pos
		l.OverlayLength = len(b) - pos
	}
	return l, nil
}

func (l *Link) note(s string) {
	if len(l.Notes) < 16 {
		l.Notes = append(l.Notes, s)
	}
}

func stringData(b []byte, pos int, unicode bool) (string, int, bool) {
	if pos+2 > len(b) {
		return "", pos, false
	}
	n := int(binary.LittleEndian.Uint16(b[pos:]))
	pos += 2
	if n > maxStringLen {
		n = maxStringLen
	}
	if unicode {
		end := pos + 2*n
		if end > len(b) {
			return "", pos, false
		}
		return utf16String(b[pos:end]), end, true
	}
	end := pos + n
	if end > len(b) {
		return "", pos, false
	}
	return ansiString(b[pos:end]), end, true
}

// filetime converts a Windows FILETIME; zero stays the zero time.
func filetime(v uint64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601-01-01 to 1970-01-01 in 100 ns
	if v < epochDiff {
		return time.Time{}
	}
	t := time.Unix(0, 0).Add(time.Duration(v-epochDiff) * 100).UTC()
	if t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

func utf16String(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// utf16Z reads a NUL-terminated UTF-16LE string.
func utf16Z(b []byte) string {
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			return utf16String(b[:i])
		}
	}
	return utf16String(b[:len(b)&^1])
}

// ansiString decodes a code-page string; bytes above 0x7F are read as
// Windows-1252 (Latin-1 for the printable range), which covers the paths
// seen in practice.
func ansiString(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

func ansiZ(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return ansiString(b)
}

func guid(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	le := binary.LittleEndian
	return fmt.Sprintf("%08X-%04X-%04X-%X-%X", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
}

// macFromDroid returns the MAC address embedded in a version-1 UUID (the
// file droid of a TrackerDataBlock carries the creating machine's MAC).
func macFromDroid(b []byte) string {
	if len(b) < 16 || b[7]>>4 != 1 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[10], b[11], b[12], b[13], b[14], b[15])
}

// DroidMAC is the MAC address in the file droid, if it is a time-based
// UUID; empty otherwise.
func (l *Link) DroidMAC() string { return l.droidMAC }
