package lnk

import (
	"encoding/hex"
	"github.com/debugactiveprocess/MaldocTrace/internal/lnktest"
	"strings"
	"testing"
	"time"
)

// specSample is the shell link from [MS-SHLLINK] section 3.1 "Shortcut to
// a File": a shortcut to C:\test\a.txt.
const specSample = `
4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00
00 00 00 46 9B 00 08 00 20 00 00 00 D0 E9 EE F2
15 15 C9 01 D0 E9 EE F2 15 15 C9 01 D0 E9 EE F2
15 15 C9 01 00 00 00 00 00 00 00 00 01 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 BD 00 14 00
1F 50 E0 4F D0 20 EA 3A 69 10 A2 D8 08 00 2B 30
30 9D 19 00 2F 43 3A 5C 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 46 00 31 00 00
00 00 00 2C 39 69 A3 10 00 74 65 73 74 00 00 32
00 07 00 04 00 EF BE 2C 39 65 A3 2C 39 69 A3 26
00 00 00 03 1E 00 00 00 00 F5 1E 00 00 00 00 00
00 00 00 00 00 74 00 65 00 73 00 74 00 00 00 14
00 48 00 32 00 00 00 00 00 2C 39 69 A3 20 00 61
2E 74 78 74 00 34 00 07 00 04 00 EF BE 2C 39 69
A3 2C 39 69 A3 26 00 00 00 2D 6E 00 00 00 00 96
01 00 00 00 00 00 00 00 00 00 00 61 00 2E 00 74
00 78 00 74 00 00 00 14 00 00 00 3C 00 00 00 1C
00 00 00 01 00 00 00 1C 00 00 00 2D 00 00 00 00
00 00 00 3B 00 00 00 11 00 00 00 03 00 00 00 81
8A 7A 30 10 00 00 00 00 43 3A 5C 74 65 73 74 5C
61 2E 74 78 74 00 00 07 00 2E 00 5C 00 61 00 2E
00 74 00 78 00 74 00 07 00 43 00 3A 00 5C 00 74
00 65 00 73 00 74 00 60 00 00 00 03 00 00 A0 58
00 00 00 00 00 00 00 63 68 72 69 73 2D 78 70 73
00 00 00 00 00 00 00 40 78 C7 94 47 FA C7 46 B3
56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94
99 00 13 72 16 87 4A 40 78 C7 94 47 FA C7 46 B3
56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94
99 00 13 72 16 87 4A 00 00 00 00`

func specBytes(t *testing.T) []byte {
	t.Helper()
	s := strings.Map(func(r rune) rune {
		if strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return r
		}
		return -1
	}, specSample)
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSpecSample(t *testing.T) {
	b := specBytes(t)
	if len(b) != 0x1CB {
		t.Fatalf("sample length %#x, want 0x1CB", len(b))
	}
	l, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Flags != 0x0008009B || l.FileAttributes != 0x20 || l.ShowCommand != 1 {
		t.Fatalf("header %#x %#x %d", l.Flags, l.FileAttributes, l.ShowCommand)
	}
	want := time.Date(2008, 9, 12, 20, 27, 17, 0, time.UTC)
	if d := l.Created.Sub(want); d < 0 || d >= time.Second {
		t.Fatalf("created %v", l.Created)
	}
	if got := strings.Join(l.IDList, "|"); got != `My Computer|C:\|test|a.txt` {
		t.Fatalf("ID list %q", got)
	}
	if l.IDListPath != `C:\test\a.txt` {
		t.Fatalf("ID list path %q", l.IDListPath)
	}
	if l.LocalBasePath != `C:\test\a.txt` || l.DriveType != "fixed" || l.DriveSerial != "307A8A81" {
		t.Fatalf("LinkInfo %q %q %q", l.LocalBasePath, l.DriveType, l.DriveSerial)
	}
	if l.RelativePath != `.\a.txt` || l.WorkingDir != `C:\test` {
		t.Fatalf("strings %q %q", l.RelativePath, l.WorkingDir)
	}
	if l.MachineID != "chris-xps" || l.FileDroid == "" || l.BirthFileDroid != l.FileDroid {
		t.Fatalf("tracker %q %q %q", l.MachineID, l.FileDroid, l.BirthFileDroid)
	}
	if got := strings.Join(l.ExtraBlocks, ","); got != "TrackerDataBlock" {
		t.Fatalf("blocks %q", got)
	}
	if l.Size != len(b) || l.OverlayLength != 0 || len(l.Notes) != 0 {
		t.Fatalf("size %d overlay %d notes %v", l.Size, l.OverlayLength, l.Notes)
	}
	if l.Target() != `C:\test\a.txt` || l.CommandLine() != `C:\test\a.txt` {
		t.Fatalf("target %q cmd %q", l.Target(), l.CommandLine())
	}
}

func TestBuilderRoundTrip(t *testing.T) {
	args := strings.Repeat(" ", 300) + "-w hidden -c iex x"
	b := lnktest.Builder{Arguments: args, IconLocation: `C:\Windows\System32\imageres.dll`, IconIndex: 2,
		EnvTarget: `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`, MachineID: "desktop-x",
		ShowCommand: 7, Overlay: []byte("PAYLOAD")}.Bytes()
	l, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Arguments != args || l.IconLocation != `C:\Windows\System32\imageres.dll` || l.IconIndex != 2 {
		t.Fatalf("strings %q %q %d", l.Arguments, l.IconLocation, l.IconIndex)
	}
	if l.CommandLine() != `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -w hidden -c iex x` {
		t.Fatalf("command %q", l.CommandLine())
	}
	if l.MachineID != "desktop-x" || l.ShowCommandName() != "minimized (no activate)" {
		t.Fatalf("machine %q show %q", l.MachineID, l.ShowCommandName())
	}
	if l.OverlayLength != 7 || string(b[l.OverlayOffset:]) != "PAYLOAD" {
		t.Fatalf("overlay %d at %d", l.OverlayLength, l.OverlayOffset)
	}
}

func TestTruncatedInputs(t *testing.T) {
	b := specBytes(t)
	for n := 0; n < len(b); n++ {
		l, err := Parse(b[:n])
		if n < 0x4C {
			if err == nil {
				t.Fatalf("len %d: no error", n)
			}
			continue
		}
		if err != nil || l == nil {
			t.Fatalf("len %d: %v", n, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(lnktest.Builder{Arguments: "/c x", EnvTarget: "cmd.exe"}.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		l, err := Parse(b)
		if err == nil {
			_ = l.CommandLine()
			_ = l.FlagNames()
		}
	})
}

func TestUnterminatedExtraData(t *testing.T) {
	// Random bytes after the string data, with no terminal block: the
	// padding is the overlay, not a parse error.
	b := lnktest.Builder{Arguments: "/c x", EnvTarget: "cmd.exe"}.Bytes()
	b = b[:len(b)-4]
	tail := []byte{0xf6, 0x0d, 0xca, 0xf5, 0x03, 0xfd, 0xf4, 0x90, 0xf9, 0x4e, 0x03, 0x7c, 0x7e, 0xae, 0x06, 0xdd}
	b = append(b, tail...)
	l, err := Parse(b)
	if err != nil || !l.Unterminated || l.OverlayLength != len(tail) || len(l.Notes) != 0 {
		t.Fatalf("err %v unterminated %v overlay %d notes %v", err, l.Unterminated, l.OverlayLength, l.Notes)
	}
}

func TestCandidatesSkipMalformed(t *testing.T) {
	l := &Link{LocalBasePath: `indows\System32\cmd.exe`, IDListPath: `C:\decoy.pdf`, RelativePath: `C:\Windows\System32\cmd.exe`}
	c := l.Candidates()
	if len(c) != 2 || c[0].Source != "idlist" || c[1].Source != "relative" {
		t.Fatalf("candidates %+v", c)
	}
}
