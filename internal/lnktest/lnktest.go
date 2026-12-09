// Package lnktest builds minimal Windows shortcuts for tests.
package lnktest

import (
	"encoding/binary"
	"unicode/utf16"
)

// Magic is the shell link header start (HeaderSize and LinkCLSID).
var Magic = []byte{0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}

// Link flags used by the builder.
const (
	HasName         = 0x00000004
	HasRelativePath = 0x00000008
	HasWorkingDir   = 0x00000010
	HasArguments    = 0x00000020
	HasIconLocation = 0x00000040
	IsUnicode       = 0x00000080
	HasExpString    = 0x00000200
	HasExpIcon      = 0x00004000
)

// Builder writes minimal shell links (no LinkInfo or ID list
// unless given): header, StringData and ExtraData blocks, plus an overlay.
type Builder struct {
	Flags                                                   uint32
	ShowCommand                                             uint32
	IconIndex                                               int32
	Name, RelativePath, WorkingDir, Arguments, IconLocation string
	EnvTarget, IconEnv                                      string
	MachineID                                               string
	Overlay                                                 []byte
}

func u16(s string) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func envBlock(sig uint32, s string) []byte {
	blk := make([]byte, 0x314)
	binary.LittleEndian.PutUint32(blk, 0x314)
	binary.LittleEndian.PutUint32(blk[4:], sig)
	copy(blk[8:268], s)
	copy(blk[268:788], u16(s))
	return blk
}

// Bytes builds the link.
func (bd Builder) Bytes() []byte {
	flags := bd.Flags | IsUnicode
	strs := []struct {
		bit uint32
		v   string
	}{{HasName, bd.Name}, {HasRelativePath, bd.RelativePath}, {HasWorkingDir, bd.WorkingDir}, {HasArguments, bd.Arguments}, {HasIconLocation, bd.IconLocation}}
	for _, s := range strs {
		if s.v != "" {
			flags |= s.bit
		}
	}
	if bd.EnvTarget != "" {
		flags |= HasExpString
	}
	if bd.IconEnv != "" {
		flags |= HasExpIcon
	}
	b := make([]byte, 0x4C)
	copy(b, Magic)
	binary.LittleEndian.PutUint32(b[20:], flags)
	binary.LittleEndian.PutUint32(b[56:], uint32(bd.IconIndex))
	show := bd.ShowCommand
	if show == 0 {
		show = 1
	}
	binary.LittleEndian.PutUint32(b[60:], show)
	for _, s := range strs {
		if s.v == "" {
			continue
		}
		b = binary.LittleEndian.AppendUint16(b, uint16(len(utf16.Encode([]rune(s.v)))))
		b = append(b, u16(s.v)...)
	}
	if bd.EnvTarget != "" {
		b = append(b, envBlock(0xA0000001, bd.EnvTarget)...)
	}
	if bd.IconEnv != "" {
		b = append(b, envBlock(0xA0000007, bd.IconEnv)...)
	}
	if bd.MachineID != "" {
		blk := make([]byte, 0x60)
		binary.LittleEndian.PutUint32(blk, 0x60)
		binary.LittleEndian.PutUint32(blk[4:], 0xA0000003)
		binary.LittleEndian.PutUint32(blk[8:], 0x58)
		copy(blk[16:32], bd.MachineID)
		b = append(b, blk...)
	}
	b = append(b, 0, 0, 0, 0)
	return append(b, bd.Overlay...)
}
