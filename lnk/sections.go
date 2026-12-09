package lnk

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// knownRoots names the root folder GUIDs a target ID list starts with.
var knownRoots = map[string]string{
	"20D04FE0-3AEA-1069-A2D8-08002B30309D": "My Computer",
	"59031A47-3F72-44A7-89C5-5595FE6B30EE": "User files",
	"F02C1A0D-BE21-4350-88B0-7367FC96EF3C": "Network",
	"450D8FBA-AD25-11D0-98A8-0800361B1103": "My Documents",
	"26EE0668-A00A-44D7-9371-BEB064C98683": "Control Panel",
	"21EC2020-3AEA-1069-A2DD-08002B30309D": "Control Panel items",
	"208D2C60-3AEA-1069-A2D7-08002B30309D": "My Network Places",
	"871C5380-42A0-1069-A2EA-08002B30309D": "Internet Explorer",
	"645FF040-5081-101B-9F08-00AA002F954E": "Recycle Bin",
	"679F85CB-0220-4080-B29B-5540CC05AAB6": "Quick access",
	"031E4825-7B94-4DC3-B131-E946B44C8DD5": "Libraries",
}

// parseIDList rebuilds the target path from the shell items: a volume item
// ("C:\") followed by file entry items, each with its long name when the
// 0xBEEF0004 extension block is present.
func (l *Link) parseIDList(b []byte) {
	le := binary.LittleEndian
	var parts []string
	volume := ""
	for pos, n := 0, 0; pos+2 <= len(b) && n < maxIDItems; n++ {
		size := int(le.Uint16(b[pos:]))
		if size == 0 {
			break
		}
		if size < 3 || pos+size > len(b) {
			l.note("invalid ID list item")
			break
		}
		item := b[pos : pos+size]
		pos += size
		name := ""
		switch t := item[2]; {
		case t == 0x1F && len(item) >= 20:
			g := guid(item[4:20])
			name = knownRoots[g]
			if name == "" {
				name = "{" + g + "}"
			}
		case t&0x70 == 0x20 && len(item) > 3:
			volume = ansiZ(item[3:])
			name = volume
		case t&0x70 == 0x30:
			name = fileEntryName(item)
		case t&0x70 == 0x40:
			// Network location: flags, then the share name.
			if len(item) > 5 {
				name = ansiZ(item[5:])
			}
		case t == 0x61:
			// URI item.
			name = uriItem(item)
		}
		if name == "" {
			name = fmt.Sprintf("<item 0x%02X>", item[2])
		}
		l.IDList = append(l.IDList, name)
		if t := item[2]; t&0x70 == 0x30 && name != "" && !strings.HasPrefix(name, "<") {
			parts = append(parts, name)
		} else if t&0x70 == 0x40 && name != "" {
			volume = name
		}
	}
	switch {
	case volume != "" && len(parts) > 0:
		l.IDListPath = joinSuffix(strings.TrimRight(volume, `\`)+`\`, strings.Join(parts, `\`))
	case volume != "":
		l.IDListPath = volume
	case len(parts) > 0:
		l.IDListPath = strings.Join(parts, `\`)
	}
}

// fileEntryName returns the long name of a file entry shell item, falling
// back to its 8.3 name.
func fileEntryName(item []byte) string {
	if len(item) < 15 {
		return ""
	}
	unicodeShort := item[2]&0x04 != 0
	var short string
	end := 14
	if unicodeShort {
		short = utf16Z(item[14:])
		end = 14 + 2*len([]rune(short)) + 2
	} else {
		short = ansiZ(item[14:])
		end = 14 + len(short) + 1
	}
	if end%2 == 1 {
		end++
	}
	if long := extensionLongName(item, end); long != "" {
		return long
	}
	return short
}

// extensionLongName reads the long name from the 0xBEEF0004 extension
// block that follows the 8.3 name; its offset depends on the block version.
func extensionLongName(item []byte, start int) string {
	le := binary.LittleEndian
	if start+8 > len(item) {
		return ""
	}
	ext := item[start:]
	size := int(le.Uint16(ext))
	if size < 8 || size > len(ext) || le.Uint32(ext[4:]) != 0xBEEF0004 {
		return ""
	}
	ext = ext[:size]
	var off int
	switch v := le.Uint16(ext[2:]); {
	case v >= 9:
		off = 46
	case v >= 8:
		off = 42
	case v >= 7:
		off = 38
	case v >= 3:
		off = 20
	default:
		return ""
	}
	if off >= len(ext) {
		return ""
	}
	return utf16Z(ext[off:])
}

func uriItem(item []byte) string {
	// Flags at 3, data size at 4; the URI follows (Unicode when flag 0x80).
	if len(item) < 10 {
		return ""
	}
	data := item[8:]
	if item[3]&0x80 != 0 {
		for i := 0; i+8 < len(data); i += 2 {
			if s := utf16Z(data[i:]); strings.Contains(s, "://") {
				return s
			}
		}
		return ""
	}
	return ansiZ(data)
}

var driveTypes = map[uint32]string{0: "unknown", 1: "no root dir", 2: "removable", 3: "fixed", 4: "remote", 5: "CD-ROM", 6: "RAM disk"}

// parseLinkInfo reads the volume and path of the target (local) or its
// network share.
func (l *Link) parseLinkInfo(b []byte) {
	le := binary.LittleEndian
	hdr := int(le.Uint32(b[4:]))
	flags := le.Uint32(b[8:])
	volOff := int(le.Uint32(b[12:]))
	localOff := int(le.Uint32(b[16:]))
	netOff := int(le.Uint32(b[20:]))
	suffixOff := int(le.Uint32(b[24:]))
	at := func(off int) []byte {
		if off <= 0 || off >= len(b) {
			return nil
		}
		return b[off:]
	}
	if flags&1 != 0 {
		if v := at(volOff); len(v) >= 16 {
			l.DriveType = driveTypes[le.Uint32(v[4:])]
			l.DriveSerial = fmt.Sprintf("%08X", le.Uint32(v[8:]))
			labelOff := int(le.Uint32(v[12:]))
			if labelOff == 0x14 && len(v) >= 20 {
				if u := int(le.Uint32(v[16:])); u > 0 && u < len(v) {
					l.VolumeLabel = utf16Z(v[u:])
				}
			} else if labelOff > 0 && labelOff < len(v) {
				l.VolumeLabel = ansiZ(v[labelOff:])
			}
		}
		if p := at(localOff); p != nil {
			l.LocalBasePath = ansiZ(p)
		}
		if hdr >= 0x24 && len(b) >= 0x24 {
			if p := at(int(le.Uint32(b[28:]))); p != nil {
				if s := utf16Z(p); s != "" {
					l.LocalBasePath = s
				}
			}
		}
	}
	if flags&2 != 0 {
		if c := at(netOff); len(c) >= 20 {
			netName := int(le.Uint32(c[8:]))
			devName := int(le.Uint32(c[12:]))
			if netName > 0 && netName < len(c) {
				l.NetworkShare = ansiZ(c[netName:])
			}
			if devName > 0 && devName < len(c) {
				l.DeviceName = ansiZ(c[devName:])
			}
			if netName > 0x14 && len(c) >= 28 {
				if u := int(le.Uint32(c[20:])); u > 0 && u < len(c) {
					if s := utf16Z(c[u:]); s != "" {
						l.NetworkShare = s
					}
				}
				if u := int(le.Uint32(c[24:])); u > 0 && u < len(c) {
					if s := utf16Z(c[u:]); s != "" {
						l.DeviceName = s
					}
				}
			}
		}
	}
	if p := at(suffixOff); p != nil {
		l.CommonPathSuffix = ansiZ(p)
	}
	if hdr >= 0x24 && len(b) >= 0x24 {
		if p := at(int(le.Uint32(b[32:]))); p != nil {
			if s := utf16Z(p); s != "" {
				l.CommonPathSuffix = s
			}
		}
	}
}

var blockNames = map[uint32]string{
	0xA0000001: "EnvironmentVariableDataBlock",
	0xA0000002: "ConsoleDataBlock",
	0xA0000003: "TrackerDataBlock",
	0xA0000004: "ConsoleFEDataBlock",
	0xA0000005: "SpecialFolderDataBlock",
	0xA0000006: "DarwinDataBlock",
	0xA0000007: "IconEnvironmentDataBlock",
	0xA0000008: "ShimDataBlock",
	0xA0000009: "PropertyStoreDataBlock",
	0xA000000B: "KnownFolderDataBlock",
	0xA000000C: "VistaAndAboveIDListDataBlock",
}

// parseExtraData reads the extra data blocks and returns the offset after
// the terminal block.
func (l *Link) parseExtraData(b []byte, pos int) int {
	le := binary.LittleEndian
	for n := 0; n < maxBlocks; n++ {
		if pos+4 > len(b) {
			if pos < len(b) {
				l.note("truncated ExtraData")
			}
			return min(pos, len(b))
		}
		size := int(le.Uint32(b[pos:]))
		if size < 4 {
			return pos + 4 // TerminalBlock
		}
		if size < 8 || pos+size > len(b) {
			// No terminal block: what follows is not extra data but bytes
			// appended to the shortcut (random padding that changes the
			// hash of every copy, or a payload). It becomes the overlay.
			l.Unterminated = true
			return pos
		}
		blk := b[pos : pos+size]
		sig := le.Uint32(blk[4:])
		name := blockNames[sig]
		if name == "" {
			name = fmt.Sprintf("0x%08X", sig)
		}
		l.ExtraBlocks = append(l.ExtraBlocks, name)
		switch sig {
		case 0xA0000001, 0xA0000007, 0xA0000006:
			if len(blk) >= 0x314 {
				v := utf16Z(blk[268:788])
				if v == "" {
					v = ansiZ(blk[8:268])
				}
				switch sig {
				case 0xA0000001:
					l.EnvTarget = v
				case 0xA0000007:
					l.IconEnvLocation = v
				default:
					l.DarwinID = v
				}
			}
		case 0xA0000003:
			if len(blk) >= 0x60 {
				l.MachineID = ansiZ(blk[16:32])
				l.VolumeDroid = guid(blk[32:48])
				l.FileDroid = guid(blk[48:64])
				l.BirthVolumeDroid = guid(blk[64:80])
				l.BirthFileDroid = guid(blk[80:96])
				l.droidMAC = macFromDroid(blk[48:64])
			}
		case 0xA0000005:
			if len(blk) >= 16 {
				l.SpecialFolderID = le.Uint32(blk[8:])
				l.HasSpecialFolder = true
			}
		case 0xA000000B:
			if len(blk) >= 24 {
				l.KnownFolderID = guid(blk[8:24])
			}
		case 0xA0000008:
			l.ShimLayer = utf16Z(blk[8:])
		}
		pos += size
	}
	l.note("too many ExtraData blocks")
	return pos
}
