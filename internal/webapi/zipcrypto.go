package webapi

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"time"
)

// zipEntry is one file of an encrypted ZIP.
type zipEntry struct {
	Name string
	Data []byte
}

// zipCryptoKeys is the traditional PKWARE encryption state (APPNOTE 6.1).
type zipCryptoKeys struct{ k0, k1, k2 uint32 }

func newKeys(password string) *zipCryptoKeys {
	k := &zipCryptoKeys{0x12345678, 0x23456789, 0x34567890}
	for i := 0; i < len(password); i++ {
		k.update(password[i])
	}
	return k
}

func (k *zipCryptoKeys) update(c byte) {
	k.k0 = crc32.IEEETable[byte(k.k0)^c] ^ (k.k0 >> 8)
	k.k1 = (k.k1+(k.k0&0xFF))*134775813 + 1
	k.k2 = crc32.IEEETable[byte(k.k2)^byte(k.k1>>24)] ^ (k.k2 >> 8)
}

func (k *zipCryptoKeys) encrypt(c byte) byte {
	t := uint16(k.k2) | 2
	out := c ^ byte((uint32(t)*uint32(t^1))>>8)
	k.update(c)
	return out
}

// writeEncryptedZip stores the entries (no compression) encrypted with the
// traditional ZIP password scheme, which every unzip tool opens; samples
// are exchanged this way with the password "infected" so that antivirus
// software and mail filters leave them alone. It is not meant as
// confidentiality. salt seeds the 12-byte encryption headers (it must vary
// between archives; the caller passes random bytes).
func writeEncryptedZip(entries []zipEntry, password string, salt []byte, now time.Time) []byte {
	var out bytes.Buffer
	le := binary.LittleEndian
	dosTime := uint16(now.Hour()<<11 | now.Minute()<<5 | now.Second()/2)
	dosDate := uint16((now.Year()-1980)<<9 | int(now.Month())<<5 | now.Day())
	type cdir struct {
		name           string
		crc, size, off uint32
	}
	var dir []cdir
	for i, e := range entries {
		crc := crc32.ChecksumIEEE(e.Data)
		keys := newKeys(password)
		header := make([]byte, 12)
		for j := range header {
			header[j] = salt[(i*12+j)%len(salt)] ^ byte(j*31+i)
		}
		// The last header byte is checked against the high byte of the
		// CRC (or of the time when a data descriptor is used).
		header[11] = byte(crc >> 24)
		enc := make([]byte, 0, 12+len(e.Data))
		for _, c := range header {
			enc = append(enc, keys.encrypt(c))
		}
		for _, c := range e.Data {
			enc = append(enc, keys.encrypt(c))
		}
		off := uint32(out.Len())
		var h [30]byte
		le.PutUint32(h[0:], 0x04034b50)
		le.PutUint16(h[4:], 20)      // version needed
		le.PutUint16(h[6:], 1|1<<11) // encrypted, UTF-8 names
		le.PutUint16(h[8:], 0)       // stored
		le.PutUint16(h[10:], dosTime)
		le.PutUint16(h[12:], dosDate)
		le.PutUint32(h[14:], crc)
		le.PutUint32(h[18:], uint32(len(enc)))
		le.PutUint32(h[22:], uint32(len(e.Data)))
		le.PutUint16(h[26:], uint16(len(e.Name)))
		out.Write(h[:])
		out.WriteString(e.Name)
		out.Write(enc)
		dir = append(dir, cdir{e.Name, crc, uint32(len(e.Data)), off})
	}
	cdStart := uint32(out.Len())
	for i, d := range dir {
		var h [46]byte
		le.PutUint32(h[0:], 0x02014b50)
		le.PutUint16(h[4:], 20)
		le.PutUint16(h[6:], 20)
		le.PutUint16(h[8:], 1|1<<11)
		le.PutUint16(h[10:], 0)
		le.PutUint16(h[12:], dosTime)
		le.PutUint16(h[14:], dosDate)
		le.PutUint32(h[16:], d.crc)
		le.PutUint32(h[20:], d.size+12)
		le.PutUint32(h[24:], d.size)
		le.PutUint16(h[28:], uint16(len(d.name)))
		le.PutUint32(h[42:], d.off)
		out.Write(h[:])
		out.WriteString(d.name)
		_ = i
	}
	cdSize := uint32(out.Len()) - cdStart
	var end [22]byte
	le.PutUint32(end[0:], 0x06054b50)
	le.PutUint16(end[8:], uint16(len(dir)))
	le.PutUint16(end[10:], uint16(len(dir)))
	le.PutUint32(end[12:], cdSize)
	le.PutUint32(end[16:], cdStart)
	out.Write(end[:])
	return out.Bytes()
}
