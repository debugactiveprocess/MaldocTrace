package cfbtest

import (
	"crypto/md5"
	"crypto/rc4"
	"encoding/binary"
)

// EncryptedMacroWorkbook is MacroWorkbook encrypted with BIFF8 RC4 under
// password ([MS-OFFCRYPTO] 2.3.6, [MS-XLS] 2.2.10). The salt is fixed, so
// the same arguments always give the same file.
func EncryptedMacroWorkbook(password, macroName string, hidden bool, autoRow, autoCol uint16, label string, formulas []Formula) []byte {
	salt := []byte("0123456789abcdef")
	h0 := md5.Sum(u16le(password))
	var buf []byte
	for range 16 {
		buf = append(append(buf, h0[:5]...), salt...)
	}
	h1 := md5.Sum(buf)
	blockCipher := func(block uint32) *rc4.Cipher {
		key := md5.Sum(binary.LittleEndian.AppendUint32(append([]byte(nil), h1[:5]...), block))
		c, err := rc4.NewCipher(key[:])
		if err != nil {
			panic(err) // a 16-byte key is always valid
		}
		return c
	}

	verifier := []byte("verifier-16bytes")
	vh := md5.Sum(verifier)
	check := append(append([]byte(nil), verifier...), vh[:]...)
	blockCipher(0).XORKeyStream(check, check)
	filePass := Cat([]byte{1, 0, 1, 0, 1, 0}, salt, check)

	stream := MacroWorkbookStream(filePass, macroName, hidden, autoRow, autoCol, label, formulas)
	// The key stream covers every byte and is renewed every 1024 bytes;
	// record headers and a few records stay in clear.
	const blockSize = 1024
	keys := make([]byte, len(stream))
	for i := 0; i < len(keys); i += blockSize {
		end := min(i+blockSize, len(keys))
		blockCipher(uint32(i/blockSize)).XORKeyStream(keys[i:end], keys[i:end])
	}
	for pos := 0; pos+4 <= len(stream); {
		typ := binary.LittleEndian.Uint16(stream[pos:])
		start := pos + 4
		end := start + int(binary.LittleEndian.Uint16(stream[pos+2:]))
		switch typ {
		case 0x0809, 0x002F: // BOF, FILEPASS
			start = end
		case 0x0085: // BOUNDSHEET: the stream position is not encrypted
			start += 4
		}
		for i := start; i < end; i++ {
			stream[i] ^= keys[i]
		}
		pos = end
	}
	return Build(Stream{Name: "Workbook", Data: stream})
}
