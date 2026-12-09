package pdf

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// Encryption describes the security handler of an encrypted PDF.
type Encryption struct {
	Filter    string // Standard, or another handler (not supported)
	V, R      int
	KeyBits   int
	Method    string // RC4, AESV2, AESV3, Identity
	Decrypted bool   // opened with the empty user password
	Note      string // why it was not decrypted
}

var padding = []byte{0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
	0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A}

// decrypter decrypts the strings and streams of one object.
type decrypter struct {
	key    []byte
	aes    bool // AES-CBC with the IV in front (else RC4)
	perObj bool // R2-R4: a key per object
	strID  bool // strings use the Identity filter
	stmID  bool // streams use the Identity filter
}

func (d *decrypter) objKey(num, gen int) []byte {
	if !d.perObj {
		return d.key
	}
	k := append([]byte{}, d.key...)
	k = append(k, byte(num), byte(num>>8), byte(num>>16), byte(gen), byte(gen>>8))
	if d.aes {
		k = append(k, "sAlT"...)
	}
	sum := md5.Sum(k)
	return sum[:min(len(d.key)+5, 16)]
}

func (d *decrypter) decrypt(data []byte, num, gen int) []byte {
	key := d.objKey(num, gen)
	if !d.aes {
		c, err := rc4.NewCipher(key)
		if err != nil {
			return data
		}
		out := make([]byte, len(data))
		c.XORKeyStream(out, data)
		return out
	}
	return aesCBC(key, data, true)
}

// aesCBC decrypts AES-CBC data with the IV in its first 16 bytes; strip
// removes PKCS#5 padding.
func aesCBC(key, data []byte, strip bool) []byte {
	if len(data) < 32 || len(data)%16 != 0 {
		if len(data) >= 16 && len(data)%16 != 0 {
			data = data[:len(data)-len(data)%16]
		}
		if len(data) < 32 {
			return nil
		}
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return data
	}
	out := make([]byte, len(data)-16)
	cipher.NewCBCDecrypter(blk, data[:16]).CryptBlocks(out, data[16:])
	if strip && len(out) > 0 {
		if p := int(out[len(out)-1]); p >= 1 && p <= 16 && p <= len(out) {
			out = out[:len(out)-p]
		}
	}
	return out
}

func intOf(o Object) int {
	switch v := o.(type) {
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

func strOf(o Object) []byte {
	if s, ok := o.(String); ok {
		return s
	}
	return nil
}

// newDecrypter derives the file key from the Encrypt dictionary with the
// empty user password.
func newDecrypter(enc Dict, id []byte) (*decrypter, *Encryption) {
	info := &Encryption{Filter: enc.Name("Filter"), V: intOf(enc["V"]), R: intOf(enc["R"]), KeyBits: intOf(enc["Length"])}
	if info.Filter != "Standard" {
		info.Note = "security handler " + info.Filter + " is not supported"
		return nil, info
	}
	if info.KeyBits == 0 {
		info.KeyBits = 40
	}
	d := &decrypter{perObj: info.R <= 4}
	info.Method = "RC4"
	if info.V >= 4 {
		cf, _ := enc["CF"].(Dict)
		method := func(name string) string {
			if name == "Identity" {
				return "Identity"
			}
			if f, ok := cf[name].(Dict); ok {
				return f.Name("CFM")
			}
			return ""
		}
		stm, str := enc.Name("StmF"), enc.Name("StrF")
		if stm == "" {
			stm = "Identity"
		}
		if str == "" {
			str = "Identity"
		}
		d.stmID, d.strID = stm == "Identity", str == "Identity"
		m := method(stm)
		if m == "Identity" || m == "" {
			m = method(str)
		}
		switch m {
		case "AESV2":
			d.aes, info.Method, info.KeyBits = true, "AESV2", 128
		case "AESV3":
			d.aes, info.Method, info.KeyBits = true, "AESV3", 256
		case "V2", "None", "Identity", "":
			if m == "Identity" {
				info.Method = "Identity"
			}
		default:
			info.Note = "crypt filter method " + m + " is not supported"
			return nil, info
		}
	}
	o, u := strOf(enc["O"]), strOf(enc["U"])
	switch {
	case info.R >= 5:
		key, ok := keyR56(info.R, u, strOf(enc["UE"]))
		if !ok {
			info.Note = "the document needs a user password to open"
			return nil, info
		}
		d.key, d.aes, info.Method, info.KeyBits = key, true, "AESV3", 256
	case info.R >= 2:
		n := info.KeyBits / 8
		if info.R == 2 {
			n = 5
		}
		if n < 5 || n > 16 {
			n = 5
		}
		p := uint32(intOf(enc["P"]))
		h := md5.New()
		h.Write(padding)
		h.Write(o)
		var pb [4]byte
		binary.LittleEndian.PutUint32(pb[:], p)
		h.Write(pb[:])
		h.Write(id)
		if em, ok := enc["EncryptMetadata"].(bool); ok && !em && info.R >= 4 {
			h.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
		}
		key := h.Sum(nil)
		if info.R >= 3 {
			for i := 0; i < 50; i++ {
				s := md5.Sum(key[:n])
				key = s[:]
			}
		}
		key = key[:n]
		if !checkUserR234(info.R, key, id, u) {
			info.Note = "the document needs a user password to open"
			return nil, info
		}
		d.key = key
	default:
		info.Note = fmt.Sprintf("revision %d is not supported", info.R)
		return nil, info
	}
	info.Decrypted = true
	return d, info
}

func checkUserR234(r int, key, id, u []byte) bool {
	if len(u) < 16 {
		return true // nothing to check against; try the key
	}
	if r == 2 {
		c, _ := rc4.NewCipher(key)
		out := make([]byte, 32)
		c.XORKeyStream(out, padding)
		return len(u) >= 32 && bytes.Equal(out, u[:32])
	}
	h := md5.New()
	h.Write(padding)
	h.Write(id)
	x := h.Sum(nil)
	for i := 0; i < 20; i++ {
		k := make([]byte, len(key))
		for j := range key {
			k[j] = key[j] ^ byte(i)
		}
		c, _ := rc4.NewCipher(k)
		c.XORKeyStream(x, x)
	}
	return bytes.Equal(x[:16], u[:16])
}

// keyR56 validates the empty user password and returns the file key
// (revisions 5 and 6, AES-256).
func keyR56(r int, u, ue []byte) ([]byte, bool) {
	if len(u) < 48 || len(ue) < 32 {
		return nil, false
	}
	hashOf := func(salt []byte) []byte {
		if r == 5 {
			s := sha256.Sum256(salt)
			return s[:]
		}
		return hash2B(nil, salt, nil)
	}
	if !bytes.Equal(hashOf(u[32:40]), u[:32]) {
		return nil, false
	}
	ik := hashOf(u[40:48])
	blk, err := aes.NewCipher(ik)
	if err != nil {
		return nil, false
	}
	key := make([]byte, 32)
	cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(key, ue[:32])
	return key, true
}

// hash2B is the hash of ISO 32000-2 algorithm 2.B.
func hash2B(pwd, salt, udata []byte) []byte {
	h := sha256.New()
	h.Write(pwd)
	h.Write(salt)
	h.Write(udata)
	k := h.Sum(nil)
	for i := 0; ; i++ {
		k1 := bytes.Repeat(append(append(append([]byte{}, pwd...), k...), udata...), 64)
		blk, _ := aes.NewCipher(k[:16])
		e := make([]byte, len(k1))
		cipher.NewCBCEncrypter(blk, k[16:32]).CryptBlocks(e, k1)
		sum := 0
		for _, c := range e[:16] {
			sum += int(c)
		}
		var hh hash.Hash
		switch sum % 3 {
		case 0:
			hh = sha256.New()
		case 1:
			hh = sha512.New384()
		default:
			hh = sha512.New()
		}
		hh.Write(e)
		k = hh.Sum(nil)
		if i >= 63 && int(e[len(e)-1]) <= i-31 { // rounds are counted from 1
			break
		}
		if i > 1000 {
			break
		}
	}
	return k[:32]
}

// decryptObject decrypts the strings (and the stream data) of an object
// in place.
func (d *decrypter) decryptObject(o Object, num, gen int) Object {
	switch v := o.(type) {
	case String:
		if d.strID {
			return v
		}
		return String(d.decrypt(v, num, gen))
	case Array:
		for i := range v {
			v[i] = d.decryptObject(v[i], num, gen)
		}
		return v
	case Dict:
		for k, x := range v {
			v[k] = d.decryptObject(x, num, gen)
		}
		return v
	case *Stream:
		v.Dict = d.decryptObject(v.Dict, num, gen).(Dict)
		if !d.stmID && v.Dict.Name("Type") != "XRef" {
			if names, _ := filters(v.Dict); !(len(names) > 0 && names[0] == "Crypt") {
				v.Raw = d.decrypt(v.Raw, num, gen)
			}
		}
		return v
	}
	return o
}
