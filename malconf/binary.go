package malconf

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/payload"
)

// --- stagers ----------------------------------------------------------------
//
// The small first-stage code of Metasploit and Cobalt Strike (block_api):
// it connects to one address and runs what it receives. The static
// shellcode profile already reads the address; this names it as a
// configuration.

type stager struct{}

func (stager) Name() string { return "shellcode_stager" }

func (stager) Extract(s Stage) *Config {
	if len(s.Data) == 0 || len(s.Data) > 1<<20 {
		return nil
	}
	p := payload.ProfileShellcode(s.Data)
	if p == nil || p.Network == nil || p.Network.Host == "" {
		return nil
	}
	n := p.Network
	c := &Config{Family: "Metasploit or Cobalt Strike stager", Confidence: Medium, UserAgent: n.UserAgent,
		Settings: map[string]string{"stager": n.Kind}}
	e := Endpoint{Role: "c2", Host: n.Host, Port: n.Port, URL: n.URL()}
	switch n.Kind {
	case "download":
		// The profile keeps the whole address of a download in Host.
		e = endpointFromURL("download", n.Host)
		c.Family, c.Confidence = "Download-and-execute shellcode", Low
	case "reverse_http":
		e.Protocol = "http"
	case "reverse_https":
		e.Protocol = "https"
	case "reverse_tcp":
		e.Protocol = "tcp"
	}
	c.Endpoints = []Endpoint{e}
	if n.HostHeader != "" {
		c.Settings["host_header"] = n.HostHeader
	}
	if p.Hashing != "" {
		c.Settings["api_hashing"] = p.Hashing
	}
	if p.Arch != "" {
		c.Settings["architecture"] = p.Arch
	}
	c.Notes = append(c.Notes, "a stager downloads the implant from this address; the implant's own configuration is not in the stager")
	return c
}

// --- Cobalt Strike beacon ---------------------------------------------------
//
// A beacon carries its settings as a table of records (2-byte ID, 2-byte
// type, 2-byte length, value; big endian), XORed with one byte: 0x69 in
// version 3, 0x2E in version 4, or left in clear by tools that unpack it.
// The table starts with setting 1 (the beacon type, a 2-byte number).

type cobaltStrikeBeacon struct{}

func (cobaltStrikeBeacon) Name() string { return "cobaltstrike_beacon" }

var csBeaconTypes = map[uint16]string{0: "HTTP", 1: "Hybrid HTTP DNS", 2: "SMB", 4: "TCP", 8: "HTTPS", 16: "Bind TCP"}

// csNames are the settings reported, by ID.
var csNames = map[uint16]string{
	2: "port", 3: "sleep_ms", 5: "jitter_percent", 10: "http_post_uri", 14: "spawn_to", 15: "pipe_name",
	19: "dns_idle", 20: "dns_sleep_ms", 26: "http_get_verb", 27: "http_post_verb", 29: "spawn_to_x86",
	30: "spawn_to_x64", 31: "crypto_scheme", 32: "proxy", 37: "watermark", 40: "kill_date", 54: "host_header",
}

const csMaxSettings = 128

func (cobaltStrikeBeacon) Extract(s Stage) *Config {
	if len(s.Data) < 64 {
		return nil
	}
	start := []byte{0, 1, 0, 1, 0, 2}
	for _, key := range []byte{0x2E, 0x69, 0x00} {
		pat := make([]byte, len(start))
		for i, b := range start {
			pat[i] = b ^ key
		}
		for from := 0; ; {
			i := bytes.Index(s.Data[from:], pat)
			if i < 0 {
				break
			}
			off := from + i
			from = off + 1
			if c := parseBeacon(s.Data[off:], key); c != nil {
				return c
			}
		}
	}
	return nil
}

func parseBeacon(b []byte, key byte) *Config {
	if len(b) > 8192 {
		b = b[:8192]
	}
	d := make([]byte, len(b))
	for i := range b {
		d[i] = b[i] ^ key
	}
	fields := map[uint16][]byte{}
	types := map[uint16]uint16{}
	for pos, n := 0, 0; pos+6 <= len(d) && n < csMaxSettings; n++ {
		id, typ, size := binary.BigEndian.Uint16(d[pos:]), binary.BigEndian.Uint16(d[pos+2:]), int(binary.BigEndian.Uint16(d[pos+4:]))
		if id == 0 || typ < 1 || typ > 3 || id > 255 {
			break
		}
		if typ == 1 && size != 2 || typ == 2 && size != 4 || pos+6+size > len(d) {
			break
		}
		if _, dup := fields[id]; !dup {
			fields[id], types[id] = d[pos+6:pos+6+size], typ
		}
		pos += 6 + size
	}
	// A beacon has a type, a port, a sleep time, a public key and a server
	// list; fewer settings than that is a coincidence of bytes.
	if len(fields) < 8 || types[1] != 1 || types[2] != 1 || types[8] != 3 {
		return nil
	}
	num := func(id uint16) (uint32, bool) {
		v, ok := fields[id]
		switch {
		case ok && types[id] == 1:
			return uint32(binary.BigEndian.Uint16(v)), true
		case ok && types[id] == 2:
			return binary.BigEndian.Uint32(v), true
		}
		return 0, false
	}
	str := func(id uint16) string {
		if types[id] != 3 {
			return ""
		}
		v := fields[id]
		if i := bytes.IndexByte(v, 0); i >= 0 {
			v = v[:i]
		}
		for _, c := range v {
			if c < 0x20 || c > 0x7E {
				return ""
			}
		}
		return string(v)
	}
	bt, _ := num(1)
	port, _ := num(2)
	c := &Config{Family: "Cobalt Strike", Confidence: High, UserAgent: str(9), Settings: map[string]string{}, Keys: map[string]string{}}
	kind, ok := csBeaconTypes[uint16(bt)]
	if !ok {
		kind = fmt.Sprintf("type %d", bt)
	}
	c.Settings["beacon_type"] = kind
	switch key {
	case 0x2E:
		c.Settings["config_encoding"] = "XOR 0x2E (version 4)"
	case 0x69:
		c.Settings["config_encoding"] = "XOR 0x69 (version 3)"
	default:
		c.Settings["config_encoding"] = "none"
	}
	proto := "http"
	if bt&8 != 0 {
		proto = "https"
	}
	// The server list is "host,/uri,host,/uri".
	parts := strings.Split(str(8), ",")
	for i := 0; i+1 < len(parts); i += 2 {
		host, uri := strings.TrimSpace(parts[i]), strings.TrimSpace(parts[i+1])
		if host == "" {
			continue
		}
		e := Endpoint{Role: "c2", Protocol: proto, Host: host, Port: int(port)}
		if bt == 0 || bt&8 != 0 || bt == 1 {
			e.URL = proto + "://" + host
			if !(proto == "http" && port == 80) && !(proto == "https" && port == 443) && port != 0 {
				e.URL += ":" + strconv.Itoa(int(port))
			}
			e.URL += uri
		} else {
			e.Protocol = strings.ToLower(kind)
		}
		c.Endpoints = append(c.Endpoints, e)
	}
	if len(parts) == 1 && parts[0] != "" {
		c.Endpoints = append(c.Endpoints, Endpoint{Role: "c2", Protocol: proto, Host: parts[0], Port: int(port)})
	}
	for id, name := range csNames {
		if v, ok := num(id); ok {
			c.Settings[name] = strconv.FormatUint(uint64(v), 10)
		} else if v := str(id); v != "" {
			c.Settings[name] = v
		}
	}
	if w, ok := c.Settings["watermark"]; ok {
		c.CampaignID = w // the licence ID of the team server
	}
	if c.Settings["pipe_name"] != "" && bt == 2 {
		c.Mutex = c.Settings["pipe_name"]
	}
	if pk := fields[7]; types[7] == 3 && len(pk) > 0 {
		pk = bytes.TrimRight(pk, "\x00")
		c.Keys["public_key_der"] = hex.EncodeToString(pk)
	}
	if len(c.Keys) == 0 {
		c.Keys = nil
	}
	return c
}
