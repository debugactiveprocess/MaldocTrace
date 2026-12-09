package emulation

import (
	"bytes"
	"strings"
)

// A simulated HTTP request has no real response. Loaders commonly check
// that the body is not trivially small before saving and running it
// ("If LenB(http.ResponseBody) < 64 Then Exit Function"), so an empty body
// would stop the emulation just before the step that matters. The body is
// therefore a placeholder of plausible size that names its URL; writing it
// to a file is reported as a simulated download, without a content hash.

var simulatedMagic = []byte("MALDOCTRACE-SIMULATED-DOWNLOAD\x00")

const simulatedSize = 4096

func simulatedDownload(url string) []byte {
	b := make([]byte, 0, simulatedSize)
	b = append(b, simulatedMagic...)
	b = append(b, url...)
	b = append(b, 0)
	for len(b) < simulatedSize {
		b = append(b, ' ')
	}
	return b
}

// simulatedSource reports whether b starts with a simulated download, and
// its URL.
func simulatedSource(b []byte) (string, bool) {
	if !bytes.HasPrefix(b, simulatedMagic) {
		return "", false
	}
	rest := b[len(simulatedMagic):]
	if i := bytes.IndexByte(rest, 0); i >= 0 {
		rest = rest[:i]
	}
	return strings.TrimSpace(string(rest)), true
}
