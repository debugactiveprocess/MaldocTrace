package payload

import (
	"regexp"
	"strings"
)

// A one-line cmd.exe dropper writes a Base64 or hex blob to a file with
// echo and decodes it with certutil, all in the command a shortcut or a
// macro runs:
//
//	cmd /c (echo 7365742068...)>%TEMP%\~v & certutil -decodehex %TEMP%\~v %TEMP%\x.bat & %TEMP%\x.bat
//	cmd /c (echo|set /p="TVNDRg...")>%TEMP%\a.b64 & (echo|set /p="...")>>%TEMP%\a.b64 & certutil -decode %TEMP%\a.b64 %TEMP%\a.cab
//
// EchoDecode reproduces it statically: it collects what the echo
// redirections write to each file and applies the certutil decodes.

// EchoDecoded is a file produced by certutil from echoed content.
type EchoDecoded struct {
	Path string // the certutil output file
	Data []byte
	Hex  bool // -decodehex (else -decode, Base64)
}

var reEchoRedirect = regexp.MustCompile(`(?i)\(\s*echo(?:\s*\|\s*set\s+/p\s*=\s*)?\s*(.*?)\s*\)\s*(>>?)\s*("?)([^"&|<>\r\n]+?)("?)\s*(?:&|$)`)

const maxEchoFile = 4 << 20

// EchoDecode returns the files a command line writes with echo and then
// decodes with certutil -decode/-decodehex.
func EchoDecode(cmd string) []EchoDecoded {
	low := strings.ToLower(cmd)
	if !strings.Contains(low, "echo") || !strings.Contains(low, "certutil") {
		return nil
	}
	files := map[string]*strings.Builder{}
	for _, m := range reEchoRedirect.FindAllStringSubmatch(cmd, 256) {
		text := strings.TrimSpace(m[1])
		if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
			text = text[1 : len(text)-1]
		}
		key := normFile(m[4])
		b := files[key]
		if b == nil || m[2] == ">" {
			b = &strings.Builder{}
			files[key] = b
		}
		if b.Len()+len(text) <= maxEchoFile {
			b.WriteString(text)
		}
	}
	if len(files) == 0 {
		return nil
	}
	var out []EchoDecoded
	for _, part := range splitCmdChain(cmd) {
		argv, err := SplitCommand(strings.TrimSpace(part))
		if err != nil || len(argv) == 0 {
			continue
		}
		c, ok := ParseCertutil(argv)
		if !ok {
			continue
		}
		src := files[normFile(c.In)]
		if src == nil {
			continue
		}
		data, err := DecodeCertutil([]byte(src.String()), c.Hex)
		if err != nil || len(data) == 0 {
			continue
		}
		out = append(out, EchoDecoded{Path: c.Out, Data: data, Hex: c.Hex})
	}
	return out
}

func normFile(p string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(p), `"`))
}

// splitCmdChain splits a cmd.exe line on &, && and || outside quotes, and
// drops the redirections after each command.
func splitCmdChain(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			quoted = !quoted
		case !quoted && (c == '&' || c == '|'):
			out = append(out, cur.String())
			cur.Reset()
			if i+1 < len(s) && s[i+1] == c {
				i++
			}
			continue
		}
		cur.WriteByte(c)
	}
	out = append(out, cur.String())
	for i, p := range out {
		if j := strings.IndexAny(p, "<>"); j >= 0 && !strings.Contains(p[:j], `"`) {
			out[i] = p[:j]
		}
	}
	return out
}
