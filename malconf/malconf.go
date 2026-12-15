// Package malconf extracts the configuration of known malware families from
// a recovered final stage: where it calls home, what it installs, how it
// stays. An extractor looks at one stage (a decoded script or a binary) and
// either recognises its family and returns a typed configuration, or
// returns nothing. Nothing is executed.
package malconf

import "sort"

// Confidence of a family attribution.
const (
	High   = "high"   // the structure is specific to the family
	Medium = "medium" // typical of the family, but also seen elsewhere
	Low    = "low"    // a generic technique, named for what it does
)

// Stage is a recovered final stage.
type Stage struct {
	// Language of a script ("PowerShell", "VBScript", "JScript"); empty
	// for binaries.
	Language string
	// Text is the script, deobfuscated when a deobfuscated form exists.
	Text string
	// Data is the content of a binary stage (PE, shellcode, raw data).
	Data []byte
}

// Endpoint is a command-and-control or download address.
type Endpoint struct {
	// Role tells what the address is for: c2, download, post.
	Role     string `json:"role"`
	Protocol string `json:"protocol,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	// URL is set when the configuration holds a whole URL, or when host,
	// port and path make one.
	URL string `json:"url,omitempty"`
}

// Config is the configuration of one recognised stage.
type Config struct {
	Family     string `json:"family"`
	Confidence string `json:"confidence"`
	// Extractor names the code that produced the configuration.
	Extractor string     `json:"extractor"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	UserAgent string     `json:"user_agent,omitempty"`
	// Keys are encryption keys and public keys (hex unless noted).
	Keys        map[string]string `json:"keys,omitempty"`
	Mutex       string            `json:"mutex,omitempty"`
	CampaignID  string            `json:"campaign_id,omitempty"`
	InstallPath string            `json:"install_path,omitempty"`
	// Persistence lists what keeps the malware across reboots (registry
	// values, scheduled tasks), as "kind: detail".
	Persistence []string `json:"persistence,omitempty"`
	// Settings are the other values of the configuration, by name.
	Settings map[string]string `json:"settings,omitempty"`
	// Notes say what could not be read and why.
	Notes []string `json:"notes,omitempty"`
}

// Extractor recognises one family.
type Extractor interface {
	// Name identifies the extractor in the configuration it returns.
	Name() string
	// Extract returns the configuration of the stage, or nil when the
	// stage is not the extractor's family.
	Extract(s Stage) *Config
}

var registry []Extractor

// Register adds an extractor. Extractors run in registration order.
func Register(e Extractor) { registry = append(registry, e) }

// Extractors returns the names of the registered extractors.
func Extractors() []string {
	var out []string
	for _, e := range registry {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// Extract runs every extractor over a stage. An extractor that panics on
// hostile input is skipped.
func Extract(s Stage) []Config {
	var out []Config
	for _, e := range registry {
		if c := safe(e, s); c != nil {
			c.Extractor = e.Name()
			out = append(out, *c)
		}
	}
	return out
}

func safe(e Extractor, s Stage) (c *Config) {
	defer func() {
		if recover() != nil {
			c = nil
		}
	}()
	return e.Extract(s)
}

func init() {
	Register(guLoaderPS{})
	Register(psShellcodeRunner{})
	Register(cobaltStrikeBeacon{})
	Register(stager{})
}
