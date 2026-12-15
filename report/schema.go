// Package report defines the versioned JSON schema and the human-readable text
// renderer for analysis results.
package report

import (
	"github.com/debugactiveprocess/MaldocTrace/malconf"
	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// SchemaVersion is the version of the JSON schema emitted by this tool.
const SchemaVersion = "1.11.0"

// MethodVBEWrite prefixes the Method of decoded strings that are VBA source
// written through the VBE at run time (CodeModule.ReplaceLine, InsertLines,
// AddFromString) and absent from the stored modules: decrypted or generated
// code.
const MethodVBEWrite = "VBE CodeModule."

// FactDecodedModule starts the artifact fact that marks a module delivered
// decoded (its source as it ran, decrypted code in place).
const FactDecodedModule = "decoded module"

// FileTypeVBASource is the file type of VBA code a macro writes into a VBA
// project (an artifact, not a file on disk).
const FileTypeVBASource = "VBA source (code module)"

// Report is the top-level, self-contained analysis result for one file.
type Report struct {
	// Verdict summarises the evidence: malicious | suspicious | clean |
	// unknown (analysis incomplete and nothing found). RiskScore (0-100) and
	// VerdictReasons explain how it was reached.
	Verdict         string           `json:"verdict"`
	RiskScore       int              `json:"risk_score"`
	VerdictReasons  []string         `json:"verdict_reasons,omitempty"`
	Commands        []Command        `json:"commands"`
	DecodedPayloads []DecodedPayload `json:"decoded_payloads"`
	ScriptCalls     []ScriptCall     `json:"script_calls"`
	// StaticFindings are structural observations that need no emulation:
	// template injection, external OLE links, DDE fields, VBA stomping.
	StaticFindings []StaticFinding `json:"static_findings"`
	// MacroSheets lists Excel 4.0 (XLM) macro sheets and their formulas.
	MacroSheets []MacroSheet `json:"macro_sheets,omitempty"`
	// Properties are document properties and variables macros can read.
	Properties []Property `json:"document_properties,omitempty"`
	// StorageTimes are the creation/modification times of the CFB
	// storages (root, VBA project, OLE objects), for timelines.
	StorageTimes      []StorageTime `json:"storage_timestamps,omitempty"`
	Indicators        []IOC         `json:"indicators"`
	OperationalStatus string        `json:"operational_status"`
	SemanticCoverage  string        `json:"semantic_coverage"`
	SchemaVersion     string        `json:"schema_version"`
	ToolVersion       string        `json:"tool_version"`
	File              FileInfo      `json:"file"`
	Format            string        `json:"format"`
	Status            string        `json:"status"` // complete | partial | failed | timeout
	Macros            string        `json:"macros"` // present | absent | unknown
	Encrypted         bool          `json:"encrypted"`
	// Decryption tells how an encrypted document was opened (scheme and
	// the password that worked) or why it could not be.
	Decryption  *Decryption  `json:"decryption,omitempty"`
	Coverage    Coverage     `json:"coverage"`
	Projects    []Project    `json:"projects,omitempty"`
	Modules     []Module     `json:"modules,omitempty"`
	EntryPoints []EntryPoint `json:"entry_points,omitempty"`
	Decoded     []DecodedStr `json:"decoded_strings,omitempty"`
	Events      []Event      `json:"events,omitempty"`
	IOCs        []IOC        `json:"iocs,omitempty"`
	Artifacts   []Artifact   `json:"artifacts,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
	LimitsHit   []string     `json:"limits_hit,omitempty"`
	// Checks names the structures that were examined (macros, fields,
	// templates, embedded objects...), so a clean result says what it covers.
	Checks []string `json:"checks,omitempty"`
	// Children are the reports of files found inside this one: embedded
	// documents and objects, archive members, email attachments.
	Children []Child `json:"children,omitempty"`
	// Chain is the execution chain: the analysed file and every layer
	// reached from it (embedded and archived files, files written by the
	// code, decoded payloads, launched commands), as one tree. It is set on
	// the top-level report only; child reports are part of it.
	Chain *Layer `json:"chain,omitempty"`
	// Shortcut is the content of a Windows shortcut (.lnk) input.
	Shortcut *Shortcut `json:"shortcut,omitempty"`
	// PDF describes a PDF input: its objects, encryption and the actions
	// that run on their own.
	PDF *PDFDocument `json:"pdf,omitempty"`
	// CodeSimilarity is the similarity hash of the input's own code: its
	// VBA modules and Excel 4.0 macro sheets together, or the script.
	CodeSimilarity *CodeSimilarity `json:"code_similarity,omitempty"`
	// MalwareConfigs are the configurations read from recovered final
	// stages of known families: addresses, keys, persistence.
	MalwareConfigs []MalwareConfig `json:"malware_configs,omitempty"`
	DurationMs     int64           `json:"duration_ms"`
	Stats          Stats           `json:"stats"`
}

// MalwareConfig is the configuration of one recognised stage. EvidenceID
// names the decoded payload it was read from; Artifact the written file.
type MalwareConfig struct {
	EvidenceID string `json:"evidence_id,omitempty"`
	Artifact   string `json:"artifact,omitempty"`
	malconf.Config
}

// CodeSimilarity is a hash of code after normalisation (comments and
// layout dropped, literals and constant expressions replaced, identifiers
// renamed, declarations and unused literal assignments removed, procedure
// order ignored). It stays the same across the random names, split strings
// and junk code a builder gives each sample, so it groups the samples of
// one campaign or builder.
type CodeSimilarity struct {
	// Algorithm names the normalisation; hashes compare only within it.
	Algorithm string `json:"algorithm"`
	// Hash (SHA-256, hex) is equal when the normalised code is the same.
	Hash string `json:"hash"`
	// SimHash (64 bits, hex) is near, in differing bits, for code that
	// differs in a few statements: 0 is the same code, unrelated code is
	// around 32.
	SimHash string `json:"simhash"`
	// Tokens and Blocks (procedures) count the code hashed.
	Tokens    int      `json:"tokens"`
	Blocks    int      `json:"blocks"`
	Languages []string `json:"languages,omitempty"`
}

// Layer is one step of the execution chain.
type Layer struct {
	// ID is the layer's position in the tree ("1", "1.2", "1.2.1").
	ID string `json:"id"`
	// Type is the format of an analysed file (ooxml, rtf, vbscript...),
	// the file type of an artifact or payload, or "command".
	Type string `json:"type"`
	Name string `json:"name,omitempty"`
	// SHA256 and Size identify the layer's content (empty for a command).
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
	// ReachedBy tells how the layer was reached from its parent: input,
	// embedded_object, archive_member, email_attachment, onenote_file,
	// script_stage, written_file, decoded_payload, command.
	ReachedBy string `json:"reached_by"`
	// Location is where the layer was found in its parent (stream, member
	// path, file path written by the code), or the command line.
	Location string `json:"location,omitempty"`
	// Ref is the ID of the entry the layer comes from in the report that
	// holds it (artifact-N, payload-N, command-N); Report is the path of
	// that report in children ("" for the top level, "0.2" for
	// children[0].report.children[2]).
	Ref    string `json:"ref,omitempty"`
	Report string `json:"report,omitempty"`
	// Verdict is set for layers analysed as a file of their own.
	Verdict string `json:"verdict,omitempty"`
	// Findings are the main findings of the layer (kinds, deduplicated).
	Findings []string `json:"findings,omitempty"`
	// Indicators are the network indicators (URLs, domains, IPv4
	// addresses) found at this layer.
	Indicators []string `json:"indicators,omitempty"`
	Children   []*Layer `json:"children,omitempty"`
}

// Child is the analysis of a file found inside the analysed one.
type Child struct {
	// Source tells where it came from: embedded_object, archive_member,
	// email_attachment, onenote_file...
	Source string `json:"source"`
	// Name is the member name, attachment file name or object location.
	Name   string  `json:"name"`
	Report *Report `json:"report"`
}

// FileInfo identifies the analysed input.
type FileInfo struct {
	Path   string `json:"path,omitempty"`
	Name   string `json:"name,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Coverage declares which language features were exercised and the gaps found.
type Coverage struct {
	FormatsSupported    []string `json:"formats_supported"`
	ParsedProcedures    int      `json:"parsed_procedures"`
	EmulatedProcedures  int      `json:"emulated_procedures"`
	SupportedFeatures   []string `json:"supported_features"`
	UnsupportedFound    []string `json:"unsupported_found,omitempty"`
	ConditionalCompiled bool     `json:"conditional_compiled"`
}

// Project describes a VBA project found in the container.
type Project struct {
	Name       string `json:"name"`
	DirStream  string `json:"dir_stream,omitempty"`
	SourceFile string `json:"source_file,omitempty"`
	Codepage   uint16 `json:"codepage,omitempty"`
	SysKind    uint32 `json:"sys_kind,omitempty"`
	LCID       uint32 `json:"lcid,omitempty"`
}

// Module describes one extracted module.
type Module struct {
	Name       string `json:"name"`
	FileName   string `json:"file_name,omitempty"`
	Type       string `json:"type,omitempty"`
	Codepage   uint16 `json:"codepage,omitempty"`
	SourceFile string `json:"source_file,omitempty"`
	CodeLen    int    `json:"code_len"`
	// FromPCode is set when the code analysed was rebuilt from the
	// module's compiled p-code instead of its (stomped) source, and
	// PCodeSource holds that rebuilt code.
	FromPCode   bool   `json:"from_pcode,omitempty"`
	PCodeSource string `json:"pcode_source,omitempty"`
	// Similarity is the similarity hash of this module's code alone.
	Similarity *CodeSimilarity `json:"code_similarity,omitempty"`
}

// EntryPoint is an auto-executable procedure.
type EntryPoint struct {
	Module  string `json:"module"`
	Proc    string `json:"proc"`
	Trigger string `json:"trigger,omitempty"`
	Line    int    `json:"line,omitempty"`
}

// DecodedStr is a reconstructed string with provenance and discovery method.
type DecodedStr struct {
	Value  string `json:"value"`
	Kind   string `json:"kind"`             // static | observed | heuristic | literal
	Method string `json:"method,omitempty"` // how it was rebuilt: literal, concatenation+Chr, ...
	Module string `json:"module,omitempty"`
	Proc   string `json:"proc,omitempty"`
	Line   int    `json:"line,omitempty"`
	Col    int    `json:"col,omitempty"`
}

// Event is a recorded (simulated) operational observation.
type Event struct {
	Receiver          string             `json:"receiver,omitempty"`
	Method            string             `json:"method,omitempty"`
	Arguments         []runtime.Argument `json:"arguments,omitempty"`
	CallChain         []string           `json:"call_chain,omitempty"`
	LocationInherited bool               `json:"location_inherited,omitempty"`
	ID                int                `json:"id"`
	Type              string             `json:"type"`
	Module            string             `json:"module,omitempty"`
	Proc              string             `json:"proc,omitempty"`
	Line              int                `json:"line,omitempty"`
	Col               int                `json:"col,omitempty"`
	Raw               []string           `json:"raw,omitempty"`
	Resolved          []string           `json:"resolved,omitempty"`
	Simulated         bool               `json:"simulated"`
	Speculative       bool               `json:"speculative"`
	Extra             map[string]string  `json:"extra,omitempty"`
}

// IOC is a deduplicated indicator with its occurrences and evidence.
type IOC struct {
	ID        string `json:"id,omitempty"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Discovery string `json:"discovery"` // literal | static | observed | heuristic
	// SameAs names the command or payload whose full text equals Value, so
	// renderers can print a reference instead of repeating it.
	SameAs string `json:"same_as,omitempty"`
	// PartOf names the recovered script this value is a fragment of.
	PartOf      string       `json:"part_of,omitempty"`
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

// Occurrence links an IOC to the exact evidence that produced it.
type Occurrence struct {
	Discovery  string `json:"discovery,omitempty"`
	EvidenceID string `json:"evidence_id,omitempty"`
	Module     string `json:"module,omitempty"`
	Proc       string `json:"proc,omitempty"`
	Line       int    `json:"line,omitempty"`
	Col        int    `json:"col,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
	FromEvent  bool   `json:"from_event,omitempty"`
}

// Artifact is a reconstructed payload or file with its hash.
// FileTypeDownload marks a file the code downloads and writes, whose
// content is not available (the analysis makes no network requests); its
// SHA256 is empty.
const FileTypeDownload = "downloaded file (content not fetched)"

type Artifact struct {
	Name      string `json:"name,omitempty"`
	Path      string `json:"path,omitempty"`
	SHA256    string `json:"sha256"`
	Size      int    `json:"size"`
	Discovery string `json:"discovery"`
	Module    string `json:"module,omitempty"`
	Proc      string `json:"proc,omitempty"`
	// FileType and Facts identify the content (PE, JAR, script...).
	FileType string   `json:"file_type,omitempty"`
	Facts    []string `json:"facts,omitempty"`
	Raw      []byte   `json:"-"` // file content, for --dump-payloads
}

// Diagnostic is a non-fatal observation from any pipeline stage.
type Diagnostic struct {
	ID          string   `json:"id,omitempty"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Severity    string   `json:"severity"`
	Stage       string   `json:"stage"`
	Module      string   `json:"module,omitempty"`
	Line        int      `json:"line,omitempty"`
	Message     string   `json:"message"`
}

// Stats summarises work performed.
type Stats struct {
	StepsExecuted      int `json:"steps_executed"`
	EventsRecorded     int `json:"events_recorded"`
	IOCCount           int `json:"ioc_count"`
	DecodedStringCount int `json:"decoded_string_count"`
	LoopLimitHits      int `json:"loop_limit_hits"`
}

// StaticFinding is a structural observation made without emulation.
type StaticFinding struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`     // template_injection | external_ole | dde | external_link | vba_stomping | ...
	Severity string `json:"severity"` // high | medium | low | info
	Location string `json:"location"` // container part or stream
	Target   string `json:"target,omitempty"`
	Detail   string `json:"detail,omitempty"`
	// Evidence lists supporting values (e.g. p-code strings missing from source).
	Evidence []string `json:"evidence,omitempty"`
	// Attack lists the MITRE ATT&CK techniques the finding shows.
	Attack []string `json:"attack,omitempty"`
}

// MacroSheet is an Excel 4.0 macro sheet.
type MacroSheet struct {
	Name       string       `json:"name"`
	Visibility string       `json:"visibility"` // visible | hidden | very_hidden
	Source     string       `json:"source,omitempty"`
	Formulas   []XLMFormula `json:"formulas"`
}

// XLMFormula is one formula cell of a macro sheet.
type XLMFormula struct {
	Cell    string `json:"cell"`
	Formula string `json:"formula"`
	Value   string `json:"value,omitempty"`
	// Undecoded is set when the formula tokens could not be fully decompiled.
	Undecoded bool `json:"undecoded,omitempty"`
}

// Property is a document property or document variable.
// StorageTime is a CFB storage's creation and modification time (RFC 3339,
// UTC; empty when unset).
type StorageTime struct {
	Path     string `json:"path"`
	Created  string `json:"created,omitempty"`
	Modified string `json:"modified,omitempty"`
}

type Property struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Kind   string `json:"kind"` // builtin | custom | variable
	Source string `json:"source,omitempty"`
}

// Decryption describes the encryption of a document and the attempt to open
// it with candidate passwords.
type Decryption struct {
	Scheme    string `json:"scheme"`
	Decrypted bool   `json:"decrypted"`
	Password  string `json:"password,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Shortcut describes a Windows shell link (.lnk): what it starts and the
// metadata of the machine that created it.
type Shortcut struct {
	// CommandLine is what Windows runs on a double click: Target followed
	// by Arguments.
	CommandLine  string `json:"command_line"`
	Target       string `json:"target"`
	Arguments    string `json:"arguments,omitempty"`
	WorkingDir   string `json:"working_dir,omitempty"`
	RelativePath string `json:"relative_path,omitempty"`
	Description  string `json:"description,omitempty"`
	IconLocation string `json:"icon_location,omitempty"`
	IconIndex    int32  `json:"icon_index,omitempty"`
	ShowCommand  string `json:"show_command"`
	// EnvTarget is the target with environment variables, as stored in the
	// EnvironmentVariableDataBlock (Windows uses it before the other paths).
	EnvTarget     string   `json:"env_target,omitempty"`
	IDListPath    string   `json:"idlist_path,omitempty"`
	IDList        []string `json:"idlist,omitempty"`
	LocalBasePath string   `json:"local_base_path,omitempty"`
	NetworkShare  string   `json:"network_share,omitempty"`
	DriveType     string   `json:"drive_type,omitempty"`
	DriveSerial   string   `json:"drive_serial,omitempty"`
	VolumeLabel   string   `json:"volume_label,omitempty"`
	// Target file metadata copied into the link when it was created.
	TargetCreated  string `json:"target_created,omitempty"`
	TargetModified string `json:"target_modified,omitempty"`
	TargetAccessed string `json:"target_accessed,omitempty"`
	TargetSize     uint32 `json:"target_size,omitempty"`
	// TrackerDataBlock: NetBIOS name of the machine the link was created on,
	// and the distributed link tracking IDs (the file droid of a
	// time-based UUID carries a MAC address).
	MachineID     string   `json:"machine_id,omitempty"`
	FileDroid     string   `json:"file_droid,omitempty"`
	VolumeDroid   string   `json:"volume_droid,omitempty"`
	DroidMAC      string   `json:"droid_mac,omitempty"`
	KnownFolderID string   `json:"known_folder_id,omitempty"`
	DarwinID      string   `json:"darwin_id,omitempty"`
	Flags         []string `json:"flags,omitempty"`
	ExtraBlocks   []string `json:"extra_blocks,omitempty"`
	// OverlaySize is the number of bytes appended after the shortcut.
	OverlaySize int `json:"overlay_size,omitempty"`
}

// PDFDocument is the structure of a PDF: what was read, whether it was
// encrypted, and the automatic actions.
type PDFDocument struct {
	Version       string `json:"version,omitempty"`
	Objects       int    `json:"objects"`
	ObjectStreams int    `json:"object_streams,omitempty"`
	Pages         int    `json:"pages"`
	// Encryption is set for encrypted files: the security handler, and
	// whether the empty user password opened it.
	Encryption *PDFEncryption `json:"encryption,omitempty"`
	// Markers counts active-content names (/JavaScript, /OpenAction...).
	Markers map[string]int `json:"markers,omitempty"`
	// Triggers are the actions that run without a click, as
	// "trigger: action type".
	Triggers      []string          `json:"triggers,omitempty"`
	Scripts       int               `json:"scripts"`
	Launches      int               `json:"launches,omitempty"`
	Links         int               `json:"links,omitempty"`
	EmbeddedFiles int               `json:"embedded_files,omitempty"`
	Info          map[string]string `json:"info,omitempty"`
}

// PDFEncryption is the security handler of an encrypted PDF.
type PDFEncryption struct {
	Filter    string `json:"filter"`
	Version   int    `json:"v"`
	Revision  int    `json:"r"`
	KeyBits   int    `json:"key_bits,omitempty"`
	Method    string `json:"method,omitempty"`
	Decrypted bool   `json:"decrypted"`
	Note      string `json:"note,omitempty"`
}
