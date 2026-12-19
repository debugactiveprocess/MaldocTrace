package report

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// TextOptions controls optional sections of the text rendering. The JSON
// output is never affected: it always carries the complete data.
type TextOptions struct {
	// ShowStrings adds the deduplicated "Reconstructed strings" section.
	ShowStrings bool
}

// Display limits for secondary sections, which reference primary entries by
// ID instead of repeating their full text.
const (
	secondaryPreview = 96
	valuePreview     = 200
	// maxBinaryDisplay bounds hex shown for large binaries (e.g. a PE);
	// shellcode-sized payloads are still shown in full.
	maxBinaryDisplay = 4096
	// maxFormulaLines bounds formula listings in text output.
	maxFormulaLines = 300
	// maxPropertyLines caps the document properties and variables shown in
	// text output (droppers can split a payload across hundreds of them).
	maxPropertyLines = 12
)

// RenderText renders a human-readable summary with default options.
func RenderText(r *Report) string { return RenderTextWith(r, TextOptions{}) }

// RenderTextWith renders a human-readable summary of the report.
func RenderTextWith(r *Report, opt TextOptions) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Verdict: %s (risk %d/100)\n", strings.ToUpper(r.Verdict), r.RiskScore)
	for i, reason := range r.VerdictReasons {
		if i == 8 {
			fmt.Fprintf(&b, "  ... %d more in JSON verdict_reasons\n", len(r.VerdictReasons)-i)
			break
		}
		fmt.Fprintf(&b, "  %s\n", reason)
	}
	fmt.Fprintf(&b, "MaldocTrace %s (schema %s)\n", r.ToolVersion, r.SchemaVersion)
	fmt.Fprintf(&b, "File: %s (%d bytes)\n", r.File.Name, r.File.Size)
	fmt.Fprintf(&b, "SHA-256: %s\n", r.File.SHA256)
	fmt.Fprintf(&b, "Format: %s\n", r.Format)
	fmt.Fprintf(&b, "Status: %s | Macros: %s\n", r.Status, r.Macros)
	fmt.Fprintf(&b, "Operational: %s | Semantic coverage: %s\n", r.OperationalStatus, r.SemanticCoverage)
	if s := r.CodeSimilarity; s != nil {
		fmt.Fprintf(&b, "Code similarity: %s (simhash %s; %d tokens in %d blocks; %s)\n", s.Hash, s.SimHash, s.Tokens, s.Blocks, strings.Join(s.Languages, ", "))
	}
	if r.Chain != nil && len(r.Chain.Children) > 0 {
		fmt.Fprintln(&b, "\n-- Execution chain (details below and in JSON chain) --")
		renderLayer(&b, r.Chain, "", "")
	}
	renderMalwareConfigs(&b, r.MalwareConfigs)
	if r.Shortcut != nil {
		renderShortcut(&b, r.Shortcut)
	}
	if r.PDF != nil {
		renderPDF(&b, r.PDF)
	}

	// Primary owners of event evidence: an event shown in full as a command,
	// payload or script call is referenced by that ID elsewhere.
	eventRefs := map[string][]string{}
	abbr := newAbbreviator(r)
	if len(r.StaticFindings) > 0 {
		fmt.Fprintln(&b, "\n-- Static findings --")
		for _, f := range r.StaticFindings {
			fmt.Fprintf(&b, "  [%s] %s (%s)\n", f.ID, f.Kind, f.Severity)
			if f.Target != "" {
				fmt.Fprintf(&b, "      Target: %s\n", printable(f.Target, 2*valuePreview, "static_findings"))
			}
			fmt.Fprintf(&b, "      Location: %s\n", f.Location)
			if f.Detail != "" {
				fmt.Fprintf(&b, "      Detail: %s\n", f.Detail)
			}
			if len(f.Attack) > 0 {
				fmt.Fprintf(&b, "      ATT&CK: %s\n", strings.Join(f.Attack, ", "))
			}
			for i, ev := range f.Evidence {
				if i == 10 {
					fmt.Fprintf(&b, "      ... %d more in JSON static_findings\n", len(f.Evidence)-i)
					break
				}
				fmt.Fprintf(&b, "      Evidence: %s\n", printable(abbr(ev), valuePreview, "static_findings"))
			}
		}
	}
	if len(r.Commands) > 0 {
		fmt.Fprintln(&b, "\n-- Recovered commands --")
		for _, c := range r.Commands {
			for _, ev := range c.EvidenceIDs {
				eventRefs[ev] = append(eventRefs[ev], c.ID)
			}
			fmt.Fprintf(&b, "  [%s] %s\n      Command: %s\n      Receiver: %s.%s\n      Source: %s\n      Discovery: %s\n      Execution: %s\n      Resolution: %s\n",
				c.ID, c.Kind, c.CommandLine, c.Receiver, c.Method, srcText(c.Source), c.Discovery, c.Execution, c.Resolution)
			if len(c.Attack) > 0 {
				fmt.Fprintf(&b, "      ATT&CK: %s\n", strings.Join(c.Attack, ", "))
			}
		}
	}
	if len(r.DecodedPayloads) > 0 {
		fmt.Fprintln(&b, "\n-- Decoded payloads and recovered scripts --")
		for _, p := range r.DecodedPayloads {
			if strings.HasPrefix(p.DerivedFrom, "event-") {
				eventRefs[p.DerivedFrom] = append(eventRefs[p.DerivedFrom], p.ID)
			}
			fmt.Fprintf(&b, "  [%s] %s\n", p.ID, p.Kind)
			fmt.Fprintf(&b, "      Category: %s", p.Category)
			if p.Language != "" {
				fmt.Fprintf(&b, " | Language: %s", p.Language)
			}
			fmt.Fprintf(&b, " | %d bytes", p.Size)
			if p.SHA256 != "" {
				fmt.Fprintf(&b, " | sha256=%s", p.SHA256)
			}
			fmt.Fprintln(&b)
			if len(p.Encoding) > 0 {
				fmt.Fprintf(&b, "      Encoding: %s\n", strings.Join(p.Encoding, " → "))
			}
			if p.FileType != "" {
				fmt.Fprintf(&b, "      File type: %s\n", p.FileType)
			}
			for _, f := range p.Facts {
				fmt.Fprintf(&b, "        %s\n", f)
			}
			for _, d := range p.Details {
				fmt.Fprintf(&b, "      Note: %s\n", d)
			}
			if len(p.Functions) > 0 {
				fmt.Fprintf(&b, "      Defines: %s\n", strings.Join(p.Functions, ", "))
			}
			if p.NormalizedContent != "" {
				fmt.Fprintf(&b, "      Content (normalized: %s; raw in JSON):\n%s\n", strings.Join(p.Normalization, ", "), indent(p.NormalizedContent, "        "))
			} else if limit := binaryLimit(p); p.Content != "" && p.Category == "binary" && isHex(p.Content) && len(p.Content) > 2*limit {
				fmt.Fprintf(&b, "      Content (hex, first %d of %d bytes; full content in JSON decoded_payloads):\n%s\n",
					limit, len(p.Content)/2, indent(wrap(p.Content[:2*limit], 64), "        "))
			} else if p.Content != "" && p.Category == "binary" && isHex(p.Content) {
				fmt.Fprintf(&b, "      Content (hex):\n%s\n", indent(wrap(p.Content, 64), "        "))
			} else if p.Content != "" {
				fmt.Fprintf(&b, "      Content:\n%s\n", indent(p.Content, "        "))
			}
			fmt.Fprintf(&b, "      Derived from: %s\n      Status: %s %s\n", p.DerivedFrom, p.Status, p.Error)
		}
	}
	if len(r.ScriptCalls) > 0 {
		fmt.Fprintln(&b, "\n-- Script engine calls (not OS commands) --")
		for _, c := range r.ScriptCalls {
			for _, ev := range c.EvidenceIDs {
				eventRefs[ev] = append(eventRefs[ev], c.ID)
			}
			target := c.Function + "()"
			if c.Function == "" {
				target = printable(c.Expression, valuePreview, "script_calls")
			}
			fmt.Fprintf(&b, "  [%s] %s %s.%s → %s\n", c.ID, c.Language, c.Engine, c.Method, target)
			if c.DefinedIn != "" {
				fmt.Fprintf(&b, "      Defined in: %s\n", c.DefinedIn)
			}
			fmt.Fprintf(&b, "      Source: %s\n      Execution: %s\n", srcText(c.Source), c.Execution)
		}
	}
	for _, ms := range r.MacroSheets {
		fmt.Fprintf(&b, "\n-- Excel 4.0 macro sheet %q (%s, %d formulas) --\n", ms.Name, strings.ReplaceAll(ms.Visibility, "_", " "), len(ms.Formulas))
		for i, f := range ms.Formulas {
			if i == maxFormulaLines {
				fmt.Fprintf(&b, "  ... %d more in JSON macro_sheets\n", len(ms.Formulas)-i)
				break
			}
			mark := ""
			if f.Undecoded {
				mark = "  (not fully decompiled)"
			}
			fmt.Fprintf(&b, "  %-7s %s%s\n", f.Cell, printable(f.Formula, 2*valuePreview, "macro_sheets"), mark)
		}
	}
	var written []DecodedStr
	for _, d := range r.Decoded {
		if strings.HasPrefix(d.Method, "XLM ") {
			written = append(written, d)
		}
	}
	if len(written) > 0 {
		fmt.Fprintln(&b, "\n-- XLM formulas written at run time (deobfuscated) --")
		for i, d := range written {
			if i == maxFormulaLines {
				fmt.Fprintf(&b, "  ... %d more in JSON decoded_strings\n", len(written)-i)
				break
			}
			fmt.Fprintf(&b, "  %s!%s  %s\n", d.Module, d.Proc, printable(abbr(d.Value), 2*valuePreview, "decoded_strings"))
		}
	}
	var props []Property
	for _, p := range r.Properties {
		if p.Kind == "email" {
			continue
		}
		if p.Kind != "builtin" || len(p.Value) >= 64 {
			props = append(props, p)
		}
	}
	var email []Property
	for _, p := range r.Properties {
		if p.Kind == "email" {
			email = append(email, p)
		}
	}
	if len(email) > 0 {
		fmt.Fprintln(&b, "\n-- Email --")
		for _, p := range email {
			fmt.Fprintf(&b, "  %s: %s\n", p.Name, printable(p.Value, valuePreview, "document_properties"))
		}
	}
	if len(props) > 0 {
		fmt.Fprintln(&b, "\n-- Document properties and variables --")
		for i, p := range props {
			if i == maxPropertyLines {
				fmt.Fprintf(&b, "  ... %d more in JSON document_properties\n", len(props)-i)
				break
			}
			fmt.Fprintf(&b, "  [%s] %s = %s\n", p.Kind, p.Name, printable(abbr(p.Value), valuePreview, "document_properties"))
		}
	}
	if len(r.StorageTimes) > 0 {
		fmt.Fprintln(&b, "\n-- Storage timestamps (UTC) --")
		for i, st := range r.StorageTimes {
			if i == maxPropertyLines {
				fmt.Fprintf(&b, "  ... %d more in JSON storage_timestamps\n", len(r.StorageTimes)-i)
				break
			}
			created, modified := st.Created, st.Modified
			if created == "" {
				created = "-"
			}
			if modified == "" {
				modified = "-"
			}
			fmt.Fprintf(&b, "  %-36s created %-20s modified %s\n", st.Path, created, modified)
		}
	}
	if r.Encrypted {
		switch d := r.Decryption; {
		case d != nil && d.Decrypted:
			pw := fmt.Sprintf("%q", d.Password)
			if d.Password == "VelvetSweatshop" {
				pw += " (Excel's default password)"
			}
			fmt.Fprintf(&b, "\nEncrypted: yes, decrypted (%s, password %s)\n", d.Scheme, pw)
		case d != nil:
			fmt.Fprintf(&b, "\nEncrypted: yes, NOT decrypted (%s: %s); absence of macros is NOT evidence of absence\n", d.Scheme, d.Note)
		default:
			fmt.Fprintf(&b, "\nEncrypted: yes (no VBA extracted; absence is NOT evidence of absence)\n")
		}
	}
	if r.Macros == "present" {
		fmt.Fprintf(&b, "\n-- Entry points --\n")
		for _, ep := range r.EntryPoints {
			fmt.Fprintf(&b, "  %s.%s  (%s)\n", ep.Module, ep.Proc, ep.Trigger)
		}
		fmt.Fprintf(&b, "\n-- Modules --\n")
		for _, m := range r.Modules {
			unit := "chars"
			if strings.HasPrefix(m.Type, "xlm") {
				unit = "cells"
			}
			note := ""
			if m.FromPCode {
				note = "; analysed code rebuilt from p-code"
			}
			fmt.Fprintf(&b, "  %s  (%s, %d %s%s)\n", m.Name, m.Type, m.CodeLen, unit, note)
		}
	}
	if len(r.Events) > 0 {
		fmt.Fprintf(&b, "\n-- Simulated operations --\n")
		for _, e := range r.Events {
			loc := fmt.Sprintf("%s.%s:%d", e.Module, e.Proc, e.Line)
			if refs := eventRefs[fmt.Sprintf("event-%d", e.ID)]; len(refs) > 0 {
				fmt.Fprintf(&b, "  #%d %s [%s] → %s\n", e.ID, e.Type, loc, strings.Join(refs, ", "))
				continue
			}
			if s := codeWriteSummary(e); s != "" {
				fmt.Fprintf(&b, "  #%d %s [%s] %s\n", e.ID, e.Type, loc, s)
				continue
			}
			fmt.Fprintf(&b, "  #%d %s [%s] %s\n", e.ID, e.Type, loc, printable(abbr(strings.Join(e.Resolved, " ")), valuePreview, "events"))
		}
	}
	renderRevealedCode(&b, r.Decoded, r.Artifacts)
	if len(r.Artifacts) > 0 {
		fmt.Fprintf(&b, "\n-- Reconstructed and embedded files --\n")
		for _, a := range r.Artifacts {
			if a.SHA256 == "" {
				fmt.Fprintf(&b, "  %s (content not available)\n", a.Path)
			} else {
				fmt.Fprintf(&b, "  %s sha256=%s (%d bytes)\n", a.Path, a.SHA256, a.Size)
			}
			if a.FileType != "" {
				fmt.Fprintf(&b, "      File type: %s\n", a.FileType)
			}
			for _, f := range a.Facts {
				fmt.Fprintf(&b, "        %s\n", f)
			}
		}
	}
	if len(r.Children) > 0 {
		fmt.Fprintf(&b, "\n-- Files found inside (analysed separately; full reports in JSON children) --\n")
		renderChildren(&b, r.Children, "  ")
	}
	if len(r.Checks) > 0 && len(r.StaticFindings) == 0 && len(r.Commands) == 0 && len(r.DecodedPayloads) == 0 &&
		len(r.Artifacts) == 0 && len(r.MacroSheets) == 0 && len(r.Events) == 0 {
		fmt.Fprintln(&b, "\n-- Nothing found; checked --")
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "  %s\n", c)
		}
	}
	if len(r.Decoded) > 0 {
		if opt.ShowStrings {
			renderStrings(&b, r.Decoded)
		} else {
			fmt.Fprintf(&b, "\nReconstructed strings: %d (hidden; use --show-strings, or see decoded_strings in JSON)\n", len(r.Decoded))
		}
	}
	return b.String()
}

// renderStrings prints reconstructed strings deduplicated by value, in order
// of first appearance, with every distinct occurrence and its method.
func renderStrings(b *strings.Builder, ds []DecodedStr) {
	type group struct {
		value string
		occ   []DecodedStr
		seen  map[string]bool
	}
	var groups []*group
	byValue := map[string]*group{}
	for _, d := range ds {
		g := byValue[d.Value]
		if g == nil {
			g = &group{value: d.Value, seen: map[string]bool{}}
			byValue[d.Value] = g
			groups = append(groups, g)
		}
		key := fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%s\x00%s", d.Module, d.Proc, d.Line, d.Col, d.Kind, d.Method)
		if g.seen[key] {
			continue
		}
		g.seen[key] = true
		g.occ = append(g.occ, d)
	}
	fmt.Fprintf(b, "\n-- Reconstructed strings (%d unique, %d total) --\n", len(groups), len(ds))
	for i, g := range groups {
		fmt.Fprintf(b, "  [string-%d] %s\n", i+1, printable(g.value, valuePreview, "decoded_strings"))
		for _, o := range g.occ {
			proc := o.Proc
			if proc == "" {
				proc = "(module level)"
			}
			method := o.Method
			if method == "" {
				method = "-"
			}
			fmt.Fprintf(b, "      %s.%s:%d col %d  %s/%s\n", o.Module, proc, o.Line, o.Col, o.Kind, method)
		}
	}
}

// newAbbreviator returns a function that replaces long text already shown in
// full in a primary section (command lines, encoded payloads) by a reference
// such as ⟨command-1⟩. It only affects text output.
func newAbbreviator(r *Report) func(string) string {
	const minLen = 32
	type ref struct{ text, id string }
	var refs []ref
	for _, c := range r.Commands {
		if len(c.CommandLine) >= minLen {
			refs = append(refs, ref{c.CommandLine, c.ID})
		}
	}
	for _, p := range r.DecodedPayloads {
		if len(p.Encoded) >= minLen {
			refs = append(refs, ref{p.Encoded, p.ID + ".encoded"})
		}
		if p.Category == "script" && len(p.Content) >= minLen {
			refs = append(refs, ref{p.Content, p.ID})
		}
	}
	// Longest first, so a command line wins over the Base64 it contains.
	for i := 1; i < len(refs); i++ {
		for j := i; j > 0 && len(refs[j].text) > len(refs[j-1].text); j-- {
			refs[j], refs[j-1] = refs[j-1], refs[j]
		}
	}
	return func(s string) string {
		for _, x := range refs {
			if strings.Contains(s, x.text) {
				s = strings.ReplaceAll(s, x.text, "⟨"+x.id+"⟩")
			}
		}
		return s
	}
}

func srcText(s Source) string {
	return fmt.Sprintf("%s.%s:%d (inherited=%t)", s.Module, s.Proc, s.Line, s.Inherited)
}

func indent(s, pad string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

func escape(s string) string {
	s = strings.ReplaceAll(s, "\r", `\r`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

// preview returns a short single-line excerpt for cross-references.
func preview(s string) string {
	s = escape(s)
	if len(s) > secondaryPreview {
		return cut(s, secondaryPreview) + "…"
	}
	return s
}

func printable(s string, max int, jsonField string) string {
	s = escape(s)
	if len(s) > max {
		return cut(s, max) + fmt.Sprintf("... [truncated display: %d bytes; full value in JSON %s]", len(s), jsonField)
	}
	return s
}

// cut truncates s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return len(s)%2 == 0
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n])
		b.WriteByte('\n')
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

// binaryLimit is how many bytes of a binary payload the text view shows. An
// identified file (PE, ZIP, ...) only needs its header; unidentified code
// such as shellcode is shown up to maxBinaryDisplay.
func binaryLimit(p DecodedPayload) int {
	if p.FileType != "" {
		return 256
	}
	return maxBinaryDisplay
}

// renderChildren summarises the reports of embedded files, archive members
// and attachments: verdict, format, findings and commands, recursively.
func renderChildren(b *strings.Builder, children []Child, pad string) {
	for _, c := range children {
		r := c.Report
		if r == nil {
			continue
		}
		fmt.Fprintf(b, "%s[%s] %s: %s (risk %d) | format %s | status %s | sha256=%s\n", pad, strings.ReplaceAll(c.Source, "_", " "), c.Name,
			strings.ToUpper(r.Verdict), r.RiskScore, r.Format, r.Status, r.File.SHA256)
		for i, f := range r.StaticFindings {
			if i == 10 {
				fmt.Fprintf(b, "%s    ... %d more findings\n", pad, len(r.StaticFindings)-i)
				break
			}
			fmt.Fprintf(b, "%s    finding %s (%s) %s\n", pad, f.Kind, f.Severity, printable(f.Target, valuePreview, "children"))
		}
		for i, cmd := range r.Commands {
			if i == 5 {
				fmt.Fprintf(b, "%s    ... %d more commands\n", pad, len(r.Commands)-i)
				break
			}
			fmt.Fprintf(b, "%s    command %s\n", pad, printable(cmd.CommandLine, valuePreview, "children"))
		}
		for i, a := range r.Artifacts {
			if i == 5 {
				fmt.Fprintf(b, "%s    ... %d more files\n", pad, len(r.Artifacts)-i)
				break
			}
			fmt.Fprintf(b, "%s    file %s (%s, %d bytes)\n", pad, a.Path, a.FileType, a.Size)
		}
		if len(r.Indicators) > 0 {
			fmt.Fprintf(b, "%s    %d indicator(s)\n", pad, len(r.Indicators))
		}
		renderChildren(b, r.Children, pad+"    ")
	}
}

// codeWriteSummary describes a write into a VBA code module in one line
// (the code itself is in the revealed-code section, the artifacts and JSON).
func codeWriteSummary(e Event) string {
	if e.Type != "vba_code_write" && e.Type != "vba_template_infection" || e.Extra == nil || e.Extra["method"] == "" {
		return ""
	}
	x := e.Extra
	if x["note"] == "unresolved" {
		return fmt.Sprintf("%s into %s.%s (code unresolved)", x["method"], x["project"], x["module"])
	}
	span := "line " + x["first_line"]
	if x["last_line"] != "" && x["last_line"] != x["first_line"] {
		span = "lines " + x["first_line"] + "-" + x["last_line"]
	}
	verb := map[string]string{"InsertLines": "inserted", "AddFromString": "added", "ReplaceLine": "replaced", "DeleteLines": "deleted"}[x["method"]]
	if verb == "" {
		verb = x["method"]
	}
	s := fmt.Sprintf("%s: %s %s line(s) in %s.%s (%s)", x["method"], verb, x["lines"], x["project"], x["module"], span)
	if c := x["calls"]; c != "" && c != "1" {
		s += ", " + c + " calls"
	}
	if x["artifact"] != "" {
		s += fmt.Sprintf(" → %s sha256=%s", x["artifact"], x["sha256"])
	}
	return s
}

// maxRevealedLines bounds the revealed-code listing in text output.
const maxRevealedLines = 200

// renderRevealedCode lists VBA source a macro wrote through the VBE that is
// not in its stored modules (code it decrypted or generated), grouped by
// target module, in the order written.
func renderRevealedCode(b *strings.Builder, ds []DecodedStr, arts []Artifact) {
	type group struct {
		target string
		lines  []DecodedStr
	}
	var groups []*group
	byTarget := map[string]*group{}
	total := 0
	for _, d := range ds {
		if !strings.HasPrefix(d.Method, MethodVBEWrite) {
			continue
		}
		g := byTarget[d.Method]
		if g == nil {
			g = &group{target: strings.TrimPrefix(d.Method, MethodVBEWrite)}
			byTarget[d.Method] = g
			groups = append(groups, g)
		}
		g.lines = append(g.lines, d)
		total++
	}
	if total == 0 {
		return
	}
	fmt.Fprintf(b, "\n-- Code revealed at run time (%d line(s) written through the VBE, absent from the stored source) --\n", total)
	for i, a := range arts {
		for _, f := range a.Facts {
			if strings.HasPrefix(f, FactDecodedModule+": ") {
				fmt.Fprintf(b, "  Decoded module: artifact-%d sha256=%s (%s; save it with --dump-payloads)\n", i+1, a.SHA256,
					strings.TrimPrefix(f, FactDecodedModule+": "))
			}
		}
	}
	shown := 0
	for _, g := range groups {
		fmt.Fprintf(b, "  CodeModule.%s\n", g.target)
		for _, d := range g.lines {
			if shown == maxRevealedLines {
				fmt.Fprintf(b, "  ... %d more in JSON decoded_strings\n", total-shown)
				return
			}
			fmt.Fprintf(b, "  %5d  %s\n", d.Line, printable(d.Value, valuePreview, "decoded_strings"))
			shown++
		}
	}
}

// renderLayer prints one line per chain layer, indented as a tree.
func renderLayer(b *strings.Builder, l *Layer, prefix, branch string) {
	line := l.Type
	if l.Name != "" && l.Name != l.Type {
		line += " " + preview(l.Name)
	}
	if l.ReachedBy != "input" {
		via := l.ReachedBy
		if l.Location != "" && l.Location != l.Name {
			via += " " + preview(l.Location)
		}
		line += " ← " + via
	}
	if l.SHA256 != "" {
		line += fmt.Sprintf(" | %d bytes, sha256 %s…", l.Size, l.SHA256[:min(16, len(l.SHA256))])
	}
	if l.Verdict != "" {
		line += " | " + l.Verdict
	}
	if len(l.Findings) > 0 {
		line += " | " + strings.Join(l.Findings, ", ")
	}
	if n := len(l.Indicators); n > 0 {
		shown := l.Indicators
		if n > 3 {
			shown = shown[:3]
		}
		line += " | " + strings.Join(shown, ", ")
		if n > 3 {
			line += fmt.Sprintf(" (+%d)", n-3)
		}
	}
	fmt.Fprintf(b, "  %s%s[%s] %s\n", prefix, branch, l.ID, line)
	next := prefix
	switch branch {
	case "├─ ":
		next += "│  "
	case "└─ ":
		next += "   "
	}
	for i, c := range l.Children {
		br := "├─ "
		if i == len(l.Children)-1 {
			br = "└─ "
		}
		renderLayer(b, c, next, br)
	}
}

// renderShortcut prints what a Windows shortcut runs and the metadata it
// carries about the machine that created it.
func renderShortcut(b *strings.Builder, s *Shortcut) {
	fmt.Fprintln(b, "\n-- Windows shortcut --")
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(b, "  %-16s %s\n", k+":", v)
		}
	}
	line("Command line", s.CommandLine)
	line("Target", s.Target)
	if a := strings.TrimSpace(s.Arguments); a != "" && len(a) != len(s.Arguments) {
		lead := len(s.Arguments) - len(strings.TrimLeft(s.Arguments, " \t\r\n"))
		line("Arguments", fmt.Sprintf("%s (%d characters, %d of them leading whitespace)", a, len(s.Arguments), lead))
	} else {
		line("Arguments", a)
	}
	line("Env target", s.EnvTarget)
	line("ID list path", s.IDListPath)
	line("Local path", s.LocalBasePath)
	line("Network share", s.NetworkShare)
	line("Relative path", s.RelativePath)
	line("Working dir", s.WorkingDir)
	line("Description", s.Description)
	if s.IconLocation != "" {
		line("Icon", fmt.Sprintf("%s,%d", s.IconLocation, s.IconIndex))
	}
	line("Window", s.ShowCommand)
	if s.DriveType != "" {
		line("Volume", strings.TrimSpace(fmt.Sprintf("%s drive, serial %s %s", s.DriveType, s.DriveSerial, s.VolumeLabel)))
	}
	if s.TargetCreated != "" || s.TargetModified != "" {
		line("Target times", fmt.Sprintf("created %s, modified %s, accessed %s", orDash(s.TargetCreated), orDash(s.TargetModified), orDash(s.TargetAccessed)))
	}
	if s.TargetSize > 0 {
		line("Target size", fmt.Sprintf("%d bytes", s.TargetSize))
	}
	line("Machine ID", s.MachineID)
	line("Droid MAC", s.DroidMAC)
	line("File droid", s.FileDroid)
	line("Known folder", s.KnownFolderID)
	line("Darwin ID", s.DarwinID)
	if len(s.Flags) > 0 {
		line("Flags", strings.Join(s.Flags, ", "))
	}
	if len(s.ExtraBlocks) > 0 {
		line("Extra blocks", strings.Join(s.ExtraBlocks, ", "))
	}
	if s.OverlaySize > 0 {
		line("Appended data", fmt.Sprintf("%d bytes after the shortcut", s.OverlaySize))
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// renderPDF prints the structure of a PDF: what was read and what runs
// on its own.
func renderPDF(b *strings.Builder, p *PDFDocument) {
	fmt.Fprintln(b, "\n-- PDF document --")
	fmt.Fprintf(b, "  Version %s | %d objects (%d object streams) | %d pages | %d script(s), %d launch action(s), %d link(s), %d attachment(s)\n",
		orDash(p.Version), p.Objects, p.ObjectStreams, p.Pages, p.Scripts, p.Launches, p.Links, p.EmbeddedFiles)
	if e := p.Encryption; e != nil {
		state := "opened with the empty user password"
		if !e.Decrypted {
			state = "not opened: " + e.Note
		}
		fmt.Fprintf(b, "  Encryption: %s V%d R%d %s %d-bit, %s\n", e.Filter, e.Version, e.Revision, e.Method, e.KeyBits, state)
	}
	for _, t := range p.Triggers {
		fmt.Fprintf(b, "  Automatic action: %s\n", t)
	}
	if len(p.Markers) > 0 {
		keys := make([]string, 0, len(p.Markers))
		for k := range p.Markers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var ms []string
		for _, k := range keys {
			ms = append(ms, fmt.Sprintf("%s=%d", k, p.Markers[k]))
		}
		fmt.Fprintf(b, "  Markers: %s\n", strings.Join(ms, " "))
	}
	for _, k := range []string{"Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"} {
		if v := p.Info[k]; v != "" {
			fmt.Fprintf(b, "  %-13s %s\n", k+":", v)
		}
	}
}

// renderMalwareConfigs prints the configuration of each recognised stage.
func renderMalwareConfigs(b *strings.Builder, configs []MalwareConfig) {
	if len(configs) == 0 {
		return
	}
	fmt.Fprintln(b, "\n-- Malware configuration --")
	for _, c := range configs {
		from := c.EvidenceID
		if from == "" {
			from = c.Artifact
		}
		fmt.Fprintf(b, "  %s (confidence %s; %s; from %s)\n", c.Family, c.Confidence, c.Extractor, from)
		for _, e := range c.Endpoints {
			v := e.URL
			if v == "" {
				v = e.Host
				if e.Port != 0 {
					v = fmt.Sprintf("%s:%d", e.Host, e.Port)
				}
				if e.Protocol != "" {
					v = e.Protocol + " " + v
				}
			}
			fmt.Fprintf(b, "    %s: %s\n", e.Role, v)
		}
		line := func(name, v string) {
			if v != "" {
				fmt.Fprintf(b, "    %s: %s\n", name, v)
			}
		}
		line("user agent", c.UserAgent)
		line("campaign id", c.CampaignID)
		line("mutex", c.Mutex)
		line("install path", c.InstallPath)
		for _, p := range c.Persistence {
			line("persistence", p)
		}
		for _, k := range sortedKeys(c.Settings) {
			line(k, c.Settings[k])
		}
		for _, k := range sortedKeys(c.Keys) {
			v := c.Keys[k]
			if len(v) > 64 {
				v = fmt.Sprintf("%s... (%d hex digits, whole in JSON)", v[:64], len(v))
			}
			line("key "+k, v)
		}
		for _, n := range c.Notes {
			line("note", n)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
