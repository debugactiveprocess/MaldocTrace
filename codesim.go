package maldoctrace

import (
	"sort"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/report"
	"github.com/debugactiveprocess/MaldocTrace/similarity"
)

func toCodeSimilarity(res similarity.Result, langs ...string) *report.CodeSimilarity {
	if !res.OK() {
		return nil
	}
	return &report.CodeSimilarity{Algorithm: similarity.Algorithm, Hash: res.Hash, SimHash: res.SimHashHex(),
		Tokens: res.Tokens, Blocks: res.Blocks, Languages: langs}
}

// moduleSimilarity hashes the normalised code of the input: each VBA module
// (the code analysed, so the p-code of a stomped module) and each Excel 4.0
// macro sheet on its own, and all of them together as the report's
// code_similarity. lang is the language of the modules ("vba", "vbscript",
// "jscript").
func moduleSimilarity(res *extractor.Result, r *report.Report, lang string) {
	l, ok := similarity.LangOf(lang)
	if !ok {
		return
	}
	var all similarity.Set
	langs := map[string]bool{}
	for _, m := range res.Modules {
		one := all.Add(l, m.Code)
		if one.Tokens > 0 {
			langs[lang] = true
		}
		for i := range r.Modules {
			if r.Modules[i].Name == m.Name && r.Modules[i].SourceFile == m.SourceFile && r.Modules[i].Similarity == nil &&
				!strings.HasPrefix(r.Modules[i].Type, "xlm ") {
				r.Modules[i].Similarity = toCodeSimilarity(one, lang)
				break
			}
		}
	}
	for _, ms := range r.MacroSheets {
		var b strings.Builder
		for _, f := range ms.Formulas {
			b.WriteString(f.Formula)
			b.WriteByte('\n')
		}
		one := all.Add(similarity.XLM, b.String())
		if one.Tokens > 0 {
			langs["xlm"] = true
		}
		for i := range r.Modules {
			if r.Modules[i].Name == ms.Name && r.Modules[i].Similarity == nil && strings.HasPrefix(r.Modules[i].Type, "xlm ") {
				r.Modules[i].Similarity = toCodeSimilarity(one, "xlm")
				break
			}
		}
	}
	var names []string
	for n := range langs {
		names = append(names, n)
	}
	sort.Strings(names)
	r.CodeSimilarity = toCodeSimilarity(all.Result(), names...)
}

// payloadSimilarity hashes the recovered scripts. The last stage of a chain
// is often what a campaign keeps while the document around it changes.
func payloadSimilarity(r *report.Report) {
	for i := range r.DecodedPayloads {
		p := &r.DecodedPayloads[i]
		if p.Category == "binary" || p.Similarity != nil {
			continue
		}
		l, ok := similarity.LangOf(p.Language)
		if !ok {
			continue
		}
		text := p.NormalizedContent
		if text == "" {
			text = p.Content
		}
		p.Similarity = toCodeSimilarity(similarity.Code(l, text), strings.ToLower(p.Language))
	}
}

// scriptSimilarity hashes the script blocks of a script file (a .js file,
// the blocks of an HTML application or a Windows Script File), each in its
// own language, as the report's code_similarity.
func scriptSimilarity(r *report.Report, run *scriptRun) {
	var all similarity.Set
	langs := map[string]bool{}
	for _, b := range run.blocks {
		l, ok := similarity.LangOf(b.lang)
		if !ok {
			continue
		}
		if all.Add(l, b.code).Tokens > 0 {
			langs[b.lang] = true
		}
	}
	var names []string
	for n := range langs {
		names = append(names, n)
	}
	sort.Strings(names)
	r.CodeSimilarity = toCodeSimilarity(all.Result(), names...)
}
