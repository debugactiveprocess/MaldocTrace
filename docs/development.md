# Development

## Build

Requires Go 1.26+. Dependencies: `golang.org/x/text` and, for 7z archives, [`github.com/bodgit/sevenzip`](https://github.com/bodgit/sevenzip).

Install a tagged release:

```bash
go install github.com/debugactiveprocess/MaldocTrace/cmd/maldoctrace@v1.1.0
```

Or build from a release tarball or a clone:

```bash
go build -o maldocTrace ./cmd/maldoctrace
```

On Windows:

```bash
go build -o maldocTrace.exe ./cmd/maldoctrace
```

## Web version

The browser version lives in `web/` (static HTML, CSS and JavaScript, no build step) and `cmd/maldoctrace-wasm` (the bridge between JavaScript and `internal/webapi`, which runs the analysis, renderers and exports exactly as the CLI does).

```bash
web/build.sh                          # or web/build.ps1 on Windows: builds web/maldoctrace.wasm and copies wasm_exec.js
python3 -m http.server -d web 8000    # then open http://localhost:8000
```

Tests: `GOOS=js GOARCH=wasm go test` runs the engine's tests under Node (put `$(go env GOROOT)/lib/wasm` on `PATH`), and `web/test/smoke.mjs` loads the page in headless Chromium with Playwright, analyses synthetic inputs and checks that no request leaves the page. The [Pages workflow](../.github/workflows/pages.yml) deploys the site after the Release workflow of each tag succeeds (it runs from `main`, the only branch the `github-pages` environment accepts), or by hand: `gh workflow run pages.yml -f ref=vX.Y.Z`.

## Project layout

```
cmd/maldoctrace/   CLI (inspect, extract, analyze, cluster, serve, payload dumping)
extractor/         CFB/OOXML/RTF containers, MS-OVBA, UserForms, Word body text, BIFF8 workbooks
                   and formula decompiler, document properties, external references
vba/lexer          VBA tokenizer
vba/parser         VBA parser (incl. conditional compilation, named arguments)
vba/runtime        Bounded VBA interpreter, built-ins, simulated pointers
jscript/           Bounded JScript interpreter, on the same simulated host as VBScript
deobfuscation/     Static constant folding with provenance
emulation/         Simulated COM objects, WMI, ScriptControl, Word and Excel object models, XLM engine
payload/           PowerShell, UTF-7, certutil decoding, concatenation folding, binary identification
malconf/           Configuration extractors for known final stages (one Go type per family)
similarity/        Code similarity hash: tokenisers, normalisation, simhash
indicators/        IOC extraction
report/            JSON schema and text renderer
export/            STIX 2.1 and MISP output
lnk/               Windows shortcut (MS-SHLLINK) parser
pdf/               PDF objects, stream filters, standard security handler, actions and JavaScript
internal/cfbtest   Builders for synthetic OLE files and BIFF8 macro workbooks used by tests
internal/lnktest   Builder for synthetic shortcuts used by tests
internal/httpapi   The HTTP service behind `serve`
internal/webapi    What the browser version calls: analysis, renderers, exports, password ZIP
cmd/maldoctrace-wasm  WebAssembly bridge for the browser version
web/               The browser version (page, worker, service worker)
attack/            MITRE ATT&CK mapping of findings and commands
integrations/      Cortex analyzer and Assemblyline service
benchmark/         Comparison with other tools: script, sample hashes, results
tools/             Verdict comparison of two binaries on a private corpus
testdata/          Regression corpus, coverage catalogue, fuzzing seeds
```

## Testing

```bash
go test ./...
```

`TestRegressionCorpus` compares the report of each synthetic input in [testdata/regression](../testdata/regression/README.md) with its golden file. `tools/compare_verdicts.py` compares two binaries on a private collection of samples; see [CONTRIBUTING.md](../CONTRIBUTING.md).

Regression tests that use real samples look for them in `samples/` and are skipped when that folder is missing. The samples are not distributed. The pipeline is fuzzed:

```bash
go test -run '^$' -fuzz '^FuzzAnalyzeVBA$' -fuzztime 60s .
go test -run '^$' -fuzz '^FuzzAnalyzeBytes$' -fuzztime 60s .
go test -run '^$' -fuzz '^FuzzParseXLM$' -fuzztime 60s ./emulation
go test -run '^$' -fuzz '^FuzzAnalyzeVBScript$' -fuzztime 60s .   # also FuzzOneNote, FuzzEmail
go test -run '^$' -fuzz '^FuzzBIFF$' -fuzztime 60s ./extractor   # also FuzzDecompile, FuzzRTF
go test -run '^$' -fuzz '^FuzzDeobfuscateBatch$' -fuzztime 60s ./payload
go test -run '^$' -fuzz '^FuzzRun$' -fuzztime 60s ./jscript       # also FuzzAnalyzeJScript in the root package
go test -run '^$' -fuzz '^FuzzCode$' -fuzztime 60s ./similarity   # also FuzzExtract in ./malconf
```

Inputs that made the fuzzers fail are kept under `testdata/fuzz/` as permanent regression cases.

## Releasing

1. Add a `## [X.Y.Z] - YYYY-MM-DD` section to [CHANGELOG.md](../CHANGELOG.md).
2. Tag the commit on `main` and push the tag:

   ```bash
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

The [release workflow](../.github/workflows/release.yml) then runs the tests and builds static binaries for Windows, Linux and macOS (amd64/arm64), stamping each with the version from the tag. It publishes a GitHub Release with the archives, `checksums.txt`, build provenance attestations and that CHANGELOG section as notes, then wraps the same binaries in wheels ([python/](../python/)) and publishes them to PyPI as `maldoctrace` through trusted publishing, and pushes the container image to `ghcr.io/debugactiveprocess/maldoctrace`. The Homebrew tap and the Scoop bucket are separate repositories and are updated by hand. A tag without a matching CHANGELOG section fails instead of publishing an empty release.

Prebuilt binaries can be checked against their attestation:

```bash
gh attestation verify maldocTrace_<version>_linux_amd64.tar.gz --repo debugactiveprocess/MaldocTrace
```
