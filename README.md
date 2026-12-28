# MaldocTrace

<p align="center"><img src="docs/demo.gif" alt="MaldocTrace analysing an Excel dropper encrypted with VelvetSweatshop: decryption, a remote OLE2Link object (CVE-2017-0199 pattern) and the embedded decoy workbook" width="900"></p>

MaldocTrace tells you what a malicious document **would do** if someone opened it, without opening it.

Give it a Word or Excel file, an RTF, a OneNote section, a PDF, a Windows shortcut, a script loader, an email or a password-protected archive. It takes the file apart, runs the macros and scripts inside a simulated Windows (nothing is executed, no network request is made), and reports:

- a **verdict** (`malicious`, `suspicious`, `clean` or `unknown`) with the reasons behind it;
- the **commands** the file would launch, already deobfuscated (PowerShell, `cmd`, `mshta`, WMI...);
- the **payloads** it would decode or drop (scripts, shellcode, PE files), which you can save to disk safely;
- the **malware configuration** when the last stage is a known one (GuLoader, Cobalt Strike, Metasploit stagers): servers, keys, persistence;
- the **indicators** (URLs, domains, IPs, paths, registry keys);
- the **execution chain**: every layer from the file you received to the last stage, in one tree.

Every result points back to where it came from: the module and line of the macro, the sheet and cell, the PDF object, the shortcut field.

**Try it in your browser:** [debugactiveprocess.github.io/MaldocTrace](https://debugactiveprocess.github.io/MaldocTrace/). The same engine runs there as WebAssembly, inside your browser tab: the file is never uploaded.

## Quick start

Install it (one static binary, no dependencies):

```bash
pip install maldoctrace                              # any OS with Python 3.8+ (also pipx / uv tool install)
brew install debugactiveprocess/tap/maldoctrace      # macOS / Linux
scoop bucket add maldoctrace https://github.com/debugactiveprocess/scoop-bucket
scoop install maldoctrace/maldoctrace                # Windows
docker pull ghcr.io/debugactiveprocess/maldoctrace   # container image (amd64 and arm64)
```

Or download a binary for Windows, Linux or macOS from the [Releases](https://github.com/debugactiveprocess/MaldocTrace/releases) page.

It is also packaged by these distributions and toolkits:

| Where | How to get it |
|---|---|
| [BlackArch Linux](https://github.com/BlackArch/blackarch/tree/master/packages/maldoctrace) | `pacman -S maldoctrace` (groups `blackarch-malware` and `blackarch-forensic`) |
| [Pentoo Linux](https://github.com/pentoo/pentoo-overlay/tree/master/app-forensics/maldoctrace) | `emerge app-forensics/maldoctrace`, also on Gentoo with the Pentoo overlay |
| [dfirws](https://github.com/reuteras/dfirws) (DFIR in Windows Sandbox) | included in the Full and Basic profiles |

Their versions follow their own schedule and can be older than the latest release; `maldoctrace version` tells which one you have.

Analyse a file:

```bash
maldoctrace analyze invoice.docm                     # readable report
maldoctrace analyze samples.zip                      # archives are opened in memory (tries "infected", "malware", "virus")
maldoctrace analyze invoice.docm --format json > report.json
maldoctrace analyze ./quarantine --recursive --format jsonl > reports.jsonl   # a whole folder, one JSON line per file
maldoctrace cluster reports.jsonl                    # which of those files share the same macro or script
```

Or with the container, with no network at all:

```bash
docker run --rm --network none -v "$PWD:/data:ro" ghcr.io/debugactiveprocess/maldoctrace analyze /data/invoice.docm
```

## What it understands

| Input | What MaldocTrace looks for |
|---|---|
| **Word, Excel, PowerPoint** (`.doc`, `.docx`, `.docm`, `.xls`, `.xlsx`, `.xlsm`, `.xlsb`, `.pptm`, also Word XML, Flat OPC and MHT) | VBA macros (emulated, including stomped macros rebuilt from p-code and self-modifying code), Excel 4.0 macros, remote templates, DDE fields, linked and embedded OLE objects, Equation Editor exploits, lure links and QR codes. Encrypted files are opened with Excel's default password, common passwords or yours. |
| **RTF** | Embedded objects decoded the way Word reads them, Equation Editor exploits (CVE-2017-11882, CVE-2018-0802, CVE-2018-0798), OLE packages and the files they carry. |
| **OneNote** (`.one`) | Every embedded file (HTA, batch, script, shortcut, executable), each analysed in turn. |
| **Scripts** (`.vbs`, `.vbe`, `.js`, `.jse`, `.hta`, `.wsf`, `.bat`) and **PowerShell commands** | VBScript and JScript emulated stage by stage (also inside `.hta` and `.wsf`, and Script Encoder files), JavaScript obfuscator.io strings resolved, batch files expanded like `cmd.exe`, PowerShell deobfuscated statically. |
| **Windows shortcuts** (`.lnk`) | The command the shortcut runs, and the tricks that hide it: padded arguments, fake document icons, decoy targets, data appended to the file. |
| **PDF** | JavaScript (with what triggers it), launch actions, attachments, links to payloads, phishing lures; files encrypted with an empty password are opened. |
| **Emails and archives** (`.eml`, `.msg`, `.zip`, `.7z`, `.iso`) | Headers, links, and every attachment or member, analysed as a child report. |

The [feature reference](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/features.md) lists everything in detail.

## Reading a report

The text report starts with the verdict and a risk score from 0 to 100, followed by the reasons that add up to it, for example:

```
Verdict: MALICIOUS (risk 100/100)
  +60 1 command(s) the document runs were recovered (first: powersheLL -e JABPAGcAbwB1…)
  +25 1 encoded payload(s) or script(s) decoded
  +25 macros present (1 auto-run entry point(s))
  +20 11 network indicator(s)
```

Then come the sections that apply to the file: the execution chain, static findings, recovered commands, decoded payloads, the malware configuration, the shortcut or PDF structure, and the simulated operations. Items refer to each other by ID (`command-1`, `payload-1`, `event-3`), so a long value is printed once.

Two verdicts need care:

- `unknown` means the analysis could not finish or could not judge the file (an unknown password, a time limit, a PDF whose only content is what its pages show). It never means "safe".
- `clean` means nothing was found in what MaldocTrace checks; the JSON field `checks` lists what that was.

See [real examples](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/examples.md) of full reports: a UTF-7 shellcode loader, a payload hidden in the document body, JScript through ScriptControl, PowerShell through WMI and an Equation Editor exploit.

## Output formats and options

| Option | What it does |
|---|---|
| `--format text` | Readable report (default). |
| `--format json` / `jsonl` | The full report (schema `1.11.0`): every indicator, payload and diagnostic. `jsonl` gives one line per file for `--recursive`. The fields are described in the [JSON reference](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/json-report.md). |
| `--format stix` / `misp` | A STIX 2.1 bundle or a MISP event of the analysis, for MISP, OpenCTI or TheHive. |
| `--dump-payloads DIR` | Saves decoded payloads and dropped files with neutral extensions (`.bin`, `.txt`), so nothing runs on a double click. |
| `--password PW` | A password to try on encrypted documents and archives (repeatable). |
| `--fail-on suspicious\|malicious` | Exit code `3` when the verdict reaches that level, for pipelines. |
| `--timeout`, `--max-steps` | Time limit per file (default 2 minutes) and emulation step limit. |
| `--pcode`, `--input-format vba`, `--show-strings` | Analyse macros from their compiled p-code, analyse a plain VBA text file, list every rebuilt string. |

Other commands: `maldoctrace inspect <file>` shows the container structure, `maldoctrace extract <file> --out <dir>` writes the macro source code, `maldoctrace cluster <reports>` groups reports whose code is the same macro or script under different names and strings (by the [code similarity hash](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/features.md)), and `maldoctrace serve` answers analysis requests over HTTP.

Exit codes: `0` analysis done (whatever the verdict), `1` error, `2` usage error, `3` `--fail-on` threshold met.

## Integrations

`maldoctrace serve` is the tool as a local HTTP service: `POST /analyze` with the file as the body (or a multipart `file` field) returns the report as JSON, text, STIX or MISP. It listens on `127.0.0.1:8080` unless told otherwise, limits the size, time and number of analyses, and asks for a bearer token when `MALDOCTRACE_TOKEN` is set. The same binary is published as a container image, `ghcr.io/debugactiveprocess/maldoctrace`, which runs `serve` by default.

```bash
maldoctrace serve
curl --data-binary @invoice.docm "http://127.0.0.1:8080/analyze?name=invoice.docm"
```

A [Cortex analyzer](https://github.com/debugactiveprocess/MaldocTrace/blob/main/integrations/cortex) (for TheHive) and an [Assemblyline service](https://github.com/debugactiveprocess/MaldocTrace/blob/main/integrations/assemblyline) are in [`integrations/`](https://github.com/debugactiveprocess/MaldocTrace/blob/main/integrations/README.md). Both are new and have been tested against the libraries of those platforms, not yet on production installations: reports of what breaks are welcome.

## Web version

[The web version](https://debugactiveprocess.github.io/MaldocTrace/) is the same engine compiled to WebAssembly, published on GitHub Pages for each release. Drop one or more files on the page to get the verdict, the execution chain, findings with their MITRE ATT&CK techniques, commands, indicators (shown defanged, copyable raw or defanged) and child reports, plus the text and JSON output of the command line. Reports can be downloaded as JSON, text, STIX 2.1 or MISP, and the recovered files as a ZIP with the password `infected`.

Nothing leaves the browser: the page has no server side, its Content Security Policy forbids network requests, and the worker that runs the engine has its network functions removed once the engine is loaded. Once opened, the page also works offline (it can be installed as an app).

It has the limits of a browser tab: files up to 64 MB, a time limit per file (60 seconds by default, up to 10 minutes) and less memory than the command-line tool. For larger files, batches of folders, `--dump-payloads` into a directory or pipelines, use the command line.

## Listed in

[ForensicsTools](https://github.com/mesquidar/ForensicsTools), a curated list of free and open forensic analysis tools, and the [BlackArch tools index](https://blackarch.org/malware.html).

## Limits

MaldocTrace reasons about code and structure. It does not render pages, so a phishing PDF or document whose only weapon is its text or picture is not judged. Emulation covers the parts of VBA, VBScript and the Windows objects that malware uses; when a call is not supported, the report says so in its diagnostics instead of guessing. Downloads are simulated: the report shows what would be fetched and where it would be saved, not its content.

## Python

The PyPI package can also be used from Python; it runs the bundled binary and returns the JSON report as a dictionary:

```python
import maldoctrace

report = maldoctrace.analyze("sample.one")
print(report["verdict"], report["risk_score"])
```

## More

- [Feature reference](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/features.md): every format, technique and payload type supported.
- [Examples](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/examples.md): full reports on real samples.
- [JSON report](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/json-report.md): the fields of `--format json`.
- [Coverage](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/coverage.md): every technique handled, the release that added it and the tests that cover it.
- [Benchmark](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/benchmark.md): MaldocTrace next to olevba and XLMMacroDeobfuscator on public samples, with the scripts to repeat it.
- [Development](https://github.com/debugactiveprocess/MaldocTrace/blob/main/docs/development.md): building, project layout, tests, fuzzing and releases.
- [Contributing](https://github.com/debugactiveprocess/MaldocTrace/blob/main/CONTRIBUTING.md): checks before a pull request, the regression corpus and the rules about samples.
- [Changelog](https://github.com/debugactiveprocess/MaldocTrace/blob/main/CHANGELOG.md).

## Acknowledgements

The VBA p-code format is undocumented. The opcode numbering, operand kinds and table offsets that `vba/pcode` relies on come from Vesselin Bontchev's research and his [pcodedmp](https://github.com/bontchev/pcodedmp) disassembler; `vba/pcode` is an independent implementation (and adds the decompilation back to VBA source, 64-bit `Declare` libraries and aliases, and array declarations).

## License

MaldocTrace is released under the [Apache License 2.0](LICENSE).
