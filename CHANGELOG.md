# Changelog

All notable changes to MaldocTrace are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Web version: a new release shows up on the first visit. The page came from the offline cache and stayed on the previous release until it was opened again, and that cache could be filled with old files.

## [1.2.0] - 2026-12-28

Excel binary workbooks (`.xlsb`) are now read and their Excel 4.0 macros emulated. Before, these files, also when renamed to `.xlsx`, were reported `clean` with their macro sheet unread, so update if you analyse Excel files. Of 100 `.xlsb` files from MalwareBazaar, 97 go from `clean` to `malicious`, with their download and command recovered. On 1,022 other samples no verdict changes. The JSON schema stays at 1.11.0.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_1.2.0_windows_amd64.zip`, `maldocTrace_1.2.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_1.2.0_linux_amd64.tar.gz`, `maldocTrace_1.2.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_1.2.0_darwin_amd64.tar.gz`, `maldocTrace_1.2.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`), pull `ghcr.io/debugactiveprocess/maldoctrace:1.2.0`, or use the [web version](https://debugactiveprocess.github.io/MaldocTrace/).

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Excel binary workbooks** (`.xlsb`): sheets, cell values, defined names and Excel 4.0 macro sheets are read from their BIFF12 records, and the macros are emulated like those of `.xls` and `.xlsm`. DDE links are reported. These workbooks, also when renamed to `.xlsx`, were reported `clean` with their macro sheet unread.
- `OpenURL` and `FileProtocolHandler` of `url.dll`, called from an Excel 4.0 macro, are reported as commands.

### Fixed

- Excel 4.0 macros: execution passes over blank cells, as in Excel. It stopped at the first one, so a macro with a gap after its `Auto_Open` cell was not run.
- Excel 4.0 macros: a cell called as a function (`=G9()`, `=Sheet2!A5()`) runs the macro that starts there, and a name declared without a value is `#NAME?` instead of a parse error.
- Excel 4.0 formulas in `.xls`: 90 more functions with a fixed number of arguments are decompiled, among them `WHILE` and `GET.WORKSPACE`.
- Cortex analyzer and Assemblyline service: the file is analysed under its own name instead of the random name or hash the platform stores it under, so scripts (`.vbs`, `.js`...) are recognised by their extension.

## [1.1.0] - 2026-12-19

JScript files, HTML applications and Windows Script Files are now emulated, recovered final stages are read for their malware configuration, and the analysis can run as a local HTTP service or from a container image. The JSON schema is 1.11.0; every new field is optional. On the full sample set (1,020 files) three verdicts go up and none goes down. On 503 recent files 14 go up and two go down: a bot-verification page that was `unknown` only because it did not parse as VBA, and a browser exploit in modern JavaScript, which the interpreter does not run and is now `unknown` (partial).

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_1.1.0_windows_amd64.zip`, `maldocTrace_1.1.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_1.1.0_linux_amd64.tar.gz`, `maldocTrace_1.1.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_1.1.0_darwin_amd64.tar.gz`, `maldocTrace_1.1.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`), pull `ghcr.io/debugactiveprocess/maldoctrace:1.1.0`, or use the [web version](https://debugactiveprocess.github.io/MaldocTrace/).

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **JScript interpreter** (new package `jscript`, pure Go): `.js` and `.jse` files, the JScript blocks of HTML applications (`.hta`) and Windows Script Files (`.wsf`), scripts carried by documents and archives, and scripts written and launched by an earlier stage are now emulated on the same simulated Windows Script Host as VBScript: `ActiveXObject`, `GetObject`, `WScript`, `Enumerator`, conditional compilation, `eval` and `Function`. Code built at run time and evaluated is reported as a decoded payload. The report `format` can now be `jscript`, `hta`, `wsf` or `html`. The language is ES3 with the common later additions; scripts written for Node.js or a browser are recognised and reported as such.
- **Script Encoder decoding**: `.jse`, `.vbe` and `JScript.Encode`/`VBScript.Encode` blocks are decoded before they run. `.vbe` files were listed as an input before but were not decoded.
- `WScript.Shell.Environment(...)` is simulated (it was an unsupported method), for VBScript too.
- **Configuration extraction** for recovered final stages (`malware_configs` in the JSON report, schema 1.11.0, and a `Malware configuration` section in the text report), with the family, a confidence level and the extractor: the GuLoader PowerShell stage (payload file, script offset, persistence), Cobalt Strike beacons (settings table in clear or XORed with `0x2E`/`0x69`), Metasploit and Cobalt Strike stagers, and PowerShell shellcode runners. Addresses in a configuration become indicators. New package `malconf` with the extractor interface.
- **Code similarity hash** (`code_similarity` on the report, on each module and on each recovered script): a hash of the code after normalisation (literals, identifier names, junk code and procedure order removed) and a 64-bit simhash for near matches, for VBA, VBScript, JScript, PowerShell and Excel 4.0 formulas. New package `similarity`.
- `maldoctrace cluster`: groups the reports of a batch whose code has the same or a near similarity hash.
- `maldoctrace serve`: the analysis as a local HTTP service (`POST /analyze`, `GET /health`), with size, time and concurrency limits, loopback by default and an optional bearer token.
- A container image, `ghcr.io/debugactiveprocess/maldoctrace`, built for each release (amd64 and arm64).
- `integrations/`: a Cortex analyzer with TheHive report templates, and an Assemblyline service.
- [`docs/coverage.md`](docs/coverage.md): every technique handled, the release that added it and the tests that cover it, generated from a catalogue the test suite checks.
- [`docs/benchmark.md`](docs/benchmark.md) and `benchmark/`: a comparison with olevba and XLMMacroDeobfuscator on 138 MalwareBazaar documents, with the script, the sample hashes and the limits of the comparison.
- Regression corpus (`testdata/regression/`): one synthetic input per technique with a golden file of its whole report, started by [@Beehtrix](https://github.com/Beehtrix) (#45). `tools/compare_verdicts.py` compares the verdicts of two binaries on a private collection, and `CONTRIBUTING.md` explains both.

### Changed

- JavaScript written for Node.js or a browser is reported as such, with what could be decoded, instead of as VBA that fails to parse. A standalone `.js`, `.hta` or `.wsf` file therefore has the report `format` `jscript`, `hta`, `wsf` or `html` where it had `vba`.

## [1.0.1] - 2026-12-09

Shortcut droppers that write their next stage with `echo` and decode it with `certutil` now show that stage, and the web version shows the shellcode profile of decoded payloads. No verdict changes on the regression corpora (1,841 files); five recent shortcuts gain their hidden batch script, its download commands and indicators, or the cabinet file they drop.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_1.0.1_windows_amd64.zip`, `maldocTrace_1.0.1_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_1.0.1_linux_amd64.tar.gz`, `maldocTrace_1.0.1_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_1.0.1_darwin_amd64.tar.gz`, `maldocTrace_1.0.1_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`), or use the [web version](https://debugactiveprocess.github.io/MaldocTrace/).

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- Files a command line writes with `echo` and decodes with `certutil -decode` or `-decodehex` are rebuilt: `(echo <hex>)>%TEMP%\~v & certutil -decodehex %TEMP%\~v x.bat`, and Base64 written in several `(echo|set /p="...")>>file` parts. A script becomes a decoded payload (a batch file is also expanded, and its commands and indicators are reported); a binary becomes an artifact with its file type.

### Fixed

- Batch deobfuscation: assignments chained on one line (`set a=x&set b=y&...`) are split into separate commands as `cmd.exe` does, after expanding `%VAR%` once for the whole line; before, the first variable took the rest of the line as its value.
- Web version: decoded payloads show their file type and profile (API hashes, network configuration, Host header), as the text report does; the indicator table of a child report no longer wraps its type and buttons letter by letter.

## [1.0.0] - 2026-12-09

MaldocTrace 1.0 covers the delivery formats seen in current campaigns, from the file the victim receives to the last stage: Office macros (VBA, Excel 4.0, stomped and self-modifying code), RTF exploits, OneNote, Windows shortcuts, PDF, script loaders, emails and archives. It now also runs in the browser, at https://debugactiveprocess.github.io/MaldocTrace/, with the same engine compiled to WebAssembly and nothing uploaded; and findings and commands carry their MITRE ATT&CK techniques.

From 1.0 on, the JSON report follows semantic versioning: fields are only added in minor releases, and a field is removed or changes meaning only in a major release.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_1.0.0_windows_amd64.zip`, `maldocTrace_1.0.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_1.0.0_linux_amd64.tar.gz`, `maldocTrace_1.0.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_1.0.0_darwin_amd64.tar.gz`, `maldocTrace_1.0.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`): the wheels contain these same binaries. Or use the [web version](https://debugactiveprocess.github.io/MaldocTrace/) without installing anything.

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Web version** (#35): MaldocTrace in the browser, at https://debugactiveprocess.github.io/MaldocTrace/. The engine is compiled to WebAssembly and runs in a Web Worker in the page; the file is never uploaded. The page shows the verdict, execution chain, findings with ATT&CK techniques, commands, indicators (defanged, copyable raw or defanged), decoded payloads and strings, the shortcut and PDF structure and child reports, with the CLI's text and JSON output in tabs. Reports download as JSON, text, STIX 2.1 or MISP, and recovered files as a ZIP encrypted with the password `infected`, only after an explicit confirmation. Several files can be analysed at once, with a summary table and a combined JSON export, and the page works offline once opened (installable as an app). Options: passwords, time limit, step limit, input format and nesting depth.
  - Privacy: a Content Security Policy that forbids network requests, no third-party scripts, analytics, cookies or storage; the worker removes its network functions once the engine is loaded; everything from a sample is rendered as text.
  - Built and deployed to GitHub Pages by a workflow on every release tag. CI runs the engine's tests under WebAssembly (Node), tracks the size of the `.wasm` (about 4 MB gzipped) and runs a headless browser smoke test that checks verdicts and that no request leaves the page.
- **MITRE ATT&CK techniques** on static findings and commands: `attack` in the JSON report (schema 1.10.0) and an `ATT&CK:` line in the text report. Findings are mapped by kind (for example `lnk_double_extension` → T1036.007, `pdf_javascript` → T1059.007, `vba_stomping` → T1564.007) and commands by what they run (PowerShell, `cmd`, `mshta`, `rundll32`, `regsvr32`, WMI, `certutil -decode`, downloads, scheduled tasks, Run keys, encoded and hidden-window flags). A finding with no clear technique gets none.
- Fuzzing in CI now covers the shortcut and PDF parsers.

## [0.9.0] - 2026-12-09

Windows shortcuts and PDF documents are analysed, the execution chain puts every layer of a dropper in one tree, and the analysis exports to STIX 2.1 and MISP. The VBE/VBS loaders that still ended `unknown` are followed to their commands, persistence and downloads. Tested on the 2026 corpus (1,022 files), 755 recent MalwareBazaar samples, the 2026-11-24 batch (82), 60 recent shortcuts and 97 recent PDFs: 123 verdicts go up and none go down.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.9.0_windows_amd64.zip`, `maldocTrace_0.9.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.9.0_linux_amd64.tar.gz`, `maldocTrace_0.9.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.9.0_darwin_amd64.tar.gz`, `maldocTrace_0.9.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`): the wheels contain these same binaries.

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Windows shortcuts** (#34): `.lnk` files are parsed (MS-SHLLINK header, target ID list, LinkInfo, string data, extra data blocks) on their own and inside archives, ISO images and OneNote sections. The command a shortcut runs is analysed like an emulated command (PowerShell deobfuscation, `-EncodedCommand`, indicators) and becomes a layer of the execution chain. New findings: `lnk_command`, `lnk_padded_arguments`, `lnk_icon_spoofing`, `lnk_long_arguments`, `lnk_double_extension`, `lnk_remote_target`, `lnk_target_mismatch`, `lnk_overlay` and `lnk_minimized`; the `shortcut` section of the report (schema 1.9.0) carries the paths, arguments, icon, machine ID, droid MAC, volume and target timestamps. Bytes appended after the link are analysed as a child. Tested on 60 recent MalwareBazaar shortcuts: all 60 are malicious, with their commands recovered (`mshta`, `conhost --headless`, `winrm.cmd` with WebDAV, `-EncodedCommand`, `findstr` reading the `.lnk` back).
- **PDF analysis** (#34): PDFs are parsed into objects (object streams, Flate/ASCIIHex/ASCII85/LZW/RunLength with PNG predictors), and files encrypted with the standard security handler are opened when the user password is empty (RC4, AES-128, AES-256 R5/R6). JavaScript is extracted from `/OpenAction`, `/AA`, the `/Names` tree, annotations and XFA forms with the trigger that runs it, scanned for indicators, deobfuscated (obfuscator.io, `unescape`, `String.fromCharCode`) and checked for Acrobat exploit APIs and heap sprays; `%u` shellcode becomes an artifact. `/Launch` actions are reported as commands, `/URI`, `/SubmitForm`, `GoToR` and `ImportData` targets as indicators, attachments are analysed as children, and a link covering most of a page or an image-only page is reported as a phishing lure. The `pdf` section of the report gives the structure, encryption and automatic actions. New findings: `pdf_javascript`, `pdf_js_exploit`, `pdf_launch`, `pdf_auto_action`, `pdf_remote_action`, `pdf_embedded_file`, `pdf_link_lure`, `pdf_payload_link` (a link to an archive, executable or script, or to a server by IP), `pdf_encrypted` and `pdf_html_polyglot`. A PDF with no active content is `unknown`, not `clean`: its visible content is not judged. PDFs embedded in documents and archives are now analysed as children too (a child PDF with no active content does not change the parent's verdict). On 97 recent MalwareBazaar PDFs, 10 are malicious and 25 suspicious (all were `unknown` or misread as VBA text before), and none goes down.
- VBScript `Eval` (#34): the expression is parsed and evaluated in the current scope, so loaders that run their stages with `Eval("PhaseDownload")` are followed.
- WMI process creation through `WbemScripting.SWbemLocator`, `Methods_("Create").InParameters.SpawnInstance_()` and `ExecMethod_` (#34), and `WshShell.SpecialFolders` (Startup, AppData, Desktop...).
- UTF-16 text input with a byte-order mark (scripts saved as "Unicode") is decoded before analysis (#34).


- **Execution chain** (#26): the report puts the layers of a dropper in one tree, `chain` in JSON (schema 1.8.0) and a compact tree at the top of the text report. Each layer has its type, SHA-256, size, how it was reached (`embedded_object`, `altchunk`, `archive_member`, `email_attachment`, `onenote_file`, `script_stage`, `written_file`, `decoded_payload`, `command`), its verdict, main findings and network indicators, and points to the report entry and child report it comes from. RFQ_240140 reads DOCX → `altChunk` RTF → VBS → PowerShell command → deobfuscated stage → stage read back from the dropped `.Dal` file → deobfuscated third stage.
- **STIX 2.1 and MISP output** (#26): `--format stix` emits a STIX 2.1 bundle (a `malware-analysis` object for the run, `file` observables for the input and every layer, `process` observables for commands, URL, domain and IPv4 observables, indicators with patterns, and `related-to` relationships along the chain); `--format misp` emits a MISP event (`file` objects linked with `contains`, `drops`, `derived-from` and `executes` references, `process` objects, network attributes, `vulnerability` attributes for CVEs, and tags for the verdict, findings and CVEs). Generated offline, with raw values. Indicators seen only as strings in the file get a low confidence (`to_ids` off); those used or produced at run time get a high one. The bundles pass the OASIS `stix2-validator` in strict mode and the events load in PyMISP.
- `GoTo` and line-number labels are followed by the VBA/VBScript interpreter, out of nested `If`, `Select`, `With` and loop blocks; GoTo loops are bounded like other loops. `Err.Raise` jumps to the `On Error GoTo` handler, and `Resume <label>` leaves it (#26).
- Plain-text VBA inside archives and emails (exported `.bas`/`.cls`/`.frm` modules, macro code saved as `.txt`) is analysed like `--input-format vba`, as a child report (#26).

### Changed

- The simulated file system remembers the files and folders a script creates, copies, moves and deletes: `FileExists` and `FolderExists` answer for them, so a loader that checks its download before copying and launching it goes on (#34).
- A simulated HTTP response body has a plausible size, so checks such as `LenB(http.ResponseBody) < 64` pass; a file saved from it is reported as `downloaded file (content not fetched)` with the URL, without a content hash (before, the empty body produced the hash of an empty file) (#34). `LenB` of a byte array is its length.
- With the changes above, the 11 `.vbe`/`.vbs` samples of the 2026-11-24 MalwareBazaar batch that ended `unknown` are now malicious, with their commands, persistence and downloads; on the regression corpora no verdict goes down.
- The default step budget adapts: when it runs out while the run is still recording events or building larger strings and arrays, it is extended, up to five times, and the report says so; a run that only loops stops at the base budget. An explicit `--max-steps` stays a hard limit (#26).
- `--dump-payloads` manifests name archive members, email attachments and OneNote files as such in `kind`.

## [0.8.0] - 2026-12-08

Script loaders are now first-class input: VBScript stages are followed with their classes and the payloads they hide in comment lines, PowerShell is deobfuscated statically down to the shellcode loader, and obfuscator.io JavaScript in HTA droppers has its strings resolved. Tested on 82 MalwareBazaar samples of 2026-11-24, 245 recent samples and the 2026 corpus (1,019 files): 16 verdicts go up and none go down.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.8.0_windows_amd64.zip`, `maldocTrace_0.8.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.8.0_linux_amd64.tar.gz`, `maldocTrace_0.8.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.8.0_darwin_amd64.tar.gz`, `maldocTrace_0.8.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`): the wheels contain these same binaries.

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Script loaders as first-class input** (#25). On 245 recent MalwareBazaar samples, 7 verdicts go up (three `.vbe`, a `.vbs`, a `.js` and two HTA droppers) and none go down; no verdict changes on the 2026 corpus.
  - VBScript classes: `Class ... End Class` with member variables, `Sub`/`Function`, `Property Get`/`Let`/`Set` and `Default` members; `New`, `Me`, method calls with or without `Me.`, object identity with `Is`, and calls to an object's default member (`list(i)`, `d.Keys()(i)`). A simulated `Scripting.Dictionary` (`Add`, `Item`, `Exists`, `Keys`, `Items`, `Count`, `Remove`, `RemoveAll`, `CompareMode`). The second stage of the AgentTesla/AsyncRAT VBS builder, built around classes, went from unknown (20) to malicious (100), with its 32-bit PowerShell command and its scheduled-task persistence.
  - Script stages of a `.vbs` file analysed on its own are followed: a script written and launched with `wscript`/`cscript` is emulated as a child report, with `WScript.ScriptFullName` set to its path, `WScript.Arguments` taken from the launch command, and the earlier stages' files readable. `FileSystemObject.OpenTextFile` streams read line by line (`ReadLine`, `AtEndOfStream`, `ReadAll`, `Read`, `SkipLine`), and text files a script never closes are still reported.
  - `self_read_payload` finding (medium): a payload hidden in comment lines that share a marker (`'ht`, `'nc`, `'pp`), reported on the file that carries the lines and on the stage that reads them back. For the three AgentTesla/AsyncRAT reference loaders the second stage now rebuilds and decrypts that payload: the third stage, an 80 KB PowerShell script, is recovered as a file.
  - Static PowerShell deobfuscation: string decoder functions (char skip with reversal, hex XOR with a constant) applied to their literals, `iex` through variables, `+`, `-join`, `-f`, `[char]`, `-replace` and `.Replace()` folding, with the Windows APIs of the result as payload facts. A PowerShell stage that reads back a Base64 file dropped by the script is decoded. On the GuLoader VBS stager of RFQ_240140, stages 2 and 3 are now recovered in readable form (registry Run persistence, `VirtualAlloc`, `NtProtectVirtualMemory`, `CallWindowProcA`, dynamic delegates).
  - Simulated WMI queries (`InstancesOf`, `ExecQuery`): `Win32_Service`, `Win32_OperatingSystem`, `Win32_ComputerSystem`, `Win32_Process`, `Win32_NetworkAdapter`, `Win32_BIOS` and others answer as a fixed Windows 10 machine. The GuLoader stager builds "powershell" from a service display name and now takes its real branch.
  - JavaScript produced by obfuscator.io (rotated string array, Base64 + RC4 decoder with a key per call site, decoder aliases): the strings are resolved statically and the rebuilt script is a decoded payload. `script_download_execute` finding (high) when the resolved strings show an HTTP download object, a shell object and a PowerShell (or similar) command. RemcosRAT/Formbook HTA droppers went from unknown (20) to malicious (85).
  - VBScript built-ins: `IsArray`, `IsObject`, `IsEmpty`, `IsNull`, `IsNumeric`, `TypeName`, `VarType`, `InStrRev`, `StrComp`, `Round`, math functions, `Rnd`/`Randomize`/`Timer`/`Now`/`Date`/`Time` (deterministic: a fixed clock that advances one second per `Timer` call), date parts, `Filter`, `RGB`, `Escape`/`Unescape`.

### Fixed

- `Exit Function` / `Exit Sub` inside a loop only left the loop, and the procedure went on; statements after an `Exit` in the same block still ran.
- `Property Get` procedures returned nothing.
- A variable or property named like a statement keyword (`Name = x`, `Width = 5`) was parsed as that statement.
- VBScript single-line `If c Then a : b` was split at the colons, so every statement after the first ran unconditionally (in embedded scripts).
- A user procedure with the name of a built-in now takes precedence, as in VBA.
- A script that records a simulated operation on every loop iteration could exhaust memory and end a whole batch run: events are capped at 20,000 per analysis (commands and written files keep some room past the cap), with a diagnostic.

## [0.7.0] - 2026-12-03

Macro viruses and self-decrypting macros are emulated through the VBE object model, RTF and `.docx` droppers that hid their objects are extracted again, PowerShell started through `cmd /c` is decoded, and the default step budget is now 10 million steps, so script loaders reach their second stage. Tested on the 2026 MalwareBazaar corpus (1,021 files) and 245 recent samples: 17 verdicts go up and none go down.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.7.0_windows_amd64.zip`, `maldocTrace_0.7.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.7.0_linux_amd64.tar.gz`, `maldocTrace_0.7.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.7.0_darwin_amd64.tar.gz`, `maldocTrace_0.7.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`): the wheels contain these same binaries.

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Self-modifying and self-replicating macros** (classic Word macro viruses, self-decrypting macros). The VBE object model is emulated: `VBProject.VBComponents(...).CodeModule` with `Lines`, `CountOfLines`, `Find`, `ReplaceLine`, `InsertLines`, `DeleteLines` and `AddFromString`, over the module's real source and an empty `Normal.dotm` (`NormalTemplate`). A macro that decrypts its own body and then calls it runs the decrypted code, and the decrypted lines are reported as decoded strings. Writes are reported as `vba_code_write` events, or as `vba_template_infection` events when they go into the global template. `Options.VirusProtection` / `SaveNormalPrompt` set to False are reported as `security_setting_disabled`. A code block inserted into a module (the copy a virus writes into `Normal.dotm`) is kept whole as an artifact of type `VBA source (code module)`, with its SHA-256 also on the event (`extra.artifact`, `extra.sha256`), and `--dump-payloads` saves it as `.txt`. In text output, code-write events are summarised on one line, and a new **Code revealed at run time** section lists the lines the macro decrypted or generated, with their line numbers. Each module that revealed code is also delivered **decoded**: its source at the moment most of it was rewritten (the decrypted body in place, before the macro wipes it again), as an artifact that `--dump-payloads` saves. When that is the very copy the virus wrote into `Normal.dotm`, the same artifact says so instead of a duplicate.
- `vba_code_executed` finding (medium): VBA absent from the stored source was written into one of the macro's own modules during emulation and then run (self-decrypting or self-generating macro). The `vba_self_replication` and `vba_code_modification` rules also run on code revealed during emulation, so a virus whose replication code is encrypted is still recognised.
- `vba_self_replication` finding (malicious): the macro writes VBA code into `Normal.dotm` / `Personal.xlsb` through the VBE object model (`VBProject.VBComponents(...).CodeModule.InsertLines` / `AddFromString`), as macro viruses do to infect every document opened afterwards. Turning off `Options.VirusProtection` / `SaveNormalPrompt` is listed as evidence. `vba_code_modification` finding (low): the source writes VBA code through the VBE. It is low on its own because legitimate tools do this too: on 843 Office samples from MalwareBazaar (2026), it fired on Oracle Web ADI workbooks, which copy their modules into the workbooks they create, and on a UserForm generator. Both rules also run for `--input-format vba`.

- RTF OLE Package objects now deliver the file they carry: it is extracted (name and original path in the finding) and analysed as an embedded file, so a VBScript dropped by an RTF is emulated and its commands are reported. On the 2026 corpus this extracts VBScript stagers and PE DLLs from about 20 RTF droppers.

- PowerShell commands that decode a Base64 literal with `[Convert]::FromBase64String`, directly or through a variable assigned in the same `-Command`, now deliver the decoded text as a payload (UTF-8 or UTF-16LE; C# sources compiled in memory are labelled as such), and its URLs, domains and paths become indicators. A ScreenConnect dropper whose only network indicators were inside a Base64 C# loader now reports its relay and MSI download address (#24).

### Changed

- The default interpreter step budget is now 10 million steps (was 1 million), for documents and for plain-text scripts. Script loaders decode their next stage one character at a time and needed several million steps: with the old default, AgentTesla and AsyncRAT VBS loaders stopped before writing their second stage and were rated suspicious (30) with only junk indicators; they are now malicious with the stage recovered. On the 2026 corpus, ten Office droppers whose macro writes and starts a `.js` move from suspicious (25) to malicious (100) for the same reason. To keep the larger budget from multiplying, all the modules of a VBA project now share one step budget (it was per module), and emulation may use half of the analysis timeout (60 s with the default 120 s): a macro whose steps are slow, such as operations on very large strings, stops there and the rest of the analysis completes, instead of the whole file ending as `timeout`. When either budget runs out, the diagnostic and the verdict reasons now say that decoded stages may be missing and suggest a larger `--max-steps` or `--timeout` (#24).
- Faster interpreter on the loops script loaders use, so that the larger budget costs little time: `Mid`, `Left`, `Right`, `Len` and `InStr` no longer convert the whole string to characters on every call (a loop of `Mid(s, i, 1)` over a large string was quadratic), a string built piece by piece (`s = s & Chr(x)`) is appended in place instead of being copied at every step, and `ReDim Preserve a(UBound(a) + 1)` grows the array in place. An AsyncRAT VBS loader now takes 0.6 s instead of 7 s, and an Office dropper that needed 145 s with the new budget takes 0.6 s. Analysing many files at once is no longer slowed down several times by memory traffic: on the 2026 corpus (1,021 files, 20 workers) no emulation reaches the time budget.

### Fixed

- `-EncodedCommand` was not decoded when PowerShell was started through `cmd /c` or `%ComSpec%`, as HTA droppers do (`"%ComSpec%""/c POWErSHelL -eX BYPass -NOP -W 1 -Ec ...`): the doubled quote made the whole command one argument, so it was not recognised as PowerShell. The interpreter wrapper is now removed before the command is examined, with abbreviated switches, mixed case and tabs between switches (#24).
- URLs ended with a typographic quote (`”`) when a script used them as string delimiters, which PowerShell accepts.
- Domain indicators no longer include .NET names (`System.Net` from `System.Net.dll`, `System.IO`, `system.net.webclient`) or fragments of Base64 and junk text (`q.es`, `kwn2suoz.by`, `n7.kr`): matches in random mixed case, one-character upper-case labels, parts of longer dotted identifiers and matches inside long encoded runs or punctuation-heavy text are dropped (#24).
- `InStr` on non-ASCII text returned a byte offset instead of a character position.
- `--dump-payloads` labelled every artifact as "file written by the macro", including objects embedded in the document (an altChunk RTF, an RTF OLE Package). The manifest `kind` now follows how the artifact was found: object embedded in the document, file written by the macro or script, or decoded payload (#24).
- Single-line `If` statements: only the first statement after `Then` was conditional, the statements after a `:` always ran, and `Else` was read as a call to a procedure named "Else". A guard such as `If x = "" Then MsgBox "...": Exit Sub` therefore ended every procedure, and the rest of its code was never emulated. Colon-separated statements, `Else` branches and the `If x Then: a: b Else: c` form are now parsed as VBA does.
- `.docx` droppers that pad an `altChunk` RTF past the 32 MiB part limit were reported **clean**. The RTF (about 54 MB of table junk around an `Equation.3` object with `\objupdate`) was skipped with only an info diagnostic, and the import was not even counted. `altChunk` imports and OOXML embeddings are now read up to the input size limit (256 MiB), like a file of their own. One beyond every limit is still reported as an `altchunk` / `embedded_ole` finding and marks the analysis as limited, so it can no longer look clean. Found on two MalwareBazaar samples of 2026-11-24 and one in the 2026 corpus.
- RTF `\objdata` decoding counted hex digits inside nested groups that switch to another destination. Droppers insert groups such as `{\dao97556105\panose "function hexadeciamlTobinary(){...}"}` in the object data: Word sends that text to `\panose`, but MaldocTrace read its hex letters as object bytes, so everything after them was shifted by a nibble and decoded as noise (a 3.6 KB `Equation.3` object came out as 720 KB, and an OLE Package as an object with a corrupted header). Text after an RTF destination control word in a nested group is now ignored, as Word does. On the 2026 corpus this recovers 54 droppers' objects, including 5 CVE-2017-11882 Equation Editor exploits that were not detected.
- Modules stored with bare CR line breaks (old macro viruses, some generators) were read as one line. This caused a false `vba_stomping` finding ("no procedures in its source") and wrong IOC line numbers. Line breaks are now normalised to CRLF when modules are extracted (also for `--input-format vba`).

## [0.6.0] - 2026-11-20

Coverage fixes from 14 recent MalwareBazaar OneNote droppers (IcedID, Emotet, Qakbot, Gozi, MetaStealer): commands are now recovered from all the script-based ones. MaldocTrace is now also published on PyPI, and release archives carry build provenance attestations.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.6.0_windows_amd64.zip`, `maldocTrace_0.6.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.6.0_linux_amd64.tar.gz`, `maldocTrace_0.6.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.6.0_darwin_amd64.tar.gz`, `maldocTrace_0.6.0_darwin_arm64.tar.gz` |

Or install with `pip install maldoctrace` (also `pipx` / `uv tool install`): the wheels contain these same binaries.

You can verify downloads against `checksums.txt` (SHA-256), or check that an archive was built by the release workflow with `gh attestation verify <archive> --repo debugactiveprocess/MaldocTrace`. The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **VBScript emulation** for embedded `.vbs` files (OneNote sections, archives, email attachments, OLE packages). Top-level statements run (`a:b:c` lines are statements, not labels), `WScript` is a global object, and `Execute`/`ExecuteGlobal` run the code they build. Scripts that write the next stage to disk and launch it are followed for up to three stages, each as a child report (`script_emulation`, then `script_stage`). In these scripts an `If` whose condition cannot be resolved (the size of a downloaded file) is explored speculatively, and its events are marked `speculative`.
- **Batch deobfuscation**: commands assembled from `set` fragments are recovered the way `cmd.exe` expands them (`%VAR%`, `%VAR:~start,len%`, `%VAR:old=new%`, `%VAR:*old=new%`, `!VAR!`, `^` escapes; unset variables expand to nothing). The expanded script is reported as a decoded string.
- **ISO 9660 images** are opened as containers (email attachments, OneNote sections) and their files analysed; an `embedded_disk_image` finding reports one carried by a document.
- **MSI packages** and **CHM help files** are classified and reported as `embedded_executable`.
- `onenote_encrypted_data` finding (suspicious): embedded data that is encrypted or random and of no known type, as in a password-protected section.
- Emulation: `Err` object (`Err.Number` is 0), `Shell.Application.Open`, `FileSystemObject` path helpers (`GetParentFolderName`, `GetFileName`, `GetBaseName`, `GetExtensionName`). Text written through `CreateTextFile` is captured as one artifact when the stream is closed and returned by `ReadAll`.
- **PyPI package** `maldoctrace`: platform wheels (Windows, Linux, macOS; x64 and ARM64) that install the release binary as the `maldoctrace` command, plus a small Python API (`maldoctrace.analyze()`, `maldoctrace.analyze_bytes()`) that returns the JSON report as a dict.
- Release archives get a GitHub build provenance attestation (`gh attestation verify`). Continuous integration runs formatting, vet, the tests and a short fuzzing pass on every pull request. `SECURITY.md` describes how to report vulnerabilities privately.

### Fixed

- Compound files of version 4 (4096-byte sectors, used by MSI packages) were read at the wrong offsets and rejected as a "cyclic directory chain".
- Batch scripts whose first line is junk ahead of `@echo off` were not recognized.
- Encrypted or random data was reported as shellcode because two-byte XOR decoder patterns occur in it by chance; on high-entropy data only stubs at the start are considered.
- VBA/VBScript runtime: `Dim a, b, c` and `Public a, b` declared only the first name; a module-level variable assigned inside a procedure became a local; `Split` with an empty delimiter returned characters instead of the whole string; `obj.Run (cmd), 0, True` failed to parse; `FileSystemObject.GetTempName` returned a path instead of a bare name and could not be read without parentheses.
- URLs no longer swallow a following `|` or `^` (`...p.ps1|iex`).
- A compound file whose header declares a huge FAT or mini FAT sector count made the parser try to allocate terabytes and crash the process; buffers are now sized from the file length (found by fuzzing).

## [0.5.1] - 2026-11-14

Coverage fixes from 48 recent MalwareBazaar maldocs: Word altChunk imports and Equation Editor exploits behind randomized MTEF headers and mangled OLE streams.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.5.1_windows_amd64.zip`, `maldocTrace_0.5.1_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.5.1_linux_amd64.tar.gz`, `maldocTrace_0.5.1_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.5.1_darwin_amd64.tar.gz`, `maldocTrace_0.5.1_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **altChunk imports**: a `.docx` that imports a part through `w:altChunk` (relationship `aFChunk`; Word converts and merges RTF, HTML, MHT or another document on open) gets an `altchunk` finding and the imported part is analysed as an embedded file. Formbook and Remcos droppers hide RTF Equation Editor exploits this way inside an otherwise clean `.docx`.

### Fixed

- **Equation Editor exploits with randomized MTEF headers**: builders randomize the header (version byte included) and the first record, which EQNEDT32 does not check; a `LINE` record followed by an overflowing `FONT` (CVE-2017-11882 / CVE-2018-0802) or `MATRIX` (CVE-2018-0798) is now found without relying on the header, also when the MTEF data is wrapped in an OLE1 native stream (4-byte size).
- OLE object streams are matched case-insensitively, as Office does: an Equation Editor object whose MTEF data sits in `\x01olE10naTIVe` (with no `Equation Native` stream) is analysed instead of being read as an OLE Package.
- RTF objects: junk bytes before the OLE1 header are skipped, the exploit check now runs on the `Equation Native` / OLE1 native streams of the compound file an object holds, and an `EQNOLEFILEHDR` is looked for in the raw data when that compound file is malformed.
- A compound file whose mini stream size overruns the file is read with the data its chain holds, instead of being rejected.

Measured on 48 recent MalwareBazaar maldocs (8 each of .doc, .docx, .xls, .xlsx, .rtf, .one): 35 to 44 detected as malicious; the remaining 4 carry no attack content (link spam, a plain document, binary data behind an empty RTF header, an external workbook link).

## [0.5.0] - 2026-11-13

CVE-2026-21509 detection, a VBA p-code decompiler against VBA stomping, hidden modules, storage timestamps and PowerPoint 97-2003 storages.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.5.0_windows_amd64.zip`, `maldocTrace_0.5.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.5.0_linux_amd64.tar.gz`, `maldocTrace_0.5.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.5.0_darwin_amd64.tar.gz`, `maldocTrace_0.5.0_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **VBA p-code decompiler** (`vba/pcode`): the compiled p-code of each module is disassembled (VBA6 and VBA7, 32- and 64-bit Office, including Mac byte order) and decompiled back to VBA source: procedures with their parameters, `Declare` statements with library and alias (also on 64-bit Office), variables and fixed/dynamic arrays, expressions, `With`, `For`/`For Each`, `If`/`ElseIf`, `Select Case`, loops, `On Error`, `#If` blocks, file I/O and `Debug.Print`.
  - **VBA stomping**: a module whose p-code contains string literals or procedures that its source lacks, or whose source is empty or unreadable while the p-code is intact, is reported as stomped and analysed from the code rebuilt from its p-code (what Office actually runs). Modules whose compressed source is destroyed are now kept when their p-code is readable.
  - `--pcode` analyses every module from its p-code. The JSON report marks those modules with `from_pcode` and includes the rebuilt code as `pcode_source`.
  - VBA5 (Office 97) module layout is supported as well; it is covered by fuzzing only, as no VBA5 sample was available.
  - Validation on the sample set: analysing only the p-code gives the same commands, indicators and verdict as the source on 8 of 9 VBA samples (the ninth differs only in the text of one static indicator), and simulated stomping (source wiped or replaced by a decoy) of 7 samples recovers everything the intact documents yield.

- **Hidden VBA modules** (EvilClippy): a module in the project's `dir` stream but missing from the `PROJECT` stream, so the VBA editor does not show it while Office runs it, is a high-severity `hidden_vba_module` finding.
- **Storage timestamps**: the creation and modification times of the OLE storages (root entry, VBA project, embedded objects) are reported (`storage_timestamps` in JSON, a text section) for the case timeline. Schema 1.7.0.
- **PowerPoint 97-2003**: the VBA project and the OLE objects of `.ppt` files, stored zlib-compressed in `ExOleObjStg` records of the `PowerPoint Document` stream, are extracted; macros are analysed and objects go through the embedded-object checks.
- **CVE-2026-21509 (`Shell.Explorer.1` objects)**: embedded OLE objects of the legacy Internet Explorer browser classes (`Shell.Explorer.1`, `Shell.Explorer.2`) are reported, and the URL they navigate to when the document opens is decoded from their `CONTENTS` data and reported as a high-severity `browser_object_url` finding (an attack on its own in the verdict) and an indicator. The detail flags `.lnk` and other directly runnable targets, and UNC/WebDAV paths. Works in OOXML (`oleObject*.bin`), Word `ObjectPool`, Excel `MBD` storages and RTF `\objdata`.
- OLE objects are also classified by the **CLSID of their storage**, the class Office actually instantiates: objects without a `\x01CompObj` stream (the shape of the CVE-2026-21509 samples), with a forged ProgID, or with an empty or decoy RTF class name are still recognised (`Shell.Explorer.1/2`, `htmlfile`, `Equation.3`, `Package`, `OLE2Link`).

### Fixed

- UNC paths with a WebDAV/port suffix (`\\host@SSL\DavWWWRoot\...`) are now extracted as indicators.

## [0.4.0] - 2026-11-12

Verdicts, embedded objects, archives, email, OneNote and more document formats.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.4.0_windows_amd64.zip`, `maldocTrace_0.4.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.4.0_linux_amd64.tar.gz`, `maldocTrace_0.4.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.4.0_darwin_amd64.tar.gz`, `maldocTrace_0.4.0_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Verdict and risk score**: every report carries `verdict` (`malicious`, `suspicious`, `clean` or `unknown`), `risk_score` (0-100) and `verdict_reasons`, derived from the evidence already collected: recovered commands, static findings by severity (a high-severity DDE field, remote template, linked object, Equation Editor exploit or `Auto_Open` macro sheet alone is malicious; QR-code and picture-hyperlink lures are suspicious), decoded payloads, executable files, auto-run macros, network indicators next to active content, Excel's default encryption password and the verdicts of embedded files. A partial analysis that found nothing is `unknown`, never `clean`. The text report starts with the verdict. Schema 1.6.0.
- **Embedded objects**: OLE objects are extracted from `.xls` `MBD` storages, `.doc` `ObjectPool` storages and the `word/`, `xl/` and `ppt/embeddings/` folders of OOXML packages:
  - the `\x01Ole` stream is parsed in all three, so a **linked object whose moniker is a URL** (fetched when the file opens, CVE-2017-0199 style) is a high-severity `external_ole` finding with the URL as an indicator;
  - OLE Packages (`\x01Ole10Native`) are decoded (label, original path, temp path, data);
  - the file each object carries (OLE Package data, an OOXML `Package`, a `CONTENTS` stream...) is listed as an artifact and described with the existing PE, shellcode and archive profiling, plus PDF (version, `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/URI`, `/EmbeddedFile`, `/XFA` markers, also inside Flate streams and behind `#xx` name escapes, and the link targets) and scripts (HTA, WSF, VBScript, JScript, batch, PowerShell: findings, indicators and the lines that start programs);
  - embedded Office documents are analysed recursively (depth limit `MaxNestedDepth`, the same resource limits) and reported under `children`, each with its own verdict; the parent verdict takes the worst one.
- `--dump-payloads` also writes the files of embedded documents.
- **Evasive Word formats**: Word 2003 XML (`w:wordDocument`, VBA in the base64 `w:binData` `editdata.mso`), Flat OPC (`pkg:package`, rebuilt in memory into an OOXML package, so `vbaProject.bin`, relationships and fields are all analysed) and MHT/MHTML documents carrying an ActiveMime part. ActiveMime blobs are decoded (header, zlib stream) and the VBA project inside goes through the normal extraction and emulation. Word 2003 XML also gets its fields, document variables and `w:attachedTemplate` checked.
- **SYLK, IQY and CSV**: SYLK files (`ID;P`) are rebuilt from their `C` records (values and R1C1 formulas), `O;E` and macro functions make them an Excel 4.0 macro sheet and `NN` records give their `Auto_Open` name, so they go through the existing XLM checks and emulation; DDE formulas in their cells are reported. IQY web queries are reported as `external_web_query` findings (high) with the URL as an indicator. CSV files whose cells are DDE formulas (`=cmd|' /c ...'!A0`) are reported as DDE.
- **OneNote sections** (`.one`): files embedded in `FileDataStoreObject` structures are extracted and classified by content (HTA, WSF, VBScript, JScript, batch, PowerShell, LNK, PE, Office documents, archives; lure pictures are skipped). Scripts are reported with their indicators and the lines that start programs, executables and shortcuts are flagged, and documents are analysed as `children`. File names are not recovered (OneNote keeps them in separate property sets); each file is named after its detected type.
- **Email input**: `.eml` (RFC 5322/MIME: nested multipart, base64, quoted-printable, encoded-word headers, attached `message/rfc822` messages) and Outlook `.msg` (attachment storages, long file names, attached messages). The report lists sender, recipient, subject, date and attachments (text section `Email`, JSON `document_properties` with kind `email`), takes URLs and other indicators from the text and HTML bodies, and analyses every attachment through the normal pipeline as `children`.
- **Archive input**: ZIP (plain, ZipCrypto and WinZip AES) and 7z (including encrypted headers) are opened in memory, never written to disk. The passwords `infected`, `malware` and `virus` are tried after any `--password`. Every member is listed with its hash and type, scripts and executables are reported, and documents (and nested archives) are analysed as `children`. Limits: 512 members, 64 MiB per member, 512 MiB in total, and the `MaxZipRatio` compression ratio. 7z support uses [github.com/bodgit/sevenzip](https://github.com/bodgit/sevenzip) (BSD-3-Clause) v1.6.1, the last release that builds with Go 1.23; since that version does not bound the counts it reads from the header, MaldocTrace validates the 7z header itself before handing it over.
- `--fail-on suspicious|malicious` makes `analyze` exit with code `3` when a file reaches that verdict; without it exit codes are unchanged.

## [0.3.1] - 2026-11-12

Document-variable droppers and the Word 97-2003 static checks.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.3.1_windows_amd64.zip`, `maldocTrace_0.3.1_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.3.1_linux_amd64.tar.gz`, `maldocTrace_0.3.1_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.3.1_darwin_amd64.tar.gz`, `maldocTrace_0.3.1_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- Word 97-2003 (`.doc`) documents get the static checks that `.docx` and RTF already had:
  - field codes (DDE/DDEAUTO, `INCLUDEPICTURE`, `INCLUDETEXT`, `LINK`...) in every story, not only the main text: headers, footnotes, comments, endnotes and text boxes;
  - the attached template (`SttbfAssoc` in the table stream), reported as remote template injection when it is a URL or UNC path;
  - embedded and linked OLE objects in the `ObjectPool` storage: class and ProgID (`\x01CompObj`), OLE Packages (`\x01Ole10Native`: label, original path, temp path, size), URL and file monikers of linked objects (`\x01Ole`, CVE-2017-0199 pattern) and the Equation Editor checks used for RTF (`Equation Native`).
- When nothing is found, the text report lists what was checked; the JSON report carries the same list in `checks` (schema 1.5.0).
- Document variables of Word 97-2003 files (`StwUser` in the table stream) are read, so `ThisDocument.Variables("x").Value` returns what droppers stored there.
- `MSXML2.DOMDocument` / `Microsoft.XMLDOM` elements with `DataType` `bin.base64` or `bin.hex`: `NodeTypedValue` decodes `Text` (and encodes in the other direction).
- `ADODB.Stream` is modelled as a positioned stream: `Type`, `Charset` (utf-8 and unicode with their BOM, us-ascii...), `Position`, `Read`, `ReadText`, `SetEOS`. The usual "string to bytes" and "bytes to string" conversions now work.
- Commands that JScript or VBScript code runs through a `WScript.Shell` handed to `ScriptControl.AddObject` (`oShell.run("...")`) are recovered as commands.
- Files the macro writes are identified: JAR files (main class, class and package count), ZIP and OOXML archives, PE files and shellcode.

### Fixed

- `.Member` inside `With` blocks was not parsed, so `With CreateObject(...)` blocks lost every property assignment and method call.
- `ReDim` and `ReDim Preserve` were ignored, so arrays sized at run time stayed empty.
- Function return types such as `As Byte()` broke the parsing of the procedure.
- `ThisDocument.<member>` resolved to the code module only; document members such as `Variables` are now reached when the module defines no procedure of that name.
- Text output lists at most 12 document properties and variables (the rest are in the JSON).

## [0.3.0] - 2026-11-12

Encrypted Office documents, shellcode and PE profiling.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.3.0_windows_amd64.zip`, `maldocTrace_0.3.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.3.0_linux_amd64.tar.gz`, `maldocTrace_0.3.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.3.0_darwin_amd64.tar.gz`, `maldocTrace_0.3.0_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Encrypted documents**: Excel's default password `VelvetSweatshop`, common passwords and any `--password` are tried against:
  - `.xls` workbooks with RC4 or RC4 CryptoAPI `FILEPASS` encryption; cells and Excel 4.0 macro sheets are decrypted and analysed;
  - OOXML files in an `EncryptionInfo`/`EncryptedPackage` container with ECMA-376 Standard (AES) or Agile encryption.

  The new `decryption` section reports the scheme and the password that worked. Key-derivation work is bounded against hostile `spinCount` values.
- **Shellcode profiling** for recovered binary payloads: classic and randomized (seeded) ROR13 `block_api` API hashes resolved to `module!function`; `reverse_http(s)` host, port, URI, `User-Agent` and `Host` header, and `reverse_tcp` IP and port, reported as indicators; XOR decoder stubs and single-byte XOR keys that reveal URLs.
- **PE profiling**: subsystem, entry point, sections with entropy and RWX flags, imports grouped by behaviour, .NET and UPX markers, overlay size and PDB path.
- Binary payloads stored as hex text across string literals are recovered statically, even when emulation cannot rebuild the buffer.
- `--password` option for `analyze` (repeatable).

### Fixed

- CFB directories with unused entries between live ones lost every entry after the first gap, so some `.docm` VBA projects were reported as "no VBA storage found".
- `extract` no longer refuses an encrypted `.xls` whose VBA project was read.

### Changed

- JSON schema bumped to `1.4.0` (additive: `decryption`).

## [0.2.1] - 2026-11-11

Licensing and packaging release. The analysis is unchanged from 0.2.0.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.2.1_windows_amd64.zip`, `maldocTrace_0.2.1_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.2.1_linux_amd64.tar.gz`, `maldocTrace_0.2.1_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.2.1_darwin_amd64.tar.gz`, `maldocTrace_0.2.1_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256).

### Added

- MaldocTrace is now licensed under the Apache License 2.0 (`LICENSE`).

### Changed

- The Go module path is now `github.com/debugactiveprocess/MaldocTrace`, so `go install github.com/debugactiveprocess/MaldocTrace/cmd/maldoctrace@v0.2.1` works and the import path matches the repository (needed for Debian/Kali packaging).

## [0.2.0] - 2026-11-11

Excel 4.0 macros, static detection of macro-less attacks (template injection, DDE, OLE, Equation Editor exploits in RTF), payloads hidden in cells and document properties, and VBA stomping detection.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.2.0_windows_amd64.zip`, `maldocTrace_0.2.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.2.0_linux_amd64.tar.gz`, `maldocTrace_0.2.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.2.0_darwin_amd64.tar.gz`, `maldocTrace_0.2.0_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Excel 4.0 (XLM) macros**:
  - macro sheets are read from `.xls` (BIFF8 formulas decompiled from parsed tokens with the MS-XLS Ftab/Cetab tables) and from `.xlsm`, including hidden and very hidden sheets;
  - an XLM interpreter runs from `Auto_Open` with `GOTO`/`RUN`/`IF`/`WHILE`/`FOR`/`NEXT`/`ON.TIME`/`RETURN`, `FORMULA`/`FORMULA.FILL`/`SET.VALUE`/`SET.NAME`, and simulated `EXEC`, `CALL`, `REGISTER` (and aliases), `FOPEN`/`FWRITE`/`FCLOSE`;
  - formulas written at run time are reported as the deobfuscated macro;
  - VBA can reach XLM through `ExecuteExcel4Macro` and `Application.Run "Sheet!Cell"`.
- **Static findings** (new `static_findings` section):
  - remote template injection (`attachedTemplate`, RTF `\*\template`);
  - external OLE objects, with MHTML (CVE-2021-40444) and `ms-msdt` (Follina) monikers flagged;
  - DDE/DDEAUTO fields, including `QUOTE`-encoded and nested fields, in `.docx`, `.doc` and RTF, plus Excel DDE formulas and `ddeLink`s;
  - `INCLUDEPICTURE`/`INCLUDETEXT`/`LINK` fields with remote targets;
  - hidden macro sheets and XLM `Auto_Open` names;
  - hyperlinks on pictures and cells (phishing workbooks), and QR-code lures.
- **RTF support**: format detection (`{\rt`), `\objdata` decoded the way Word reads it (parameters on control words, ignorable groups, junk characters, `\bin`), OLE1 header parsing with a fallback for corrupted headers, and Equation Editor exploit detection: MTEF `FONT` overflow (CVE-2017-11882 / CVE-2018-0802) and `MATRIX` overflow (CVE-2018-0798). The bytes that follow the malformed record are extracted.
- **VBA stomping detection**: string literals compiled into a module's p-code but absent from its source are reported (with the literals as evidence) and scanned for indicators.
- **Payload hiding places available to the emulator**:
  - Excel cells: `Sheets(...)`, `Worksheets(...)`, `Range(...)`, `Cells(r, c)`, `Offset`, and assignment through the default member;
  - document properties (`BuiltInDocumentProperties`, `CustomDocumentProperties`), from OLE property sets and `docProps/*.xml`;
  - document variables (`ActiveDocument.Variables`, from `word/settings.xml`);
  - `TextBox.Text` / `Caption` aliases on UserForm controls.
- New JSON sections `macro_sheets` and `document_properties`. The text report shows static findings, macro sheets, run-time XLM formulas and non-trivial properties.

### Changed

- JSON schema bumped to `1.3.0` (additive).
- Documents with Excel 4.0 macros now report `macros: present`.

## [0.1.0] - 2026-11-11

First public release.

### Downloads

| Platform | Archive |
|---|---|
| Windows x64 / ARM64 | `maldocTrace_0.1.0_windows_amd64.zip`, `maldocTrace_0.1.0_windows_arm64.zip` |
| Linux x64 / ARM64 | `maldocTrace_0.1.0_linux_amd64.tar.gz`, `maldocTrace_0.1.0_linux_arm64.tar.gz` |
| macOS Intel / Apple Silicon | `maldocTrace_0.1.0_darwin_amd64.tar.gz`, `maldocTrace_0.1.0_darwin_arm64.tar.gz` |

You can verify downloads against `checksums.txt` (SHA-256). The binaries are static and have no dependencies. The macOS builds are not notarized, so remove the quarantine flag before running them: `xattr -d com.apple.quarantine maldocTrace`.

### Added

- **Extraction**:
  - OLE/CFB (`.doc`, `.xls`, `.ppt`) and OOXML (`.docm`, `.xlsm`, `.pptm`) containers, plus raw VBA text input.
  - MS-OVBA decompression and UserForm control properties.
  - Resource limits against zip bombs and malformed containers.
- **Document body text** for Word 97-2003 (piece table) and `.docx`, so the emulator can follow macros that read their payload from `ActiveDocument.Paragraphs(n).Range.Text`.
- **VBA interpreter** with bounded execution:
  - procedures, `ByRef` parameters, named arguments (`Name:=value`) and conditional compilation;
  - loops, arrays and the string built-ins;
  - module-level declarations.
- **Static deobfuscation** with provenance and the reconstruction method of each string.
- **Simulated environment** (nothing is ever executed):
  - `WScript.Shell` and `Shell`;
  - WMI `Win32_Process.Create` through `GetObject` or `CreateObject("winmgmts:...")`;
  - `FileSystemObject`, `ADODB.Stream`, `XMLHTTP`/`WinHttp`;
  - `MSScriptControl.ScriptControl`;
  - Word `Paragraphs`/`Range`/`Delete`/`SaveAs2`;
  - declared APIs with simulated `VarPtr` pointers.
- **Payload recovery**:
  - PowerShell `-EncodedCommand`, with static folding of `'a'+'b'` concatenations before URL extraction;
  - UTF-7 shellcode buffers passed to `MultiByteToWideChar(CP_UTF7)`;
  - `certutil -decode`/`-decodehex` chains over a virtual file system;
  - scripts passed to `ScriptControl.AddCode`;
  - PE/ZIP/OLE/PDF identification.
- **Reports**:
  - text output and versioned JSON (schema `1.2.0`), with evidence IDs linking events, commands, payloads and indicators;
  - batch `jsonl` mode with `--recursive`.
- **CLI options**:
  - `--show-strings` for deduplicated reconstructed strings with their locations;
  - `--dump-payloads DIR` to write decoded payloads and dropped files with neutral extensions and a `manifest.json`.
- **Robustness**: each pipeline stage recovers from panics and records them as diagnostics. The VBA pipeline and container parsers are fuzzed.

[Unreleased]: https://github.com/debugactiveprocess/MaldocTrace/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v1.2.0
[1.1.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v1.1.0
[1.0.1]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v1.0.1
[1.0.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v1.0.0
[0.9.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.9.0
[0.8.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.8.0
[0.7.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.7.0
[0.6.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.6.0
[0.5.1]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.5.1
[0.5.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.5.0
[0.4.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.4.0
[0.3.1]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.3.1
[0.3.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.3.0
[0.2.1]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.2.1
[0.2.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.2.0
[0.1.0]: https://github.com/debugactiveprocess/MaldocTrace/releases/tag/v0.1.0
