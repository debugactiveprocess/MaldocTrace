# JSON report

`--format json` emits a self-contained, versioned report. The main sections are:

| Field | Content |
|---|---|
| `chain` | The execution chain as a tree of layers (top-level report only). Each layer has an `id` (`1`, `1.2`, `1.2.1`), `type`, `name`, `sha256`, `size`, `reached_by` (`input`, `embedded_object`, `altchunk`, `archive_member`, `email_attachment`, `onenote_file`, `pdf_attachment`, `lnk_overlay`, `script_stage`, `written_file`, `decoded_payload`, `command`), `location`, `ref` (the `artifact-N`, `payload-N` or `command-N` it comes from) and `report` (its child report: `0.2` is `children[0].report.children[2]`), plus `verdict`, `findings` and network `indicators`. |
| `shortcut` | For a `.lnk` input: the command line, target (and the field it came from), arguments, working directory, icon, window state, ID list and LinkInfo paths, volume, target timestamps, machine ID, droid MAC, flags, extra data blocks and the size of appended data. |
| `pdf` | For a PDF input: version, object and object stream counts, pages, encryption (handler, revision, method, whether the empty password opened it), active-content markers, the actions that run without a click, counts of scripts, launch actions, links and attachments, and the document information dictionary. |
| `static_findings` | Template injection, external/embedded OLE objects, DDE, Equation Editor exploits, hyperlinks, hidden macro sheets, hidden VBA modules and VBA stomping, each with kind, severity, location, target, evidence and `attack` (MITRE ATT&CK technique IDs, when the kind maps to one). |
| `macro_sheets` | Excel 4.0 macro sheets with visibility and every formula (cell, formula text, cached value). |
| `document_properties` | Built-in and custom document properties and document variables. |
| `storage_timestamps` | Creation and modification times of the OLE storages (root, VBA project, embedded objects), for the case timeline. |
| `commands` | Recovered command lines and in-memory payload sinks, with receiver, source location, call chain, evidence IDs and `attack` (the ATT&CK techniques the command line uses). |
| `decryption` | For encrypted documents: the scheme, whether it was decrypted, and the password that worked (or why it could not be opened). |
| `decoded_payloads` | Decoded PowerShell, scripts, shellcode buffers and certutil outputs. Each payload has its raw and normalized content, encoding chain, sha256, file type, profile facts (API hashes, stager configuration, PE imports) and provenance. |
| `script_calls` | Script-engine invocations (`ScriptControl.Run/Eval/ExecuteStatement`), and code a JScript evaluates (`engine` `JScript eval`, `JScript Function`...; `execution` is `emulated` when the code was run). |
| `indicators` | Deduplicated URLs, domains, IPs, paths, registry keys and commands, with every occurrence. `same_as` and `part_of` link an indicator to the command or payload it duplicates. |
| `events` | Every simulated operation, with raw and resolved arguments. |
| `decoded_strings` | Statically reconstructed strings, with location and reconstruction method. |
| `artifacts` | Files written by the macro, with their hashes. A file the code downloads and saves has no content (the analysis makes no network request): its `file_type` is `downloaded file (content not fetched)`, its `sha256` is empty and a fact names the URL. |
| `code_similarity` | The similarity hash of the input's own code (VBA modules and Excel 4.0 macro sheets together, or the script): `algorithm` (`mdt-code-1`), `hash` (equal for the same code under other names, strings and procedure order), `simhash` (64 bits, close for code that differs a little), `tokens`, `blocks` and `languages`. Each entry of `modules` and each script in `decoded_payloads` has its own `code_similarity`. Absent when there is too little code to compare (under 16 tokens). Since schema 1.11.0. |
| `malware_configs` | The configuration of each recognised final stage: `family`, `confidence` (`high`, `medium`, `low`), `extractor`, `evidence_id` (the decoded payload) or `artifact` (the written file) it was read from, `endpoints` (`role`, `protocol`, `host`, `port`, `url`), `user_agent`, `keys`, `mutex`, `campaign_id`, `install_path`, `persistence`, `settings` and `notes`. The addresses are also in `indicators`, with discovery `malware_config`. Since schema 1.11.0. |
| `diagnostics` | Analysis limitations, unsupported features and recovered internal errors. |

Since schema 1.11.0 `format` can also be `jscript`, `hta`, `wsf` or `html`; events have the types `script_eval` (code evaluated by a script, with `language`, `engine` and `in_source` in `extra`) and `environ_write`; and `limits_hit` can name `JScriptMemory` and `JScriptHostData`.

The text report omits indicators and diagnostics for readability. The JSON report always contains everything.
