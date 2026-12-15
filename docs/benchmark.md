# Benchmark

MaldocTrace next to [olevba](https://github.com/decalage2/oletools), [XLMMacroDeobfuscator](https://github.com/DissectMalware/XLMMacroDeobfuscator) and [ViperMonkey](https://github.com/decalage2/ViperMonkey) on public malware samples. The scripts are in [`benchmark/`](../benchmark), the samples are listed by SHA-256 in [`benchmark/samples.txt`](../benchmark/samples.txt), and the row of every file and tool is in [`benchmark/results.csv`](../benchmark/results.csv).

Read the limits before the numbers. This is a small set, it has no ground truth, and it was put together by the authors of one of the tools.

## What was run

- **Samples:** 138 Office documents (78 OLE, 60 OOXML) downloaded from [MalwareBazaar](https://bazaar.abuse.ch/), mostly uploads of late 2026. They are every Office document in the MalwareBazaar archives we had; none was picked or removed after seeing a result.
- **Tools:** MaldocTrace (a development build of the 1.1.0 branch), olevba 0.60.2 and XLMMacroDeobfuscator 0.2.7, each with its defaults, one process per file, 120 s timeout. olevba ran with `--json`; XLMMacroDeobfuscator ran again with the password `VelvetSweatshop` when it reported an encrypted workbook.
- **ViperMonkey was not run.** It needs Python 2.7 or its Docker image, and neither was available on the machine used. The script runs it when `vmonkey` is installed; its column is missing here, not zero.
- **Machine:** Windows 11, 8 files in parallel. Times are wall-clock per process and include the start of the interpreter for the Python tools.

## What was measured

| Row | Meaning |
|---|---|
| Finished | The tool ended inside the timeout with a result it could report. |
| Extracted macro code | VBA code beyond the empty document modules, or Excel 4.0 formulas. |
| Flagged the file | MaldocTrace: verdict `suspicious` or `malicious`. olevba: at least one `AutoExec` and one `Suspicious` keyword. XLMMacroDeobfuscator gives no verdict. |
| Showed a command | The output contains a command line of a known launcher (PowerShell, cmd, mshta, wscript, rundll32, regsvr32, certutil and others). |
| Showed a URL | The output contains a URL whose host is not one of the namespaces and vendor hosts present in every Office file. |
| Time | Median and total wall-clock time. |

## Results

### All files (138)

| | MaldocTrace | olevba | XLMMacroDeobfuscator |
|---|---|---|---|
| Finished | 138 (100%) | 138 (100%) | 125 (91%) |
| Timed out | 0 | 0 | 0 |
| Failed | 0 | 0 | 13 |
| Extracted macro code | 28 (20%) | 28 (20%) | 0 (0%) |
| Flagged the file | 131 (95%) | 28 (20%) | no verdict |
| Showed a command | 29 (21%) | 2 (1%) | 0 (0%) |
| Showed a URL | 81 (59%) | 8 (6%) | 0 (0%) |
| Median time per file | 0.14 s | 0.81 s | 0.62 s |
| Total time | 49 s | 131 s | 112 s |

### Documents with VBA macros (28)

| | MaldocTrace | olevba | XLMMacroDeobfuscator |
|---|---|---|---|
| Finished | 28 (100%) | 28 (100%) | 19 (68%) |
| Timed out | 0 | 0 | 0 |
| Failed | 0 | 0 | 9 |
| Extracted macro code | 28 (100%) | 28 (100%) | 0 (0%) |
| Flagged the file | 28 (100%) | 28 (100%) | no verdict |
| Showed a command | 5 (18%) | 2 (7%) | 0 (0%) |
| Showed a URL | 8 (29%) | 8 (29%) | 0 (0%) |
| Median time per file | 0.15 s | 0.87 s | 0.56 s |
| Total time | 4 s | 43 s | 15 s |

### Documents with no macro (exploits, external links, embedded objects) (110)

| | MaldocTrace | olevba | XLMMacroDeobfuscator |
|---|---|---|---|
| Finished | 110 (100%) | 110 (100%) | 106 (96%) |
| Timed out | 0 | 0 | 0 |
| Failed | 0 | 0 | 4 |
| Extracted macro code | 0 (0%) | 0 (0%) | 0 (0%) |
| Flagged the file | 103 (94%) | 0 (0%) | no verdict |
| Showed a command | 24 (22%) | 0 (0%) | 0 (0%) |
| Showed a URL | 73 (66%) | 0 (0%) | 0 (0%) |
| Median time per file | 0.14 s | 0.78 s | 1.02 s |
| Total time | 45 s | 88 s | 97 s |

## Limits

- **The sample set does not suit two of the tools.** 110 of the 138 files have no macro at all: they are exploit documents (Equation Editor), documents with remote templates or OLE links, and documents with embedded objects. olevba and XLMMacroDeobfuscator read macros, so on those files they have nothing to report by design. The rows for all files say what an analyst gets from each tool on recent MalwareBazaar uploads; they do not say which tool reads macros better. For that, look at the 28 files with VBA only.
- **No workbook with Excel 4.0 macros is in the set**, so XLMMacroDeobfuscator was never given the kind of file it was written for. Its row measures nothing about its quality.
- **On the 28 VBA files the tools are close.** All were flagged by both MaldocTrace and olevba, and both showed a URL in the same number of files. MaldocTrace showed a command in 5 and olevba in 2; in one file olevba showed a command that MaldocTrace did not.
- **No ground truth.** Nobody labelled what the right command or URL of each sample is. "Showed a URL" counts a URL that is in the file, whether or not the malware uses it; it measures what a tool brings out, not how precise it is. A count of indicators per tool was left out for that reason: in MaldocTrace it was dominated by strings of embedded programs.
- **The verdicts are not detection rates.** Every file here is malware by its source, and there are no clean files, so false positives were not measured. MaldocTrace called 126 malicious, 5 suspicious, 6 clean and 1 unknown.
- **Chosen by an interested party.** The samples and the measurements were chosen by the MaldocTrace authors. The scripts and the list are here so that anyone can repeat or extend the run.

## Reproducing

```
python -m venv venv
venv/bin/pip install oletools XLMMacroDeobfuscator "setuptools<81"
venv/bin/python benchmark/run.py --samples DIR --work WORKDIR --out benchmark/results --maldoctrace ./maldoctrace
```

`DIR` holds the documents named by their SHA-256 (`benchmark/samples.txt` lists them; MalwareBazaar serves a sample by its hash to registered users). `WORKDIR` receives the raw output of every tool and must stay out of any repository: it contains indicators of live malware. Runs already in it are reused. The samples are live malware: handle them in an analysis machine.
