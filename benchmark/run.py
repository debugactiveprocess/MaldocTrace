#!/usr/bin/env python3
"""Benchmark MaldocTrace against olevba, XLMMacroDeobfuscator and ViperMonkey.

Every tool gets the same files, one process per file, with the same timeout.
From each tool's output the script takes what an analyst needs from a
malicious document: did the tool finish, did it flag the file, did it show a
command the document would run, did it show a URL, and
how long it took. See docs/benchmark.md for the method and its limits.

    python benchmark/run.py --samples DIR --work DIR [--tools ...] [--out DIR]

--samples holds the documents, each named by its SHA-256 (any extension).
--work receives the raw output of every run (it contains indicators of live
malware: keep it out of the repository). Runs already there are reused, so
an interrupted benchmark continues and one tool can be re-run alone by
deleting its directory. --out receives results.csv and summary.md, which
hold counts and hashes only.

The samples are live malware. The tools here only read them; run this in
an analysis machine all the same.
"""
import argparse
import concurrent.futures
import csv
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

URL = re.compile(r"""(?i)\b(?:https?|ftp)://[^\s"'<>\\^`{}|\[\]()]{4,}""")
# What launches the next stage. A tool "shows a command" when one of these
# appears in what it recovered.
COMMAND = re.compile(
    r"(?i)\b(?:powershell|pwsh|cmd(?:\.exe)?\s*/[ck]|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl|schtasks|wmic)\b"
)
# Hosts of XML namespaces, schemas and certificate services: part of every
# Office file, not indicators.
BENIGN = re.compile(
    r"(?i)^(?:[a-z0-9-]+\.)*(?:microsoft\.com|openxmlformats\.org|w3\.org|purl\.org|xmlsoap\.org|adobe\.com|"
    r"verisign\.com|digicert\.com|thawte\.com|globalsign\.com|usertrust\.com|comodoca\.com|sectigo\.com|"
    r"symcb\.com|symcd\.com|dublincore\.org|oasis-open\.org|live\.com|office\.com|msn\.com|windows\.net|"
    r"apple\.com|google\.com|mozilla\.org|example\.(?:com|org|net))$"
)


def hosts(text):
    """The hosts of the URLs in text, without the benign ones."""
    out = set()
    for u in URL.findall(text):
        host = u.split("://", 1)[1].split("/", 1)[0].split("@")[-1].split(":")[0].lower().strip(".,;")
        if "." in host and not BENIGN.match(host) and re.match(r"^[a-z0-9.-]+$", host):
            out.add(host)
    return out


def run(cmd, timeout, env=None):
    start = time.perf_counter()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        status = "ok" if p.returncode == 0 else "error"
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        status, out, err = "timeout", (e.stdout or b"").decode("utf-8", "replace"), ""
    except OSError as e:
        status, out, err = "error", "", str(e)
    return status, time.perf_counter() - start, out, err


# --- one adapter per tool: the command line, and how to read the output ---


def walk(report):
    yield report
    for c in report.get("children") or []:
        if c.get("report"):
            yield from walk(c["report"])


class MaldocTrace:
    name = "maldoctrace"

    def __init__(self, args):
        self.exe = args.maldoctrace

    def available(self):
        return shutil.which(self.exe) is not None

    def version(self):
        return run([self.exe, "version"], 30)[2].strip()

    def command(self, path, timeout):
        return [self.exe, "analyze", path, "--format", "json", "--timeout", "%ds" % timeout]

    def read(self, status, out):
        try:
            report = json.loads(out)
        except ValueError:
            return {"status": "error" if status == "ok" else status}
        commands, iocs, vba, xlm = [], [], False, False
        for r in walk(report):
            commands += [c.get("command_line") or "" for c in r.get("commands") or []]
            iocs += [i.get("value") or "" for i in r.get("indicators") or [] if i.get("type") == "url"]
            for m in r.get("modules") or []:
                # A module with code: the empty document modules of every
                # workbook (attribute lines only) do not count.
                if (m.get("type") or "").startswith("xlm "):
                    xlm = xlm or m.get("code_len", 0) > 0
                elif m.get("code_similarity"):
                    vba = True
        found = hosts("\n".join(iocs))
        found |= {v.lower() for v in iocs if re.match(r"^[a-z0-9.-]+\.[a-z0-9-]+$", v.lower()) and not BENIGN.match(v)}
        if report.get("status") == "timeout":
            status = "timeout"
        return {
            "status": status,
            "flagged": report.get("verdict") in ("malicious", "suspicious"),
            "verdict": report.get("verdict"),
            "vba": vba,
            "xlm": xlm,
            "command": any(COMMAND.search(c) for c in commands),
            "hosts": found,
        }


class Olevba:
    name = "olevba"

    def __init__(self, args):
        self.python = args.python

    def available(self):
        return run([self.python, "-c", "import oletools.olevba"], 60)[0] == "ok"

    def version(self):
        out = run([self.python, "-c", "import oletools.olevba as o; print(o.__version__)"], 60)[2]
        return "olevba " + out.strip().splitlines()[-1]

    def command(self, path, timeout):
        # Its fullest mode: decoded strings and deobfuscated expressions.
        return [self.python, "-m", "oletools.olevba", "-j", "--decode", "--deobf", path]

    def read(self, status, out):
        try:
            # Imported libraries may print a line before the JSON.
            data = json.loads(out[out.index("["):])
        except ValueError:
            return {"status": "error" if status == "ok" else status}
        vba, xlm, auto, susp, texts = False, False, 0, 0, []
        for item in data:
            if not isinstance(item, dict):
                continue
            for m in item.get("macros") or []:
                code = [l for l in (m.get("code") or "").splitlines() if l.strip() and not l.startswith("Attribute ")]
                if "xlm_macro" in (m.get("vba_filename") or ""):
                    # olevba lists the sheets of every workbook here; only
                    # a macro sheet or a formula is XLM code.
                    xlm = xlm or bool(re.search(r"(?i)macro sheet|\bFORMULA\b", "\n".join(code)))
                else:
                    vba = vba or len(code) > 2
            for a in item.get("analysis") or []:
                kind = a.get("type")
                auto += kind == "AutoExec"
                susp += kind == "Suspicious"
                # What olevba recovered: IOCs and decoded strings. The
                # macro source is not counted, only what the tool
                # pulled out of it.
                if kind in ("IOC", "Hex String", "Base64 String", "Dridex string", "VBA string", "VBA obfuscated Strings"):
                    texts.append("%s %s" % (a.get("keyword", ""), a.get("description", "")))
        text = "\n".join(texts)
        # olevba exits non-zero by design when it finds macros (its return
        # code is a result flag); a parsed JSON is a completed run.
        return {
            "status": "ok" if status != "timeout" else status,
            "flagged": auto > 0 and susp > 0,
            "verdict": "",
            "vba": vba,
            "xlm": xlm,
            "command": bool(COMMAND.search(text)),
            "hosts": hosts(text),
        }


class XLMDeobfuscator:
    name = "xlmdeobfuscator"

    def __init__(self, args):
        self.python = args.python

    def available(self):
        return run([self.python, "-c", "import XLMMacroDeobfuscator.deobfuscator"], 60)[0] == "ok"

    def version(self):
        code = "import importlib.metadata as m; print(m.version('XLMMacroDeobfuscator'))"
        return "XLMMacroDeobfuscator " + run([self.python, "-c", code], 60)[2].strip().splitlines()[-1]

    def command(self, path, timeout):
        return [self.python, "-m", "XLMMacroDeobfuscator.deobfuscator", "-f", path, "-n", "--no-indent",
                "--timeout", str(timeout)]

    def retry(self, cmd, out):
        """Workbooks encrypted with Excel's default password need it given."""
        if "Failed to decrypt" in out and "-p" not in cmd:
            return cmd + ["-p", "VelvetSweatshop"]
        return None

    def read(self, status, out):
        lines = [l for l in out.splitlines() if l.startswith("CELL:")]
        text = "\n".join(lines)
        failed = "Error" in out and not lines
        return {
            "status": "error" if failed and status == "ok" else status,
            "flagged": None,  # the tool gives no verdict
            "verdict": "",
            "vba": False,
            "xlm": bool(lines),
            "command": bool(re.search(r"(?i)\b(?:EXEC|CALL|REGISTER|FORMULA)\(", text) and COMMAND.search(text)),
            "hosts": hosts(text),
        }


class ViperMonkey:
    name = "vipermonkey"

    def __init__(self, args):
        self.exe = args.vmonkey

    def available(self):
        return bool(self.exe) and shutil.which(self.exe) is not None

    def version(self):
        return "ViperMonkey (%s)" % self.exe

    def command(self, path, timeout):
        return [self.exe, path]

    def read(self, status, out):
        actions = out.split("Recorded Actions:", 1)[1] if "Recorded Actions:" in out else ""
        return {
            "status": status,
            "flagged": None,
            "verdict": "",
            "vba": "VBA MACRO" in out or bool(actions),
            "xlm": False,
            "command": bool(COMMAND.search(actions)),
            "hosts": hosts(actions),
        }


TOOLS = {t.name: t for t in (MaldocTrace, Olevba, XLMDeobfuscator, ViperMonkey)}


def one(tool, sha, path, work, timeout):
    """Run a tool on a file, or read the run already in the work directory."""
    base = os.path.join(work, tool.name, sha)
    meta_path = base + ".json"
    if os.path.exists(meta_path):
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
        with open(base + ".out", encoding="utf-8") as f:
            out = f.read()
    else:
        # The tool's own timeout, where it has one, is below the hard one.
        cmd = tool.command(path, timeout)
        status, seconds, out, err = run(cmd, timeout + 30)
        again = tool.retry(cmd, out) if hasattr(tool, "retry") else None
        if again:
            status, more, out, err = run(again, timeout + 30)
            seconds += more
        meta = {"status": status, "seconds": round(seconds, 3)}
        with open(base + ".out", "w", encoding="utf-8") as f:
            f.write(out)
        with open(base + ".err", "w", encoding="utf-8") as f:
            f.write(err)
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(meta, f)
    row = tool.read(meta["status"], out)
    row["seconds"] = meta["seconds"]
    return row


def pct(n, total):
    return "%d (%.0f%%)" % (n, 100.0 * n / total) if total else "0"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--samples", required=True, help="directory of documents named by SHA-256")
    ap.add_argument("--work", required=True, help="directory for the raw tool output (outside the repository)")
    ap.add_argument("--out", default="benchmark/results", help="directory for results.csv and summary.md")
    ap.add_argument("--tools", default="maldoctrace,olevba,xlmdeobfuscator,vipermonkey")
    ap.add_argument("--timeout", type=int, default=120, help="seconds per file and tool")
    ap.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--maldoctrace", default="maldoctrace", help="MaldocTrace binary")
    ap.add_argument("--python", default=sys.executable, help="Python with oletools and XLMMacroDeobfuscator installed")
    ap.add_argument("--vmonkey", default="vmonkey", help="ViperMonkey command")
    args = ap.parse_args()

    samples = {}
    for name in sorted(os.listdir(args.samples)):
        sha = name.split(".")[0].lower()
        if re.fullmatch(r"[0-9a-f]{64}", sha) and os.path.isfile(os.path.join(args.samples, name)):
            samples.setdefault(sha, os.path.join(args.samples, name))
    if not samples:
        sys.exit("no file named by SHA-256 in " + args.samples)

    tools, skipped = [], []
    for name in args.tools.split(","):
        tool = TOOLS[name.strip()](args)
        (tools if tool.available() else skipped).append(tool)
    for t in tools:
        os.makedirs(os.path.join(args.work, t.name), exist_ok=True)

    rows = {}  # (tool, sha) -> row
    with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
        jobs = {pool.submit(one, t, sha, path, args.work, args.timeout): (t.name, sha)
                for t in tools for sha, path in samples.items()}
        for done, job in enumerate(concurrent.futures.as_completed(jobs), 1):
            rows[jobs[job]] = job.result()
            if done % 50 == 0:
                print("%d/%d runs" % (done, len(jobs)), file=sys.stderr)

    # A file's class is what any tool found in it: VBA code, XLM macros,
    # both, or none.
    classes = {}
    for sha in samples:
        kinds = [k for k in ("vba", "xlm") if any(rows[(t.name, sha)].get(k) for t in tools)]
        classes[sha] = "+".join(kinds) or "none"

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sha256", "class", "tool", "status", "seconds", "flagged", "verdict", "vba", "xlm", "command", "hosts"])
        for sha in samples:
            for t in tools:
                r = rows[(t.name, sha)]
                flagged = "" if r.get("flagged") is None else int(bool(r.get("flagged")))
                w.writerow([sha, classes[sha], t.name, r["status"], r["seconds"], flagged, r.get("verdict", ""),
                            int(bool(r.get("vba"))), int(bool(r.get("xlm"))), int(bool(r.get("command"))), len(r.get("hosts") or ())])

    def table(shas):
        n = len(shas)
        lines = ["| | " + " | ".join(t.name for t in tools) + " |", "|---|" + "---|" * len(tools)]

        def line(title, fn):
            lines.append("| %s | %s |" % (title, " | ".join(fn(t) for t in tools)))

        def count(t, pred):
            return sum(1 for sha in shas if pred(rows[(t.name, sha)]))

        def found(t, sha):
            return rows[(t.name, sha)].get("hosts") or set()

        line("Finished", lambda t: pct(count(t, lambda r: r["status"] == "ok"), n))
        line("Timed out", lambda t: str(count(t, lambda r: r["status"] == "timeout")))
        line("Failed", lambda t: str(count(t, lambda r: r["status"] == "error")))
        line("Extracted macro code", lambda t: pct(count(t, lambda r: r.get("vba") or r.get("xlm")), n))
        line("Flagged the file", lambda t: "no verdict" if all(rows[(t.name, s)].get("flagged") is None for s in shas)
             else pct(count(t, lambda r: r.get("flagged")), n))
        line("Showed a command", lambda t: pct(count(t, lambda r: r.get("command")), n))
        line("Showed a URL", lambda t: pct(count(t, lambda r: r.get("hosts")), n))
        line("Median time per file", lambda t: "%.2f s" % statistics.median(rows[(t.name, s)]["seconds"] for s in shas))
        line("Total time", lambda t: "%.0f s" % sum(rows[(t.name, s)]["seconds"] for s in shas))
        return "\n".join(lines)

    groups = [
        ("All files", list(samples)),
        ("Documents with VBA macros", [s for s in samples if "vba" in classes[s]]),
        ("Workbooks with Excel 4.0 (XLM) macros", [s for s in samples if "xlm" in classes[s]]),
        ("Documents with no macro (exploits, external links, embedded objects)", [s for s in samples if classes[s] == "none"]),
    ]
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("%d files, timeout %d s per file and tool.\n\n" % (len(samples), args.timeout))
        f.write("Versions: " + "; ".join(t.version() for t in tools) + ".\n")
        if skipped:
            f.write("Not run (not installed): " + ", ".join(t.name for t in skipped) + ".\n")
        for title, shas in groups:
            if shas:
                f.write("\n### %s (%d)\n\n%s\n" % (title, len(shas), table(shas)))
    with open(os.path.join(args.out, "samples.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(sha + "\n" for sha in samples))
    print(open(os.path.join(args.out, "summary.md"), encoding="utf-8").read())


if __name__ == "__main__":
    main()
