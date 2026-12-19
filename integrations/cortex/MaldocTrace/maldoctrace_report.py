"""Turn a MaldocTrace JSON report into what Cortex shows: a short report,
taxonomies and observables. No Cortex import, so it is tested on its own."""
import re

LEVELS = {"malicious": "malicious", "suspicious": "suspicious", "clean": "safe"}

# MaldocTrace indicator type -> TheHive observable data type.
DATA_TYPES = {
    "url": "url",
    "domain": "domain",
    "ipv4": "ip",
    "sha256": "hash",
    "registry": "registry",
    "user_agent": "user-agent",
    "path": "filename",
}


def safe_name(name):
    """The file name with no directory and no special character."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return re.sub(r"[^\w. -]", "_", base)[-100:].strip(" .") or "file"


def walk(report):
    """Yield the report and the report of every file found inside it."""
    yield report
    for child in report.get("children") or []:
        if child.get("report"):
            yield from walk(child["report"])


def techniques(report):
    seen = []
    for r in walk(report):
        for item in (r.get("commands") or []) + (r.get("static_findings") or []):
            for t in item.get("attack") or []:
                if t not in seen:
                    seen.append(t)
    return seen


def indicators(report, limit=100):
    """Deduplicated (data_type, value) pairs of the whole tree."""
    out, seen = [], set()
    for r in walk(report):
        for ioc in r.get("indicators") or []:
            data_type = DATA_TYPES.get(ioc.get("type"))
            value = ioc.get("value")
            if not data_type or not value or (data_type, value) in seen:
                continue
            seen.add((data_type, value))
            out.append((data_type, value))
            if len(out) >= limit:
                return out
    return out


def condensed(report):
    """The part of the report worth reading in a case: what was decided and
    why, what would run, what was recovered."""
    commands, findings, payloads, files = [], [], [], []
    for r in walk(report):
        name = (r.get("file") or {}).get("name", "")
        for c in r.get("commands") or []:
            commands.append({"file": name, "kind": c.get("kind"), "command_line": c.get("command_line"),
                             "attack": c.get("attack") or []})
        for f in r.get("static_findings") or []:
            findings.append({"file": name, "kind": f.get("kind"), "severity": f.get("severity"),
                             "target": f.get("target"), "detail": f.get("detail"), "attack": f.get("attack") or []})
        for p in r.get("decoded_payloads") or []:
            payloads.append({"file": name, "kind": p.get("kind"), "language": p.get("language"),
                             "file_type": p.get("file_type"), "sha256": p.get("sha256"), "size": p.get("size")})
        if r is not report:
            files.append({"name": name, "format": r.get("format"), "verdict": r.get("verdict"),
                          "sha256": (r.get("file") or {}).get("sha256")})
    return {
        "verdict": report.get("verdict"),
        "risk_score": report.get("risk_score"),
        "verdict_reasons": report.get("verdict_reasons") or [],
        "format": report.get("format"),
        "status": report.get("status"),
        "tool_version": report.get("tool_version"),
        "schema_version": report.get("schema_version"),
        "file": report.get("file"),
        "code_similarity": report.get("code_similarity"),
        "attack": techniques(report),
        "commands": commands,
        "static_findings": findings,
        "decoded_payloads": payloads,
        "inner_files": files,
        "indicators": [{"type": t, "value": v} for t, v in indicators(report, 1000)],
        "chain": report.get("chain"),
    }


def taxonomies(report):
    """(level, predicate, value) triples for the short report."""
    verdict = report.get("verdict") or "unknown"
    level = LEVELS.get(verdict, "info")
    out = [(level, "Verdict", "%s (%s/100)" % (verdict, report.get("risk_score", 0)))]
    n = sum(len(r.get("commands") or []) for r in walk(report))
    if n:
        out.append((level, "Commands", str(n)))
    n = len(indicators(report, 100000))
    if n:
        out.append(("info", "Indicators", str(n)))
    return out
