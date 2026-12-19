"""Map a MaldocTrace JSON report to Assemblyline terms: sections with their
tags and heuristics. No Assemblyline import, so it is tested on its own."""
import re


# MaldocTrace indicator type -> Assemblyline tag type.
TAGS = {
    "url": "network.static.uri",
    "domain": "network.static.domain",
    "ipv4": "network.static.ip",
    "user_agent": "network.user_agent",
}

HEUR_MALICIOUS, HEUR_SUSPICIOUS, HEUR_COMMAND, HEUR_PAYLOAD = 1, 2, 3, 4


def safe_name(name):
    """The file name with no directory and no special character."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return "input_" + (re.sub(r"[^\w. -]", "_", base)[-100:].strip(" .") or "file")


def walk(report, path=""):
    """Yield (name, report) for the report and every file found inside it."""
    name = (report.get("file") or {}).get("name", "")
    here = path + " > " + name if path else name
    yield here, report
    for child in report.get("children") or []:
        if child.get("report"):
            yield from walk(child["report"], here)


def sections(report):
    """Return a list of plain sections:
    {"title", "lines", "heuristic", "attack", "tags": [(type, value)]}."""
    out = []
    verdict = report.get("verdict") or "unknown"
    head = {
        "title": "MaldocTrace verdict: %s (risk %s/100)" % (verdict.upper(), report.get("risk_score", 0)),
        "lines": list(report.get("verdict_reasons") or []),
        "heuristic": {"malicious": HEUR_MALICIOUS, "suspicious": HEUR_SUSPICIOUS}.get(verdict),
        "attack": [],
        "tags": [],
    }
    head["lines"].append("format %s, analysis %s, MaldocTrace %s" % (report.get("format"), report.get("status"), report.get("tool_version")))
    sim = report.get("code_similarity")
    if sim:
        head["lines"].append("code similarity %s (simhash %s)" % (sim.get("hash"), sim.get("simhash")))
    out.append(head)

    commands = {"title": "Recovered commands (not executed)", "lines": [], "heuristic": HEUR_COMMAND, "attack": [], "tags": []}
    findings = {"title": "Static findings", "lines": [], "heuristic": None, "attack": [], "tags": []}
    payloads = {"title": "Decoded payloads", "lines": [], "heuristic": HEUR_PAYLOAD, "attack": [], "tags": []}
    iocs = {"title": "Indicators", "lines": [], "heuristic": None, "attack": [], "tags": []}
    seen = set()
    for name, r in walk(report):
        for c in r.get("commands") or []:
            line = c.get("command_line") or ""
            commands["lines"].append("[%s] %s: %s" % (name, c.get("kind"), line))
            commands["tags"].append(("dynamic.process.command_line", line[:1000]))
            commands["attack"] += c.get("attack") or []
        for f in r.get("static_findings") or []:
            findings["lines"].append("[%s] %s (%s): %s" % (name, f.get("kind"), f.get("severity"), f.get("detail") or f.get("target") or ""))
            head["attack"] += f.get("attack") or []
        for p in r.get("decoded_payloads") or []:
            payloads["lines"].append("[%s] %s, %s, %s bytes, sha256 %s" % (
                name, p.get("kind"), p.get("language") or p.get("file_type") or p.get("category"), p.get("size"), p.get("sha256") or "-"))
        for i in r.get("indicators") or []:
            tag = TAGS.get(i.get("type"))
            value = i.get("value")
            if not tag or not value or (tag, value) in seen:
                continue
            seen.add((tag, value))
            iocs["lines"].append("%s: %s" % (i.get("type"), value))
            iocs["tags"].append((tag, value))
    for s in (commands, findings, payloads, iocs):
        if s["lines"]:
            s["attack"] = sorted(set(s["attack"]))
            out.append(s)
    head["attack"] = sorted(set(head["attack"]))
    return out
