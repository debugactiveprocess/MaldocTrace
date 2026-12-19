#!/usr/bin/env python3
"""Compare the verdicts of two MaldocTrace binaries on a private corpus.

    python tools/compare_verdicts.py --old maldoctrace-1.0.1 --new ./maldoctrace DIR

Runs `analyze DIR --recursive --format jsonl` with each binary, one after the
other, and prints every file whose verdict changed, then the totals. Nothing
is written unless --keep is given. The exit code is 0 when no verdict went
down, 1 when one did or a file is missing from the new results, and 2 when a
run failed.

The corpus is live malware: it stays out of the repository and out of CI.
Files are printed by SHA-256; --names adds their path.
"""
import argparse
import collections
import json
import os
import subprocess
import sys
import tempfile

RANK = {"clean": 0, "unknown": 1, "suspicious": 2, "malicious": 3}


def analyze(binary, corpus, workers, extra, out):
    cmd = [binary, "analyze", corpus, "--recursive", "--format", "jsonl"]
    if workers:
        cmd += ["--workers", str(workers)]
    with open(out, "wb") as f:
        p = subprocess.run(cmd + extra, stdout=f, stderr=subprocess.PIPE)
    reports = {}
    with open(out, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                r = json.loads(line)
                reports[r["file"]["path"]] = r
    # Exit code 1 can be one unreadable file in the batch: only a run with
    # no report at all is a failure. The missing files are counted below.
    if not reports:
        sys.stderr.write(p.stderr.decode("utf-8", "replace"))
        print("no report from %s (exit code %d)" % (binary, p.returncode), file=sys.stderr)
        sys.exit(2)
    return reports


def describe(r):
    return "%s (%s, score %s)" % (r.get("verdict"), r.get("status"), r.get("risk_score", 0))


def main():
    ap = argparse.ArgumentParser(description="Compare the verdicts of two MaldocTrace binaries on a directory.")
    ap.add_argument("corpus", help="directory of samples, read recursively")
    ap.add_argument("--old", required=True, help="reference binary, such as the last release")
    ap.add_argument("--new", required=True, help="binary to check")
    ap.add_argument("--workers", type=int, default=0, help="files analysed at the same time (default: the tool's own)")
    ap.add_argument("--timeout", help="time limit per file, such as 60s")
    ap.add_argument("--names", action="store_true", help="print paths next to the hashes")
    ap.add_argument("--keep", metavar="DIR", help="keep old.jsonl and new.jsonl in DIR")
    args = ap.parse_args()
    if not os.path.isdir(args.corpus):
        ap.error("%s is not a directory" % args.corpus)
    extra = ["--timeout", args.timeout] if args.timeout else []

    with tempfile.TemporaryDirectory() as tmp:
        out = args.keep or tmp
        os.makedirs(out, exist_ok=True)
        old = analyze(args.old, args.corpus, args.workers, extra, os.path.join(out, "old.jsonl"))
        new = analyze(args.new, args.corpus, args.workers, extra, os.path.join(out, "new.jsonl"))

    up, down, fewer = 0, 0, 0
    moves = collections.Counter()
    for path in sorted(old):
        if path not in new:
            continue
        a, b = old[path], new[path]
        if len(b.get("commands") or []) < len(a.get("commands") or []):
            fewer += 1
        if a.get("verdict") == b.get("verdict"):
            continue
        lower = RANK.get(b.get("verdict"), -1) < RANK.get(a.get("verdict"), -1)
        down, up = down + lower, up + (not lower)
        moves[(a.get("verdict"), b.get("verdict"))] += 1
        line = "%-4s %s  %s -> %s" % ("DOWN" if lower else "up", a["file"]["sha256"], describe(a), describe(b))
        print(line + ("  " + path if args.names else ""))

    missing = sorted(set(old) - set(new))
    for path in missing:
        print("GONE %s" % old[path]["file"]["sha256"] + ("  " + path if args.names else ""))
    print("%d files: %d verdicts up, %d down, %d missing; %d files with fewer commands" % (len(old), up, down, len(missing), fewer))
    for (a, b), n in moves.most_common():
        print("  %s -> %s: %d" % (a, b, n))
    sys.exit(1 if down or missing else 0)


if __name__ == "__main__":
    main()
