#!/usr/bin/env python3
# encoding: utf-8
"""Cortex analyzer for MaldocTrace.

Takes a file observable and returns the MaldocTrace verdict, the recovered
commands, payloads and indicators. The file is analysed statically, by the
maldoctrace binary installed with the Python package or by a running
"maldoctrace serve"; it is never executed and nothing is fetched.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from cortexutils.analyzer import Analyzer

import maldoctrace_report as mr


class MaldocTraceAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        self.service_url = (self.get_param("config.service_url", "") or "").rstrip("/")
        self.service_token = self.get_param("config.service_token", "") or ""
        self.timeout = int(self.get_param("config.timeout", 120) or 120)
        self.passwords = [p for p in (self.get_param("config.passwords", []) or []) if p]
        self.max_artifacts = int(self.get_param("config.max_artifacts", 100) or 100)
        self.full_report = {}

    def analyze_file(self, path, name):
        if self.service_url:
            return self.analyze_remote(path, name)
        import maldoctrace  # the wheel carries the binary

        # The job holds the file under a random name; a script is recognised by
        # its extension too, so it is analysed under its own name.
        with open(path, "rb") as f:
            return maldoctrace.analyze_bytes(f.read(), name=mr.safe_name(name), timeout="%ds" % self.timeout,
                                             passwords=self.passwords)

    def analyze_remote(self, path, name):
        if not self.service_url.lower().startswith(("http://", "https://")):
            self.error("service_url must start with http:// or https://")
        query = [("name", mr.safe_name(name)), ("timeout", "%ds" % self.timeout)]
        query += [("password", p) for p in self.passwords]
        url = self.service_url + "/analyze?" + urllib.parse.urlencode(query)
        with open(path, "rb") as f:
            data = f.read()
        req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": "application/octet-stream"})
        if self.service_token:
            req.add_header("Authorization", "Bearer " + self.service_token)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout + 60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            self.error("MaldocTrace service answered %d: %s" % (e.code, e.read(500).decode("utf-8", "replace")))
        except (urllib.error.URLError, OSError) as e:
            self.error("cannot reach the MaldocTrace service: %s" % e)

    # cortexutils passes the stored (condensed) report to summary() and
    # artifacts(); both read the whole report kept by run().
    def summary(self, raw):
        return {"taxonomies": [self.build_taxonomy(level, "MaldocTrace", predicate, value)
                               for level, predicate, value in mr.taxonomies(self.full_report)]}

    def artifacts(self, raw):
        return [self.build_artifact(data_type, value, tags=["maldoctrace"])
                for data_type, value in mr.indicators(self.full_report, self.max_artifacts)]

    def run(self):
        if self.data_type != "file":
            self.error("Wrong data type. Expected file")
        path = self.get_param("file", None, "File is missing")
        name = self.get_param("filename", os.path.basename(path))
        try:
            self.full_report = self.analyze_file(path, name)
        except Exception as e:  # the binary is missing or failed
            self.error("MaldocTrace failed: %s" % e)
        self.report(mr.condensed(self.full_report))


if __name__ == "__main__":
    MaldocTraceAnalyzer().run()
