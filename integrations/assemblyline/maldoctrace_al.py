"""Assemblyline 4 service for MaldocTrace.

Runs the maldoctrace binary (installed with the Python package) on the file,
turns the JSON report into result sections, tags and heuristics, and adds the
recovered payloads and dropped files as extracted files, so the other
services analyse them too. Nothing is executed and nothing is fetched.
"""
import json
import os
import shutil

import maldoctrace
from assemblyline_v4_service.common.base import ServiceBase
from assemblyline_v4_service.common.request import ServiceRequest
from assemblyline_v4_service.common.result import BODY_FORMAT, Heuristic, Result, ResultSection

import maldoctrace_map as mm


class MaldocTrace(ServiceBase):
    def __init__(self, config=None):
        super().__init__(config)

    def get_tool_version(self):
        return maldoctrace.__version__

    def execute(self, request: ServiceRequest) -> None:
        result = Result()
        request.result = result
        timeout = int(self.config.get("analysis_timeout", 120))
        passwords = [p for p in (request.get_param("passwords") or "").split(",") if p]
        dump = os.path.join(self.working_directory, "payloads")
        extra = ["--dump-payloads", dump] if request.get_param("extract_payloads") else []
        try:
            # Assemblyline holds the file under its hash; a script is recognised
            # by its extension too, so it is analysed under its own name.
            path = os.path.join(self.working_directory, mm.safe_name(request.file_name))
            shutil.copyfile(request.file_path, path)
            report = maldoctrace.analyze(path, timeout="%ds" % timeout, passwords=passwords, extra_args=extra)
        except Exception as e:
            self.log.warning("maldoctrace failed on %s: %s", request.sha256, e)
            result.add_section(ResultSection("MaldocTrace could not analyse the file", body=str(e)))
            return

        for s in mm.sections(report):
            section = ResultSection(s["title"], body="\n".join(s["lines"]), body_format=BODY_FORMAT.TEXT)
            if s["heuristic"]:
                heur = Heuristic(s["heuristic"])
                for technique in s["attack"]:
                    try:
                        heur.add_attack_id(technique)
                    except Exception:  # an ID this Assemblyline does not know
                        pass
                section.set_heuristic(heur)
            for tag, value in s["tags"]:
                section.add_tag(tag, value)
            result.add_section(section)

        report_path = os.path.join(self.working_directory, "maldoctrace_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f)
        request.add_supplementary(report_path, "maldoctrace_report.json", "Full MaldocTrace JSON report")

        # Recovered files: <dump>/<sha256 of the input>/manifest.json lists them.
        added = 0
        limit = int(self.config.get("max_extracted", 50))
        for root, _, files in os.walk(dump):
            if "manifest.json" not in files:
                continue
            with open(os.path.join(root, "manifest.json"), encoding="utf-8") as f:
                manifest = json.load(f)
            for entry in manifest.get("files") or []:
                path = os.path.join(root, entry.get("file", ""))
                if added >= limit or not os.path.isfile(path) or os.path.getsize(path) == 0:
                    continue
                description = "%s recovered by MaldocTrace (%s)" % (entry.get("kind") or "file", entry.get("file_type") or entry.get("id") or "")
                if request.add_extracted(path, entry.get("file"), description):
                    added += 1
