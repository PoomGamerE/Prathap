"""PDF/A conformance checked by veraPDF, the reference validator."""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path
from typing import Any

from ..errors import AppError

log = logging.getLogger(__name__)

FLAVOURS = {"1a", "1b", "2a", "2b", "2u", "3a", "3b", "3u", "4", "4e", "4f"}


def check(request: dict[str, Any]) -> dict[str, Any]:
    flavour = request["flavour"]
    if flavour not in FLAVOURS:
        raise AppError("pdfa_flavour")
    java = Path(request["java"]) / "bin" / "java"
    try:
        done = subprocess.run(
            [
                java,
                "-Xmx512m",
                "-XX:+UseSerialGC",
                "-XX:TieredStopAtLevel=1",
                "-XX:-UsePerfData",
                f"-Duser.home={request['work_dir']}",
                f"-Djava.io.tmpdir={request['work_dir']}",
                "-Djava.awt.headless=true",
                "-cp",
                f"{request['verapdf']}/*",
                "org.verapdf.apps.GreenfieldCliWrapper",
                "--format",
                "json",
                "--maxfailuresdisplayed",
                "1",
                "-f",
                flavour,
                request["input"],
            ],
            capture_output=True,
            timeout=100,
            check=False,
            cwd=request["work_dir"],
            env={"LANG": "C.UTF-8"},
        )
        if done.stderr:
            log.warning("veraPDF: %s", done.stderr.decode(errors="replace")[-2000:])
        report = json.loads(done.stdout)
        job = report["report"]["jobs"][0]
        result = job["validationResult"]
        result = result[0] if isinstance(result, list) else result
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, IndexError) as exc:
        log.warning("veraPDF gave no usable report", exc_info=True)
        raise AppError("pdfa_check_failed") from exc
    findings = [
        {
            "rule": f"{rule['specification']} {rule['clause']}-{rule['testNumber']}",
            "message": rule["description"],
            "count": rule.get("failedChecks", 1),
        }
        for rule in result["details"].get("ruleSummaries", [])
    ]
    return {"flavour": flavour, "conforms": bool(result["compliant"]), "findings": findings[:40]}
