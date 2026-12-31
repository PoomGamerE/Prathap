"""Entry point of the worker process: one request, one confined job, one result."""

from __future__ import annotations

import asyncio
import base64
import logging
import sys
from pathlib import Path
from typing import Any

from ..errors import AppError
from .channel import Channel
from .sandbox import confine, limit_resources

log = logging.getLogger("prathap.worker")

#: Jobs that need outgoing HTTP. Everything else runs without TCP access.
ONLINE = {"sign", "timestamp", "probe_tsa"}


def _run(op: str, request: dict[str, Any], channel: Channel) -> dict[str, Any]:
    # Imports live here so a parse-only job never loads signing code.
    match op:
        case "inspect":
            from .inspect import inspect

            return inspect(request["input"], request.get("password"))
        case "lock" | "repair" | "to_pdfa":
            from . import prepare

            source, target = request["input"], request.get("output", "")
            password = request.get("password")
            if op == "lock":
                return prepare.lock(source, target, password, request["options"])
            if op == "repair":
                return prepare.repair(source, target, password)
            return prepare.to_pdfa(source, target, request["flavour"])
        case "check_pdfa":
            from .vera import check

            return check(request)
        case "compare":
            from .compare import compare_pages, is_exact_prefix

            result = compare_pages(
                request["original"],
                request["input"],
                request.get("original_password"),
                request.get("password"),
            )
            result["bytes_kept"] = is_exact_prefix(request["original"], request["input"])
            return result
        case "sign":
            from .sign import sign

            return asyncio.run(sign(request, channel))
        case "timestamp":
            from .sign import timestamp

            return asyncio.run(timestamp(request, channel))
        case "probe_tsa":
            from .sign import probe_tsa

            return asyncio.run(probe_tsa(request))
        case "verify":
            from .verify import verify

            return asyncio.run(verify(request))
        case "read_art":
            from ..appearance.assets import read_art, to_json

            drawing, dropped = read_art(
                request["kind"], base64.b64decode(request["data"]), request.get("font", "")
            )
            return {"art": to_json(drawing), "dropped": dropped}
        case "read_p12":
            from .. import certs

            key, leaf, others = certs.read_pkcs12(
                base64.b64decode(request["data"]), request["password"]
            )
            chain = certs.order_chain(leaf, others)
            return {
                "pkcs8": base64.b64encode(key).decode(),
                "chain": [base64.b64encode(certs.der(c)).decode() for c in chain],
            }
    raise AppError("unknown_operation", status=500)


def main() -> int:
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    channel = Channel()
    request = channel.request()
    op = request["op"]
    is_java = op == "check_pdfa"
    # A JVM reserves far more address space than it uses; its heap is capped separately.
    limit_resources(None if is_java else request.get("memory_mb", 1536), 120)
    work = Path(request["work_dir"]) if request.get("work_dir") else None
    # /lib holds the program loader; distribution JDKs keep their settings in /etc.
    java_paths = (
        request.get("java"),
        request.get("verapdf"),
        "/proc",
        "/lib",
        "/lib64",
        "/usr/lib",
        *map(str, Path("/etc").glob("java*")),
    )
    extra = [Path(p) for p in java_paths if p and Path(p).exists()] if is_java else []
    confined = confine(work, network=op in ONLINE, extra=extra)
    if not confined and request.get("require_sandbox"):
        channel.send("error", code="sandbox_unavailable", params={})
        return 1
    try:
        channel.send("result", value=_run(op, request, channel), confined=confined)
    except AppError as exc:
        channel.send("error", **exc.as_dict())
    except MemoryError:
        channel.send("error", code="file_too_demanding", params={})
    except Exception:
        # The traceback goes to the server log; the browser only learns that it failed.
        log.exception("worker job %s failed", op)
        channel.send("error", code="internal", params={})
    return 0


if __name__ == "__main__":
    sys.exit(main())
