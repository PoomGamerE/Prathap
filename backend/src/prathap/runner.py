"""Start worker processes and speak their protocol."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from .errors import AppError

log = logging.getLogger(__name__)
LINE_LIMIT = 64 * 1024 * 1024
Handler = Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]]


class Runner:
    def __init__(self, *, concurrency: int, memory_mb: int, require_sandbox: bool = False):
        self._slots = asyncio.Semaphore(concurrency)
        self._memory_mb = memory_mb
        self._require_sandbox = require_sandbox

    async def run(
        self,
        op: str,
        *,
        work_dir: Path | None = None,
        on_event: Handler | None = None,
        timeout_s: float = 120,
        **request: Any,
    ) -> dict[str, Any]:
        async with self._slots:
            return await self._run(op, work_dir, on_event, timeout_s, request)

    async def _run(
        self,
        op: str,
        work_dir: Path | None,
        on_event: Handler | None,
        timeout_s: float,
        request: dict[str, Any],
    ) -> dict[str, Any]:
        payload = {
            "op": op,
            "work_dir": str(work_dir) if work_dir else None,
            "memory_mb": self._memory_mb,
            "require_sandbox": self._require_sandbox,
            **request,
        }
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-m",
            "prathap.worker",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            limit=LINE_LIMIT,
            # An empty environment: no secrets, no proxies, nothing inherited.
            env={"LANG": "C.UTF-8", "HOME": "/nonexistent", "PATH": "/usr/bin:/bin"},
        )
        assert process.stdin and process.stdout and process.stderr
        errors = asyncio.create_task(process.stderr.read())
        try:
            async with asyncio.timeout(timeout_s):
                await _write(process.stdin, payload)
                return await self._converse(process, on_event)
        except TimeoutError as exc:
            raise AppError("job_timeout") from exc
        finally:
            if process.returncode is None:
                process.kill()
            await process.wait()
            noise = (await errors).decode(errors="replace").strip()
            if noise:
                log.warning("worker %s: %s", op, noise[-4000:])

    async def _converse(
        self, process: asyncio.subprocess.Process, on_event: Handler | None
    ) -> dict[str, Any]:
        assert process.stdin and process.stdout
        while line := await process.stdout.readline():
            message = json.loads(line)
            event = message.pop("event")
            if event == "result":
                return message["value"]
            if event == "error":
                raise AppError(message["code"], **message.get("params", {}))
            reply = await on_event({"event": event, **message}) if on_event else None
            if reply is not None:
                await _write(process.stdin, reply)
        # Killed by a resource limit, or crashed on a hostile file.
        raise AppError("file_too_demanding")


async def _write(stream: asyncio.StreamWriter, message: dict[str, Any]) -> None:
    stream.write(json.dumps(message).encode() + b"\n")
    await stream.drain()
