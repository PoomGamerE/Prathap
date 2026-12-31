"""Background jobs the browser polls, so a slow timestamp server never blocks a request."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .errors import AppError

log = logging.getLogger(__name__)
KEEP_SECONDS = 600


@dataclass
class Job:
    id: str
    session: str
    state: str = "running"
    stage: str = "starting"
    code: str = ""
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    created: float = field(default_factory=time.time)
    finished: float | None = None
    task: asyncio.Task[None] | None = None

    def view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "state": self.state,
            "stage": self.stage,
            "code": self.code,
            "result": self.result,
            "error": self.error,
        }


class Jobs:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}

    def start(self, session: str, work: Callable[[Job], Awaitable[dict[str, Any]]]) -> Job:
        running = [j for j in self._jobs.values() if j.state == "running"]
        if len(running) >= 8:
            raise AppError("too_many_jobs", status=429)
        job = Job(secrets.token_urlsafe(18), session)
        self._jobs[job.id] = job
        job.task = asyncio.create_task(self._run(job, work))
        return job

    async def _run(self, job: Job, work: Callable[[Job], Awaitable[dict[str, Any]]]) -> None:
        try:
            job.result = await work(job)
            job.state = "done"
        except AppError as exc:
            job.state, job.error = "failed", exc.as_dict()
        except asyncio.CancelledError:
            job.state, job.error = "failed", {"code": "cancelled", "params": {}}
        except Exception:
            log.exception("job failed")
            job.state, job.error = "failed", {"code": "internal", "params": {}}
        finally:
            job.finished = time.time()

    def get(self, job_id: str, session: str) -> Job:
        job = self._jobs.get(job_id)
        if job is None or job.session != session:
            raise AppError("job_gone", status=404)
        return job

    def cancel(self, job: Job) -> None:
        if job.task and not job.task.done():
            job.task.cancel()

    def sweep(self) -> None:
        limit = time.time() - KEEP_SECONDS
        for job_id in [j.id for j in self._jobs.values() if j.finished and j.finished < limit]:
            del self._jobs[job_id]

    async def close(self) -> None:
        tasks = [j.task for j in self._jobs.values() if j.task and not j.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
