"""Line-delimited JSON between the web process and a worker process.

Requests, including passphrases and keys, arrive on stdin so they never show up in the
process list or the environment. Replies go to stdout; anything a library prints goes to
stderr, which the web process logs without passing it on.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any, TextIO


class Channel:
    def __init__(self) -> None:
        self._out: TextIO = os.fdopen(os.dup(1), "w", encoding="utf-8")
        os.dup2(2, 1)  # stray prints must not corrupt the protocol

    def request(self) -> dict[str, Any]:
        return json.loads(sys.stdin.readline())

    def send(self, event: str, **data: Any) -> None:
        self._out.write(json.dumps({"event": event, **data}) + "\n")
        self._out.flush()

    def stage(self, name: str) -> None:
        self.send("stage", stage=name)

    async def ask(self, event: str, **data: Any) -> dict[str, Any]:
        """Send an event and wait for the web process to answer with one line."""
        self.send(event, **data)
        line = await asyncio.to_thread(sys.stdin.readline)
        return json.loads(line) if line else {"error": "channel_closed"}
