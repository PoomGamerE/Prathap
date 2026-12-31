"""Errors that are safe to show to the user.

Every expected failure carries a stable ``code``. The web client owns the wording, so a
message can be translated and explained there; nothing internal leaks to the browser.
"""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    def __init__(self, code: str, status: int = 400, **params: Any):
        super().__init__(code)
        self.code = code
        self.status = status
        self.params = params

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "params": self.params}
