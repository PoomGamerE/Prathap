"""Settings read from the environment once, at start-up."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError as exc:
        raise SystemExit(f"{name} must be a whole number") from exc
    if not low <= value <= high:
        raise SystemExit(f"{name} must be between {low} and {high}")
    return value


def _secret(name: str) -> str:
    """Read NAME, or the file named by NAME_FILE (Docker secrets)."""
    path = os.environ.get(f"{name}_FILE", "").strip()
    if path:
        return Path(path).read_text().strip()
    return os.environ.get(name, "").strip()


def _java_home() -> str:
    configured = os.environ.get("PRATHAP_JAVA_HOME", "").strip()
    if configured:
        return configured
    found = shutil.which("java")
    return str(Path(found).resolve().parents[1]) if found else ""


@dataclass(frozen=True)
class Config:
    data_dir: Path = Path("/data")
    work_dir: Path = Path("/work")
    static_dir: Path | None = None
    helper_dir: Path | None = None
    max_upload_mb: int = 50
    retention_minutes: int = 30
    concurrency: int = 2
    worker_memory_mb: int = 1536
    require_sandbox: bool = False
    secure_cookies: bool = True
    setup_token: str = ""
    allowed_hosts: tuple[str, ...] = field(default=())
    java_home: str = ""
    verapdf_dir: str = ""

    @property
    def can_check_pdfa(self) -> bool:
        return bool(self.java_home and self.verapdf_dir and Path(self.verapdf_dir).is_dir())

    @staticmethod
    def from_env() -> Config:
        env = os.environ.get

        def folder(name: str) -> Path | None:
            value = env(name, "").strip()
            return Path(value) if value else None

        return Config(
            data_dir=folder("PRATHAP_DATA_DIR") or Path("/data"),
            work_dir=folder("PRATHAP_WORK_DIR") or Path("/work"),
            static_dir=folder("PRATHAP_STATIC_DIR"),
            helper_dir=folder("PRATHAP_HELPER_DIR"),
            max_upload_mb=_int("PRATHAP_MAX_UPLOAD_MB", 50, 1, 500),
            retention_minutes=_int("PRATHAP_RETENTION_MINUTES", 30, 5, 1440),
            concurrency=_int("PRATHAP_CONCURRENCY", 2, 1, 16),
            worker_memory_mb=_int("PRATHAP_WORKER_MEMORY_MB", 1536, 512, 16384),
            require_sandbox=env("PRATHAP_REQUIRE_SANDBOX", "").lower() in ("1", "true", "yes"),
            secure_cookies=env("PRATHAP_INSECURE_COOKIES", "").lower() not in ("1", "true", "yes"),
            setup_token=_secret("PRATHAP_SETUP_TOKEN"),
            allowed_hosts=tuple(
                h.strip() for h in env("PRATHAP_ALLOW_PRIVATE_HOSTS", "").split(",") if h.strip()
            ),
            java_home=_java_home(),
            verapdf_dir=env("PRATHAP_VERAPDF_DIR", "").strip(),
        )
