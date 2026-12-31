"""Confine the process that touches untrusted files.

Limits come in two layers. Resource limits stop a hostile file from exhausting the host.
Landlock (Linux 5.13+) then removes access to everything the job does not need: the
database, stored keys and, for parse-only jobs, outgoing TCP connections. Landlock is
applied when the kernel offers it; the container settings remain the baseline.
"""

from __future__ import annotations

import ctypes
import os
import resource
import struct
import sys
import sysconfig
from collections.abc import Sequence
from pathlib import Path

_PR_SET_NO_NEW_PRIVS = 38
_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446  # same on every arch
_RULE_PATH_BENEATH = 1
_FS_EXECUTE = 1 << 0
_FS_READ = (1 << 2) | (1 << 3)  # read file, read directory
_FS_ALL = (1 << 13) - 1
_FS_FILE = (1 << 0) | (1 << 1) | (1 << 2)  # the rights that apply to a plain file
_NET_ALL = 0b11  # bind and connect over TCP


def limit_resources(memory_mb: int | None, cpu_seconds: int) -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
    if memory_mb is not None:
        resource.setrlimit(resource.RLIMIT_AS, (memory_mb << 20, memory_mb << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 30, 1 << 30))


def _readable_paths() -> list[Path]:
    paths = {
        Path("/usr"),
        Path("/lib"),
        Path("/lib64"),
        Path("/etc/ssl"),
        Path("/etc/ld.so.cache"),
        Path("/etc/resolv.conf"),
        Path("/etc/hosts"),
        Path("/etc/nsswitch.conf"),
        Path("/etc/localtime"),
        Path("/etc/host.conf"),
        Path("/dev/null"),
        Path("/dev/urandom"),
        Path(sys.prefix),
        Path(sys.base_prefix),
        Path(sysconfig.get_paths()["purelib"]),
        Path(__file__).resolve().parents[2],
    }
    return [p for p in paths if p.exists()]


def confine(work_dir: Path | None, *, network: bool, extra: Sequence[Path] = ()) -> bool:
    """Restrict this process for good. Returns False when Landlock is unavailable."""
    if sys.platform != "linux":
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(_SYS_CREATE_RULESET, None, 0, 1)
    if abi < 1:
        return False
    fs_rights = _FS_ALL | (1 << 13 if abi >= 2 else 0) | (1 << 14 if abi >= 3 else 0)
    net_rights = _NET_ALL if abi >= 4 and not network else 0
    attr = struct.pack("QQ", fs_rights, net_rights) if abi >= 4 else struct.pack("Q", fs_rights)
    ruleset = libc.syscall(_SYS_CREATE_RULESET, attr, len(attr), 0)
    if ruleset < 0:
        return False

    def allow(path: Path, rights: int) -> None:
        if not path.is_dir():
            rights &= _FS_FILE | (1 << 14)
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            rule = struct.pack("=Qi", rights & fs_rights, fd)
            if libc.syscall(_SYS_ADD_RULE, ruleset, _RULE_PATH_BENEATH, rule, 0) != 0:
                raise OSError(ctypes.get_errno(), "landlock rule")
        finally:
            os.close(fd)

    try:
        for path in _readable_paths():
            allow(path, _FS_READ)
        for path in extra:
            allow(path, _FS_READ | _FS_EXECUTE)
        if work_dir is not None:
            allow(work_dir, fs_rights)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False
        return libc.syscall(_SYS_RESTRICT_SELF, ruleset, 0) == 0
    except OSError:
        return False
    finally:
        os.close(ruleset)
