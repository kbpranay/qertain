# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""OpenSSL version checks. Hybrid ML-KEM groups need OpenSSL 3.5 or newer."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

_VERSION_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)")
_LIBRARY_RE = re.compile(r"\(Library:\s*([^)]+)\)")

MIN_VERSION = (3, 5, 0)


class OpenSSLError(Exception):
    """The local openssl binary cannot run this scan."""


def parse_openssl_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION_RE.search(text or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def supports_hybrid_groups(version: tuple[int, int, int] | None) -> bool:
    return version is not None and version >= MIN_VERSION


def library_version(text: str) -> str | None:
    match = _LIBRARY_RE.search(text or "")
    if match:
        return match.group(1).strip()
    parsed = parse_openssl_version(text)
    if parsed is None:
        return None
    return text.strip().splitlines()[0] if text.strip() else None


def describe_openssl(binary: str) -> dict[str, str | None]:
    try:
        proc = subprocess.run(
            [binary, "version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise OpenSSLError(f"could not run {binary}: {exc}") from exc
    text = (proc.stdout or "") + (proc.stderr or "")
    version = parse_openssl_version(text)
    if not supports_hybrid_groups(version):
        found = text.strip().splitlines()[0] if text.strip() else "unknown"
        raise OpenSSLError(
            f"{binary} reports {found}. Qertain needs OpenSSL 3.5 or newer so it can "
            "offer X25519MLKEM768. An older OpenSSL would make post-quantum hosts look "
            "classical-only. Install 3.5+ or set QERTAIN_OPENSSL. "
            "script/ensure_openssl.sh builds the pinned 3.5.9 sources."
        )
    return {
        "path": str(Path(binary).resolve()) if Path(binary).is_file() else binary,
        "version_string": text.strip().splitlines()[0],
        "library": library_version(text),
    }


def candidate_binaries(explicit: str | None = None) -> list[str]:
    found: list[str] = []
    if explicit:
        found.append(explicit)
    env = os.environ.get("QERTAIN_OPENSSL")
    if env:
        found.append(env)
    on_path = shutil.which("openssl")
    if on_path:
        found.append(on_path)
    home = Path.home() / ".local" / "qertain" / "openssl-3.5.9" / "bin" / "openssl"
    for path in (
        Path("/opt/openssl-3.5.9/bin/openssl"),
        home,
        Path("/usr/local/openssl-3.5/bin/openssl"),
    ):
        found.append(str(path))
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def resolve_openssl(explicit: str | None = None) -> dict[str, str | None]:
    errors: list[str] = []
    saw_any = False
    for binary in candidate_binaries(explicit):
        if not Path(binary).is_file() and shutil.which(binary) is None:
            continue
        saw_any = True
        try:
            return describe_openssl(binary)
        except OpenSSLError as exc:
            errors.append(str(exc))
    if not saw_any:
        raise OpenSSLError(
            "openssl was not found. Install OpenSSL 3.5+ or set QERTAIN_OPENSSL. "
            "script/ensure_openssl.sh builds the pinned 3.5.9 sources."
        )
    raise OpenSSLError(errors[-1] if errors else "openssl is too old for hybrid groups")
