#!/usr/bin/env python3
# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Build a deterministic qertain MCPB (zip) for the GitHub release.

The archive does not include server.json, so filling fileSha256 does not
change the digest.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "qertain-0.2.0.mcpb"
STAMP = (2020, 1, 1, 0, 0, 0)

MANIFEST = """{
  "manifest_version": "0.4",
  "name": "qertain",
  "display_name": "Qertain",
  "version": "0.2.0",
  "description": "Passive public TLS scan for hybrid post-quantum key exchange.",
  "long_description": "Results are readiness evidence, not a certification. The server runs locally over stdio. It does not call the hosted scanner.",
  "author": {
    "name": "Qertain",
    "url": "https://qertain.com"
  },
  "repository": {
    "type": "git",
    "url": "https://github.com/kbpranay/qertain"
  },
  "homepage": "https://qertain.com",
  "license": "Apache-2.0",
  "server": {
    "type": "uv",
    "entry_point": "src/qertain/mcp_server.py",
    "mcp_config": {
      "command": "uv",
      "args": ["run", "--directory", "${__dirname}", "qertain-mcp"]
    }
  },
  "tools": [
    {"name": "scan_domain", "description": "Passive TLS scan of a domain's public product hosts."},
    {"name": "discover_hosts", "description": "Discover product hosts from crt.sh and common prefixes, then optionally scan them."}
  ],
  "compatibility": {
    "platforms": ["darwin", "linux", "win32"],
    "runtimes": {"python": ">=3.10"}
  },
  "keywords": ["tls", "pqc", "post-quantum"]
}
"""

BUNDLE_PYPROJECT = """[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "qertain"
version = "0.2.0"
description = "Passive public TLS scan for hybrid post-quantum key exchange."
readme = "README.md"
requires-python = ">=3.10"
license = "Apache-2.0"
authors = [{ name = "Qertain" }]
dependencies = ["mcp>=1.9,<2"]

[project.scripts]
qertain = "qertain.cli:main"
qertain-mcp = "qertain.mcp_server:main"

[tool.setuptools.packages.find]
where = ["src"]
"""

INCLUDE_PREFIXES = (
    "src/qertain/",
    "schema/",
    "LICENSE",
    "README.md",
)


def _members() -> list[tuple[str, bytes]]:
    files: list[tuple[str, bytes]] = [
        ("manifest.json", MANIFEST.encode()),
        ("pyproject.toml", BUNDLE_PYPROJECT.encode()),
        (".mcpbignore", b".venv/\n__pycache__/\n*.pyc\nserver/lib/\nserver/venv/\n"),
    ]
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel.startswith("src/qertain/__pycache__"):
            continue
        if not any(rel == prefix or rel.startswith(prefix) for prefix in INCLUDE_PREFIXES):
            continue
        files.append((rel, path.read_bytes()))
    files.sort(key=lambda item: item[0])
    return files


def build(destination: Path = OUT) -> str:
    destination.parent.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in _members():
            info = zipfile.ZipInfo(filename=name, date_time=STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    payload = buffer.getvalue()
    destination.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


if __name__ == "__main__":
    digest = build()
    print(digest)
    print(OUT)
