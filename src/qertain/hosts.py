# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Apex names, product prefixes, and the hostnames a scan will open."""

from __future__ import annotations

import re
from dataclasses import dataclass

# www is the public homepage. The rest follow prefixes.py, in that order.
DEFAULT_PREFIXES = (
    "www",
    "app",
    "api",
    "login",
    "auth",
    "portal",
    "my",
    "sso",
    "platform",
    "console",
    "id",
)

# Single-label product names taken from certificate transparency, as in surface.py.
CT_KEYS = re.compile(
    r"^(app|api|login|auth|sso|portal|my|secure|console|dashboard|gateway|id|"
    r"account|accounts|platform|online|ebanking|connect|cloud)[0-9-]*\.$"
)
SKIP_NONPROD = re.compile(
    r"(sandbox|sanbox|staging|stage|stg|dev|test|tst|qa|uat|demo|preprod|internal|health\.)"
)


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    apex: str
    role: str  # homepage, product, extra
    origin: str  # apex, prefix, ct, extra


def normalize_hostname(value: str) -> str:
    raw = value.strip().lower()
    raw = re.sub(r"^[a-z][a-z0-9+.-]*://", "", raw)
    raw = raw.split("/")[0].split("?")[0].split("#")[0]
    if "@" in raw:
        raw = raw.split("@", 1)[1]
    if raw.startswith("["):
        raise ValueError(f"IPv6 literals are not supported: {value}")
    if raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    raw = raw.strip(".")
    if not raw or any(char.isspace() for char in raw):
        raise ValueError(f"invalid hostname: {value}")
    try:
        raw = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid hostname: {value}") from exc
    if ".." in raw or not re.fullmatch(r"[a-z0-9.-]{1,253}", raw):
        raise ValueError(f"invalid hostname: {value}")
    return raw


def normalize_prefix(value: str) -> str:
    label = value.strip().lower().strip(".")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label):
        raise ValueError(f"invalid prefix: {value}")
    return label


def parse_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [part for part in re.split(r"[\s,]+", value.strip()) if part]


def parse_ports(value: str) -> list[int]:
    ports: list[int] = []
    for part in parse_list(value):
        try:
            port = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid port: {part}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"invalid port: {part}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("at least one port is required")
    return ports


def is_ct_product_name(name: str, apex: str) -> bool:
    if name == apex or not name.endswith("." + apex):
        return False
    left = name[: -(len(apex) + 1)]
    return bool(CT_KEYS.match(left + "."))


def role_for_prefix(prefix: str) -> str:
    return "homepage" if prefix == "www" else "product"
