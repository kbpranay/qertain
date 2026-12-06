# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Hostname existence checks.

The system resolver is used first. Answers in 198.18.0.0/15 are treated as
inconclusive (some sandboxes synthesize them), and a resolver error falls
through to Google DNS-over-HTTPS, which is what the prototype used when local
DNS could not be trusted. NXDOMAIN is trusted. This is a lookup of the name
being scanned, not usage telemetry.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from enum import Enum

from qertain import __version__

SYNTHETIC = ipaddress.ip_network("198.18.0.0/15")
_DOH = "https://dns.google/resolve?name={name}&type={qtype}"


class DnsStatus(str, Enum):
    FOUND = "found"
    MISSING = "missing"
    UNKNOWN = "unknown"


def _synthetic(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in SYNTHETIC
    except ValueError:
        return False


def system_lookup(host: str) -> DnsStatus:
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        text = str(exc).lower()
        if exc.errno in {-2, -5} or "not known" in text or "no address" in text or "nodata" in text:
            return DnsStatus.MISSING
        return DnsStatus.UNKNOWN
    except OSError:
        return DnsStatus.UNKNOWN
    ips = [item[4][0] for item in infos if item[4]]
    if not ips:
        return DnsStatus.MISSING
    if all(_synthetic(ip) for ip in ips):
        return DnsStatus.UNKNOWN
    return DnsStatus.FOUND


def _doh_query(host: str, qtype: str, timeout: float) -> dict | None:
    url = _DOH.format(name=urllib.parse.quote(host), qtype=qtype)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"qertain/{__version__} (+https://qertain.com)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            payload = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    return payload if isinstance(payload, dict) else None


def doh_lookup(host: str, timeout: float = 15) -> DnsStatus:
    for qtype in ("A", "AAAA"):
        payload = _doh_query(host, qtype, timeout)
        if payload is None:
            return DnsStatus.UNKNOWN
        status = payload.get("Status")
        answers = payload.get("Answer") or []
        if status == 0 and any(item.get("type") in (1, 5, 28) for item in answers):
            return DnsStatus.FOUND
        if status == 3:
            return DnsStatus.MISSING
    return DnsStatus.MISSING


def lookup(host: str, mode: str = "auto", timeout: float = 15) -> DnsStatus:
    if mode == "system":
        return system_lookup(host)
    if mode == "doh":
        return doh_lookup(host, timeout=timeout)
    system = system_lookup(host)
    if system == DnsStatus.FOUND or system == DnsStatus.MISSING:
        return system
    doh = doh_lookup(host, timeout=timeout)
    return DnsStatus.UNKNOWN if doh == DnsStatus.UNKNOWN else doh
