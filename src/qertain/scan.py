# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Scan hosts in parallel. Each host repeats the prototype's handshakes."""

from __future__ import annotations

import concurrent.futures
import hashlib
from datetime import datetime, timezone

from qertain.classify import CLASSICAL_GROUPS, HYBRID_GROUPS, annotate
from qertain.hosts import Target
from qertain.parse import handshake_error, parse_handshake

RAW_LIMIT = 200_000


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _record(probe_name: str, groups: str | None, extra: list[str] | None, raw: str) -> dict:
    parsed = parse_handshake(raw)
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    stored = raw
    truncated = False
    if len(stored) > RAW_LIMIT:
        stored = stored[:RAW_LIMIT]
        truncated = True
    error = None
    if not parsed["ok"]:
        error = handshake_error(raw)
    return {
        "probe": probe_name,
        "groups_offered": groups,
        "extra": list(extra or []),
        "ok": bool(parsed["ok"]),
        "protocol": parsed["protocol"],
        "cipher": parsed["cipher"],
        "group": parsed["group"],
        "peer_signature": parsed["peer_sig"],
        "error": error,
        "raw_sha256": digest,
        "raw_truncated": truncated,
        "raw": stored,
    }


def scan_target(target: Target, probe, *, clock=None) -> dict:
    scanned_at = clock() if clock else _now()
    base = {
        "domain": target.host,
        "host": target.host,
        "apex": target.apex,
        "port": target.port,
        "role": target.role,
        "origin": target.origin,
        "scanned_at": scanned_at,
        "handshakes": [],
    }
    try:
        default_raw = probe.handshake(target.host, target.port)
    except Exception as exc:  # a probe bug should not take down the scan
        return annotate(
            {
                **base,
                "reachable": False,
                "error": f"{type(exc).__name__}: {exc}"[:120],
            }
        )
    default = _record("default", None, None, default_raw)
    base["handshakes"].append(default)
    if not default["ok"]:
        return annotate({**base, "reachable": False, "error": default["error"] or "handshake failed"})

    supported: list[str] = []
    for group in HYBRID_GROUPS:
        try:
            raw = probe.handshake(target.host, target.port, groups=group)
        except Exception as exc:
            base["handshakes"].append(
                {
                    "probe": "hybrid",
                    "groups_offered": group,
                    "extra": [],
                    "ok": False,
                    "protocol": "",
                    "cipher": "",
                    "group": "",
                    "peer_signature": "",
                    "error": f"{type(exc).__name__}: {exc}"[:120],
                    "raw_sha256": "",
                    "raw_truncated": False,
                    "raw": "",
                }
            )
            continue
        record = _record("hybrid", group, None, raw)
        base["handshakes"].append(record)
        if record["ok"] and group.lower() in str(record["group"]).lower():
            supported.append(group)

    try:
        classical_raw = probe.handshake(target.host, target.port, groups=CLASSICAL_GROUPS)
        classical = _record("classical", CLASSICAL_GROUPS, None, classical_raw)
    except Exception as exc:
        classical = {
            "probe": "classical",
            "groups_offered": CLASSICAL_GROUPS,
            "extra": [],
            "ok": False,
            "group": "",
            "error": f"{type(exc).__name__}: {exc}"[:120],
            "protocol": "",
            "cipher": "",
            "peer_signature": "",
            "raw_sha256": "",
            "raw_truncated": False,
            "raw": "",
        }
    base["handshakes"].append(classical)

    try:
        tls_raw = probe.handshake(target.host, target.port, extra=["-tls1_3"])
        tls13 = _record("tls13", None, ["-tls1_3"], tls_raw)
    except Exception as exc:
        tls13 = {
            "probe": "tls13",
            "groups_offered": None,
            "extra": ["-tls1_3"],
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}"[:120],
            "protocol": "",
            "cipher": "",
            "group": "",
            "peer_signature": "",
            "raw_sha256": "",
            "raw_truncated": False,
            "raw": "",
        }
    base["handshakes"].append(tls13)

    cert: dict = {}
    try:
        cert = probe.certificate(default_raw) or {}
    except Exception:
        cert = {}

    observed = {
        **base,
        "reachable": True,
        "tls_version": default["protocol"],
        "cipher": default["cipher"],
        "default_group": default["group"],
        "handshake_sig": default["peer_signature"],
        "pq_hybrid_groups": " ".join(supported),
        "classical_group": classical.get("group", "") if classical.get("ok") else "",
        "tls13": bool(tls13.get("ok")),
        **cert,
    }
    return annotate(observed)


def scan_targets(targets: list[Target], probe, *, workers: int = 8, clock=None) -> list[dict]:
    if not targets:
        return []

    def one(target: Target) -> dict:
        try:
            return scan_target(target, probe, clock=clock)
        except Exception as exc:
            return annotate(
                {
                    "domain": target.host,
                    "host": target.host,
                    "apex": target.apex,
                    "port": target.port,
                    "role": target.role,
                    "origin": target.origin,
                    "scanned_at": clock() if clock else _now(),
                    "reachable": False,
                    "error": f"{type(exc).__name__}: {exc}"[:120],
                    "handshakes": [],
                }
            )

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        return list(pool.map(one, targets))
