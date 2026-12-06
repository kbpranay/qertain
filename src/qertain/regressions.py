# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""A host that was PQ-ready and no longer is."""

from __future__ import annotations

import json
from pathlib import Path

from qertain.classify import is_hybrid_status


def host_key(row: dict) -> tuple[str, int]:
    host = str(row.get("host") or row.get("domain") or "")
    port = row.get("port") or 443
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        port_num = 443
    return host, port_num


def rows_from_baseline(document: object) -> list[dict]:
    if isinstance(document, list):
        return [row for row in document if isinstance(row, dict)]
    if not isinstance(document, dict):
        return []
    if isinstance(document.get("hosts"), list):
        return [row for row in document["hosts"] if isinstance(row, dict)]
    payload = document.get("payload")
    if isinstance(payload, dict) and isinstance(payload.get("hosts"), list):
        return [row for row in payload["hosts"] if isinstance(row, dict)]
    if isinstance(document.get("results"), list):
        return [row for row in document["results"] if isinstance(row, dict)]
    return []


def load_baseline(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return rows_from_baseline(data)


def find_regressions(previous: list[dict], current: list[dict]) -> list[dict]:
    prior = {host_key(row): row for row in previous}
    found: list[dict] = []
    for row in current:
        key = host_key(row)
        old = prior.get(key)
        if old is None:
            continue
        if is_hybrid_status(old.get("status"), old.get("pq_kex")) and not is_hybrid_status(
            row.get("status"), row.get("pq_kex")
        ):
            found.append(
                {
                    "host": key[0],
                    "port": key[1],
                    "was": "hybrid",
                    "now": row.get("status"),
                    "previous_scanned_at": old.get("scanned_at"),
                    "scanned_at": row.get("scanned_at"),
                }
            )
    return found
