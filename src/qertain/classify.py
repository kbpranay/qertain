# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Turn a completed observation into a readiness status.

PQC-ready means a hybrid-only handshake negotiated that hybrid group. That is
the same rule as the prototype's pq_kex flag. A host that answers with only a
classical group is classical-only. DNS failures, timeouts, and handshake
errors are unreachable, never classical.
"""

from __future__ import annotations

from datetime import datetime, timezone

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CLASSICAL_GROUPS = "X25519:secp256r1:secp384r1:secp521r1:ffdhe2048"

VERDICT_HYBRID = (
    "PQ-hybrid key exchange (harvest-now-decrypt-later protected in transit); "
    "cert still classical"
)
VERDICT_CLASSICAL_TLS13 = (
    "TLS 1.3 but classical-only key exchange (HNDL exposed); easy upgrade path"
)
VERDICT_NO_TLS13 = "No TLS 1.3 and no PQ key exchange (needs upgrade)"

STATUS_LABEL = {
    "hybrid": "PQC-ready",
    "classical": "classical-only",
    "unreachable": "unreachable",
}

HYBRID_STATUSES = {"hybrid", "pq_hybrid", "pqc-ready", "pq-ready"}


def group_list(value: object) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if str(item).strip()]
    if not value:
        return []
    return [part for part in str(value).split() if part]


def is_hybrid_status(value: object, pq_kex: object = None) -> bool:
    if isinstance(value, str) and value.strip().lower() in HYBRID_STATUSES:
        return True
    return pq_kex is True


def parse_not_after(value: object) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    raw = " ".join(value.split())
    if raw.endswith(" GMT"):
        raw = raw[: -len(" GMT")]
    try:
        return datetime.strptime(raw, "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def days_left(not_after: object, now: datetime | None = None) -> int | None:
    expiry = parse_not_after(not_after)
    if expiry is None:
        return None
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    return (expiry.date() - current.astimezone(timezone.utc).date()).days


def annotate(raw: dict, *, now: datetime | None = None) -> dict:
    result = dict(raw)
    groups = group_list(result.get("pq_hybrid_groups"))
    result["pq_hybrid_groups"] = " ".join(groups)
    result["x25519mlkem768"] = "X25519MLKEM768" in groups
    if not result.get("reachable"):
        result["status"] = "unreachable"
        result["pq_kex"] = False
        result["x25519mlkem768"] = False
        result.pop("verdict", None)
        return result
    result["pq_kex"] = bool(groups)
    if result["pq_kex"]:
        result["status"] = "hybrid"
        result["verdict"] = VERDICT_HYBRID
    elif result.get("tls13"):
        result["status"] = "classical"
        result["verdict"] = VERDICT_CLASSICAL_TLS13
    else:
        result["status"] = "classical"
        result["verdict"] = VERDICT_NO_TLS13
    result["days_left"] = days_left(result.get("not_after"), now=now)
    return result
