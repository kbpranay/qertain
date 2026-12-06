# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Local scan and discovery for coding agents.

No telemetry. The only network is the TLS scan itself and the public crt.sh
certificate log. Nothing here calls the hosted scanner.
"""

from __future__ import annotations

from datetime import datetime

from qertain.discover import discover
from qertain.dns import lookup
from qertain.evidence import build_evidence
from qertain.headline import headlines
from qertain.hosts import DEFAULT_PREFIXES, Target, normalize_hostname
from qertain.opensslutil import resolve_openssl
from qertain.probe import OpenSSLProbe
from qertain.scan import scan_targets

PASSPORT_URL = "https://qertain.com/?utm_source=mcp&utm_medium=agent&utm_campaign=agent"
NOTE = "readiness evidence, not certification"
# Product surface used by discovery. admin is never included.
DISCOVERY_PREFIXES = ("www", "app", "api", "login", "auth", "sso")
DISCOVERY_MAX_HOSTS = 25


def _is_admin(host: str) -> bool:
    return any("admin" in label for label in host.lower().split("."))


def _ct_state(record: dict | None) -> dict:
    if not record or record.get("ct_error") == "disabled":
        return {"status": "skipped", "failed": False, "degraded": False, "detail": None}
    detail = record.get("ct_error") or None
    text = str(detail or "").lower()
    timed_out = "timeout" in text or "timed out" in text
    if not record.get("ct_ok"):
        if timed_out:
            return {"status": "degraded", "failed": False, "degraded": True, "detail": detail}
        return {"status": "failed", "failed": True, "degraded": False, "detail": detail}
    if record.get("ct_truncated"):
        return {"status": "degraded", "failed": False, "degraded": True, "detail": detail or "certificate log was truncated"}
    return {"status": "ok", "failed": False, "degraded": False, "detail": None}


def _ct_sentence(state: dict) -> str:
    if state.get("failed"):
        detail = f" ({state['detail']})" if state.get("detail") else ""
        return f"Certificate-log lookup failed{detail}."
    if state.get("degraded"):
        detail = f" ({state['detail']})" if state.get("detail") else ""
        return f"Certificate-log lookup was degraded{detail}."
    return ""


def _host_view(row: dict, *, scanned: bool) -> dict:
    hybrid = row.get("status") == "hybrid" or bool(row.get("pq_kex"))
    cert_note = row.get("verdict")
    return {
        "host": row.get("host"),
        "port": row.get("port"),
        "role": row.get("role"),
        "origin": row.get("origin"),
        "scanned": scanned,
        "hybrid_pqc": hybrid if scanned else None,
        "status": row.get("status") if scanned else None,
        "tls_version": row.get("tls_version") if scanned else None,
        "cert": {
            "key": row.get("cert_key") or row.get("cert_key_algorithm"),
            "signature": row.get("cert_sig_alg"),
            "issuer": row.get("issuer"),
            "not_after": row.get("not_after"),
            "days_left": row.get("days_left"),
            "note": cert_note,
        }
        if scanned
        else None,
    }


def _summary(rows: list[dict], state: dict, *, scanned: bool) -> str:
    parts: list[str] = []
    if scanned and rows:
        lines = headlines(rows)
        parts.append(lines[0] if lines else f"Scanned {len(rows)} host(s).")
        classical = [row.get("host") for row in rows if row.get("status") == "classical"]
        if classical:
            parts.append("Classical-only: " + ", ".join(str(host) for host in classical) + ".")
    elif rows:
        parts.append(f"Discovered {len(rows)} host(s). They were not scanned.")
    else:
        parts.append("No product hosts were selected.")
    sentence = _ct_sentence(state)
    if sentence:
        parts.append(sentence)
    parts.append("This is readiness evidence, not certification.")
    return " ".join(parts)


def _finish(domain: str, rows: list[dict], record: dict | None, *, scanned: bool, evidence_sha256: str | None) -> dict:
    state = _ct_state(record)
    hosts = [_host_view(row, scanned=scanned) for row in rows]
    classical = [row.get("host") for row in rows if scanned and row.get("status") == "classical"]
    return {
        "domain": domain,
        "passport_url": PASSPORT_URL,
        "note": NOTE,
        "summary": _summary(rows, state, scanned=scanned),
        "hosts": hosts,
        "host_count": len(hosts),
        "classical_only_hosts": classical,
        "hybrid_pqc": any(item["hybrid_pqc"] for item in hosts) if scanned else None,
        "certificate_log": state,
        "evidence_sha256": evidence_sha256,
    }


def _select(domain: str, *, prefixes: tuple[str, ...] | list[str], max_hosts: int, port: int, no_ct: bool, timeout: float) -> tuple[list[Target], dict | None]:
    apex = normalize_hostname(domain)

    def resolver(host: str):
        return lookup(host, mode="auto", timeout=min(15.0, float(timeout) + 3))

    targets, records = discover(
        [apex],
        prefixes=prefixes,
        resolver=resolver,
        max_hosts=max_hosts,
        ports=[port],
        no_ct=no_ct,
        ct_timeout=60,
        ct_delay=2.0,
        workers=8,
    )
    kept = [target for target in targets if not _is_admin(target.host)]
    return kept, records[0] if records else None


def _scan(targets: list[Target], timeout: float, argv: list[str], record: dict | None) -> tuple[list[dict], str | None]:
    if not targets:
        return [], None
    openssl_info = resolve_openssl(None)
    probe = OpenSSLProbe(str(openssl_info["path"]), float(timeout))
    results = scan_targets(targets, probe, workers=8)
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    evidence = build_evidence(
        results,
        openssl_info=openssl_info,
        argv=argv,
        discovery=[record] if record else [],
        regressions=[],
        method={
            "summary": "External TLS handshakes with OpenSSL s_client. Readiness evidence, not a certification.",
            "timeout_seconds": timeout,
            "ports": [targets[0].port],
        },
        generated_at=generated_at,
    )
    return results, evidence.get("content_sha256")


def scan_domain(
    domain: str,
    max_hosts: int = 25,
    port: int = 443,
    no_ct: bool = False,
    timeout: float = 12,
) -> dict:
    """Run the CLI's passive product-surface scan on this machine."""
    if max_hosts < 0:
        raise ValueError("max_hosts must be 0 or greater")
    if not 1 <= int(port) <= 65535:
        raise ValueError("invalid port")
    apex = normalize_hostname(domain)
    targets, record = _select(
        apex,
        prefixes=DEFAULT_PREFIXES,
        max_hosts=int(max_hosts),
        port=int(port),
        no_ct=bool(no_ct),
        timeout=float(timeout),
    )
    results, digest = _scan(targets, float(timeout), ["qertain", "scan", apex], record)
    if not results:
        results = [{"host": target.host, "port": target.port, "role": target.role, "origin": target.origin, "status": "unreachable"} for target in targets]
        digest = None
    return _finish(apex, results, record, scanned=True, evidence_sha256=digest)


def discover_hosts(domain: str, max_hosts: int = 25, scan: bool = True, timeout: float = 12) -> dict:
    """Discover product hosts the way the public scanner does, then optionally scan them.

    crt.sh plus the www, app, api, login, auth, and sso prefixes. At most 25 hosts.
    Names containing admin are dropped. crt.sh calls are rate-limited and time out.
    """
    cap = int(max_hosts)
    if cap < 1:
        raise ValueError("max_hosts must be at least 1")
    cap = min(cap, DISCOVERY_MAX_HOSTS)
    apex = normalize_hostname(domain)
    targets, record = _select(
        apex,
        prefixes=DISCOVERY_PREFIXES,
        max_hosts=cap,
        port=443,
        no_ct=False,
        timeout=float(timeout),
    )
    if not scan:
        rows = [
            {"host": target.host, "port": target.port, "role": target.role, "origin": target.origin}
            for target in targets
        ]
        return _finish(apex, rows, record, scanned=False, evidence_sha256=None)
    results, digest = _scan(targets, float(timeout), ["qertain", "discover", apex], record)
    if not results:
        results = [
            {"host": target.host, "port": target.port, "role": target.role, "origin": target.origin, "status": "unreachable"}
            for target in targets
        ]
        digest = None
    return _finish(apex, results, record, scanned=True, evidence_sha256=digest)
