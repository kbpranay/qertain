# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Offline tests for the agent tools. DNS, crt.sh, and TLS are mocked."""

import asyncio

import pytest

from qertain.agent import PASSPORT_URL, discover_hosts, scan_domain
from qertain.hosts import Target


OPENSSL = {
    "path": "/opt/openssl-3.5.9/bin/openssl",
    "version_string": "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)",
    "library": "OpenSSL 3.5.9 29 Sep 2026",
}

HYBRID = {
    "domain": "example.com",
    "host": "example.com",
    "apex": "example.com",
    "port": 443,
    "role": "homepage",
    "origin": "apex",
    "status": "hybrid",
    "reachable": True,
    "tls_version": "TLSv1.3",
    "pq_kex": True,
    "x25519mlkem768": True,
    "pq_hybrid_groups": "X25519MLKEM768",
    "cert_key": "ECDSA P-256 256",
    "cert_sig_alg": "ecdsa-with-SHA256",
    "issuer": "Example CA",
    "not_after": "Jan 27 23:59:59 2027 GMT",
    "days_left": 52,
    "verdict": "Hybrid key exchange negotiated",
    "handshakes": [],
}

CLASSICAL = {
    **HYBRID,
    "host": "api.example.com",
    "role": "product",
    "origin": "prefix",
    "status": "classical",
    "pq_kex": False,
    "x25519mlkem768": False,
    "pq_hybrid_groups": "",
    "verdict": "TLS 1.3 but classical-only key exchange",
}


def _patch_scan(monkeypatch, rows, record):
    monkeypatch.setattr("qertain.agent.resolve_openssl", lambda explicit=None: OPENSSL)
    monkeypatch.setattr(
        "qertain.agent.discover",
        lambda *args, **kwargs: (
            [Target(row["host"], 443, "example.com", row.get("role") or "product", row.get("origin") or "prefix") for row in rows],
            [record],
        ),
    )
    monkeypatch.setattr("qertain.agent.scan_targets", lambda *args, **kwargs: rows)


def test_scan_domain_returns_summary_and_evidence_hash(monkeypatch):
    _patch_scan(
        monkeypatch,
        [HYBRID, CLASSICAL],
        {"apex": "example.com", "ct_ok": True, "ct_truncated": False, "ct_error": None},
    )
    result = scan_domain("example.com")
    assert result["passport_url"] == PASSPORT_URL
    assert result["note"] == "readiness evidence, not certification"
    assert result["evidence_sha256"] and len(result["evidence_sha256"]) == 64
    assert result["classical_only_hosts"] == ["api.example.com"]
    assert result["hosts"][0]["hybrid_pqc"] is True
    assert result["hosts"][0]["tls_version"] == "TLSv1.3"
    assert result["hosts"][1]["hybrid_pqc"] is False
    assert "classical-only" in result["hosts"][1]["cert"]["note"]
    assert "readiness evidence, not certification" in result["summary"]
    assert result["certificate_log"]["status"] == "ok"


def test_scan_domain_reports_failed_certificate_log(monkeypatch):
    _patch_scan(
        monkeypatch,
        [HYBRID],
        {"apex": "example.com", "ct_ok": False, "ct_error": "URLError: timed out", "ct_truncated": False},
    )
    result = scan_domain("Example.com")
    assert result["domain"] == "example.com"
    assert result["certificate_log"]["degraded"] is True
    assert "degraded" in result["summary"]


def test_discover_hosts_drops_admin_and_skips_scan(monkeypatch):
    seen = {}

    def fake_discover(*args, **kwargs):
        seen["prefixes"] = tuple(kwargs["prefixes"])
        seen["max_hosts"] = kwargs["max_hosts"]
        seen["ct_delay"] = kwargs["ct_delay"]
        seen["ct_timeout"] = kwargs["ct_timeout"]
        return (
            [
                Target("example.com", 443, "example.com", "homepage", "apex"),
                Target("admin.example.com", 443, "example.com", "product", "ct"),
                Target("api.example.com", 443, "example.com", "product", "prefix"),
            ],
            [{"apex": "example.com", "ct_ok": False, "ct_error": "URLError: refused", "ct_truncated": False}],
        )

    def explode(*args, **kwargs):
        raise AssertionError("scan should not run")

    monkeypatch.setattr("qertain.agent.discover", fake_discover)
    monkeypatch.setattr("qertain.agent.scan_targets", explode)
    result = discover_hosts("example.com", max_hosts=100, scan=False)
    assert seen["prefixes"] == ("www", "app", "api", "login", "auth", "sso")
    assert seen["max_hosts"] == 25
    assert seen["ct_delay"] == 2.0
    assert seen["ct_timeout"] == 60
    assert [item["host"] for item in result["hosts"]] == ["example.com", "api.example.com"]
    assert result["evidence_sha256"] is None
    assert result["certificate_log"]["failed"] is True
    assert "failed" in result["summary"]
    assert result["passport_url"] == PASSPORT_URL
    assert result["note"] == "readiness evidence, not certification"


def test_discover_hosts_scans_and_marks_truncated_log_degraded(monkeypatch):
    _patch_scan(
        monkeypatch,
        [HYBRID, CLASSICAL],
        {"apex": "example.com", "ct_ok": True, "ct_truncated": True, "ct_error": None},
    )
    result = discover_hosts("example.com", scan=True)
    assert result["evidence_sha256"]
    assert result["certificate_log"]["degraded"] is True
    assert result["classical_only_hosts"] == ["api.example.com"]
    assert "degraded" in result["summary"]


def test_mcp_tools_are_registered():
    pytest.importorskip("mcp")
    from qertain.mcp_server import build_server

    tools = asyncio.run(build_server().list_tools())
    names = sorted(tool.name for tool in tools)
    assert names == ["discover_hosts", "scan_domain"]
    described = " ".join(tool.description or "" for tool in tools)
    assert "certification" in described
