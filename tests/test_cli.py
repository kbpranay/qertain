# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
import json

from qertain.cli import main
from qertain.evidence import verify_content_hash
from qertain.hosts import Target
from qertain.opensslutil import parse_openssl_version, supports_hybrid_groups


def _patch(monkeypatch, rows):
    monkeypatch.setattr(
        "qertain.cli.resolve_openssl",
        lambda explicit=None: {
            "path": "/opt/openssl-3.5.9/bin/openssl",
            "version_string": "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)",
            "library": "OpenSSL 3.5.9 29 Sep 2026",
        },
    )
    monkeypatch.setattr(
        "qertain.cli.discover",
        lambda *args, **kwargs: (
            [Target("example.com", 443, "example.com", "homepage", "apex")],
            [{"apex": "example.com", "truncated": False, "ct_ok": False}],
        ),
    )
    monkeypatch.setattr("qertain.cli.scan_targets", lambda *args, **kwargs: rows)


ROW = {
    "domain": "example.com",
    "host": "example.com",
    "apex": "example.com",
    "port": 443,
    "role": "homepage",
    "origin": "apex",
    "status": "classical",
    "reachable": True,
    "tls_version": "TLSv1.3",
    "tls13": True,
    "default_group": "X25519",
    "pq_kex": False,
    "x25519mlkem768": False,
    "pq_hybrid_groups": "",
    "classical_group": "X25519",
    "cipher": "TLS_AES_128_GCM_SHA256",
    "cert_key": "ECDSA P-256 256",
    "cert_sig_alg": "ecdsa-with-SHA256",
    "not_after": "Jan 27 23:59:59 2027 GMT",
    "days_left": 52,
    "verdict": "TLS 1.3 but classical-only key exchange (HNDL exposed); easy upgrade path",
    "scanned_at": "2026-12-06T00:00:00+00:00",
    "handshakes": [],
}


def test_fail_on_classical_sets_exit_code(monkeypatch, capsys):
    _patch(monkeypatch, [ROW])
    code = main(["scan", "example.com", "--fail-on", "classical", "--color", "never"])
    assert code == 2
    err = capsys.readouterr().err
    assert "classical-only" in err


def test_evidence_file_verifies(monkeypatch, capsys, tmp_path):
    _patch(monkeypatch, [dict(ROW, status="hybrid", pq_kex=True, pq_hybrid_groups="X25519MLKEM768")])
    path = tmp_path / "evidence.json"
    code = main(
        [
            "scan",
            "example.com",
            "--fail-on",
            "none",
            "--format",
            "json",
            "--evidence",
            str(path),
            "--color",
            "never",
        ]
    )
    assert code == 0
    document = json.loads(path.read_text(encoding="utf-8"))
    assert verify_content_hash(document)
    assert document["command"]["argv"][0] == "qertain"
    assert document["hosts"][0]["status"] == "hybrid"
    assert main(["evidence", "verify", str(path)]) == 0


def test_openssl_3_0_is_rejected_and_3_5_is_accepted():
    assert supports_hybrid_groups(parse_openssl_version("OpenSSL 3.0.13 30 Jan 2024")) is False
    assert supports_hybrid_groups(parse_openssl_version("OpenSSL 3.5.9 29 Sep 2026")) is True
    assert supports_hybrid_groups(parse_openssl_version("LibreSSL 3.5.0")) is False
