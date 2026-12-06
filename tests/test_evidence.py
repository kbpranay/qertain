# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
import json

from qertain.evidence import build_evidence, verify_content_hash
from qertain.guidance import CATALOG


def _sample():
    return build_evidence(
        [
            {
                "domain": "example.com",
                "host": "example.com",
                "apex": "example.com",
                "port": 443,
                "role": "homepage",
                "origin": "apex",
                "status": "hybrid",
                "reachable": True,
                "tls_version": "TLSv1.3",
                "tls13": True,
                "default_group": "X25519MLKEM768",
                "pq_kex": True,
                "x25519mlkem768": True,
                "pq_hybrid_groups": "X25519MLKEM768",
                "classical_group": "X25519",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "cert_key": "ECDSA P-256 256",
                "cert_key_algorithm": "ECDSA P-256",
                "cert_key_size": 256,
                "cert_sig_alg": "ecdsa-with-SHA256",
                "handshake_sig": "ecdsa_secp256r1_sha256",
                "issuer": "CN=Example",
                "not_after": "Feb  1 23:47:08 2027 GMT",
                "days_left": 57,
                "verdict": "PQ-hybrid key exchange (harvest-now-decrypt-later protected in transit); cert still classical",
                "scanned_at": "2026-12-06T00:00:00+00:00",
                "handshakes": [
                    {
                        "probe": "default",
                        "ok": True,
                        "group": "X25519MLKEM768",
                        "raw_sha256": "abc",
                        "raw": "Negotiated TLS1.3 group: X25519MLKEM768\n",
                    }
                ],
            }
        ],
        openssl_info={
            "version_string": "OpenSSL 3.5.9 29 Sep 2026 (Library: OpenSSL 3.5.9 29 Sep 2026)",
            "library": "OpenSSL 3.5.9 29 Sep 2026",
            "path": "/opt/openssl-3.5.9/bin/openssl",
        },
        argv=["qertain", "scan", "example.com"],
        discovery=[{"apex": "example.com", "truncated": False}],
        regressions=[],
        method={"hybrids": ["X25519MLKEM768"], "timeout_seconds": 12},
        generated_at="2026-12-06T00:00:00+00:00",
    )


def test_evidence_hash_round_trip_and_detects_edits():
    document = _sample()
    assert verify_content_hash(document)
    assert document["schema"] == "qertain.evidence.v1"
    assert document["tool"]["version"]
    assert document["command"]["argv"] == ["qertain", "scan", "example.com"]
    assert document["openssl"]["library"] == "OpenSSL 3.5.9 29 Sep 2026"
    assert "Negotiated TLS1.3 group" in document["hosts"][0]["handshakes"][0]["raw"]
    assert document["import"]["schema_file"].endswith(".schema.json")
    edited = json.loads(json.dumps(document))
    edited["hosts"][0]["status"] = "classical"
    assert verify_content_hash(edited) is False


def test_guidance_quotes_are_sourced_and_unnumbered():
    questions = {item.question for item in CATALOG if item.question}
    assert "Do you support PQ/T hybrid modes as a temporary PQC transition mechanism, and how and when will you transition to PQC-only?" in questions
    assert "Do you distinguish between signing, encryption and authentication risks?" in questions
    assert any("ML-KEM-768" in item.statement for item in CATALOG)
    assert any("hybrid key-exchange mechanisms that combine ML-KEM" in item.statement for item in CATALOG)
    for item in CATALOG:
        assert item.url.startswith("https://")
        assert item.version
        assert item.section
        assert "question_number" not in item.as_dict()
        assert not item.id.lower().startswith("q")
    document = _sample()
    assert "numbering" in document["import"]
    assert all("question_number" not in entry for entry in document["guidance"])
