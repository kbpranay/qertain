# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
from qertain.classify import VERDICT_HYBRID
from qertain.hosts import Target
from qertain.scan import scan_target

CERT = """
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
"""

HYBRID = CERT + """
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
Protocol: TLSv1.3
Cipher is TLS_AES_256_GCM_SHA384
"""

CLASSICAL = CERT + """
Peer signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits
Protocol: TLSv1.3
Cipher is TLS_AES_128_GCM_SHA256
"""


class ScriptedProbe:
    def __init__(self, by_groups):
        self.by_groups = by_groups
        self.calls = []

    def handshake(self, host, port, groups=None, extra=None):
        self.calls.append((groups, tuple(extra) if extra else None))
        key = (groups, tuple(extra) if extra else None)
        if key not in self.by_groups:
            raise AssertionError(key)
        return self.by_groups[key]

    def certificate(self, raw):
        return {
            "cert_key": "ECDSA P-256 256",
            "cert_key_algorithm": "ECDSA P-256",
            "cert_key_size": 256,
            "cert_sig_alg": "ecdsa-with-SHA256",
            "issuer": "C=US, O=Example, CN=Test",
            "not_after": "Feb  1 23:47:08 2027 GMT",
        }


def test_hybrid_only_success_counts_even_if_default_is_classical():
    probe = ScriptedProbe(
        {
            (None, None): CLASSICAL,
            ("X25519MLKEM768", None): HYBRID,
            ("SecP256r1MLKEM768", None): "TIMEOUT",
            ("SecP384r1MLKEM1024", None): "TIMEOUT",
            ("X25519:secp256r1:secp384r1:secp521r1:ffdhe2048", None): CLASSICAL,
            (None, ("-tls1_3",)): CLASSICAL,
        }
    )
    result = scan_target(Target("example.com", 443, "example.com", "homepage", "apex"), probe, clock=lambda: "2026-12-06T00:00:00+00:00")
    assert result["status"] == "hybrid"
    assert result["pq_kex"] is True
    assert result["x25519mlkem768"] is True
    assert result["default_group"] == "X25519"
    assert result["verdict"] == VERDICT_HYBRID
    assert result["handshakes"][0]["raw_sha256"]
    assert "BEGIN CERTIFICATE" in result["handshakes"][0]["raw"]


def test_timeout_does_not_continue_and_is_not_classical():
    probe = ScriptedProbe({(None, None): "TIMEOUT"})
    result = scan_target(Target("missing.example", 443, "example.com", "product", "prefix"), probe)
    assert result["status"] == "unreachable"
    assert result["error"] == "TIMEOUT"
    assert probe.calls == [(None, None)]


def test_hybrid_name_must_appear_in_the_negotiated_group():
    wrong = CLASSICAL.replace("X25519", "X25519")
    probe = ScriptedProbe(
        {
            (None, None): CLASSICAL,
            ("X25519MLKEM768", None): CLASSICAL,
            ("SecP256r1MLKEM768", None): CLASSICAL,
            ("SecP384r1MLKEM1024", None): CLASSICAL,
            ("X25519:secp256r1:secp384r1:secp521r1:ffdhe2048", None): CLASSICAL,
            (None, ("-tls1_3",)): CLASSICAL,
        }
    )
    result = scan_target(Target("github.com", 443, "github.com", "homepage", "apex"), probe)
    assert result["status"] == "classical"
    assert result["pq_kex"] is False
    assert wrong
