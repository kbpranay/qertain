# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
from qertain.parse import handshake_error, parse_cert_text, parse_handshake

HYBRID = """
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
"""

CLASSICAL = """
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
Peer signature type: ecdsa_secp256r1_sha256
Peer Temp Key: X25519, 253 bits
Protocol: TLSv1.3
Cipher is TLS_AES_128_GCM_SHA256
"""

CERT = """
Certificate:
    Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=US, O=Google Trust Services, CN=WE1
            Not After : Feb  1 23:47:08 2027 GMT
            Subject Public Key Info:
                Public Key Algorithm: id-ecPublicKey
                    Public-Key: (256 bit)
                    NIST CURVE: P-256
"""

RSA = """
Signature Algorithm: sha256WithRSAEncryption
Issuer: C=US, O=DigiCert Inc, CN=Example
Not After : Mar 17 23:59:59 2027 GMT
Public Key Algorithm: rsaEncryption
Public-Key: (2048 bit)
"""


def test_hybrid_handshake_fields():
    parsed = parse_handshake(HYBRID)
    assert parsed["ok"] is True
    assert parsed["protocol"] == "TLSv1.3"
    assert parsed["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert parsed["group"] == "X25519MLKEM768"
    assert parsed["peer_sig"] == "ecdsa_secp256r1_sha256"


def test_classical_temp_key():
    parsed = parse_handshake(CLASSICAL)
    assert parsed["ok"] is True
    assert parsed["group"] == "X25519"


def test_cipher_none_is_not_ok():
    text = HYBRID.replace("TLS_AES_256_GCM_SHA384", "(NONE)")
    assert parse_handshake(text)["ok"] is False


def test_timeout_and_dns_errors():
    assert handshake_error("TIMEOUT") == "TIMEOUT"
    assert "not known" in handshake_error("Name or service not known\n")


def test_cert_parsers():
    p256 = parse_cert_text(CERT)
    assert p256["cert_key"] == "ECDSA P-256 256"
    assert p256["cert_key_algorithm"] == "ECDSA P-256"
    assert p256["cert_key_size"] == 256
    assert p256["cert_sig_alg"] == "ecdsa-with-SHA256"
    rsa = parse_cert_text(RSA)
    assert rsa["cert_key"] == "RSA 2048"
    assert rsa["cert_key_size"] == 2048
