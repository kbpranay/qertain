# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Parse OpenSSL s_client and x509 -text output.

The expressions match the prototype scanner so a completed handshake is read the
same way: a leaf certificate is present, the cipher is not NONE, and the
negotiated group comes from the TLS 1.3 group line or the temporary key line.
"""

from __future__ import annotations

import re

_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.S,
)


def field(pattern: str, text: str) -> str:
    match = re.search(pattern, text)
    return match.group(1).strip() if match else ""


def parse_handshake(output: str) -> dict[str, object]:
    text = output or ""
    ok = ("BEGIN CERTIFICATE" in text) and ("Cipher is (NONE)" not in text)
    group = field(r"Negotiated TLS1\.3 group: (\S+)", text) or field(
        r"(?:Server|Peer) Temp Key: ([^\n]+?)(?:, \d+ bits)?\n",
        text,
    )
    return {
        "ok": ok,
        "protocol": field(r"Protocol\s*:\s*(\S+)", text) or field(r"New, (TLSv[\d.]+)", text),
        "cipher": field(r"Cipher is (\S+)", text),
        "group": group,
        "peer_sig": field(r"Peer signature type: (\S+)", text),
    }


def handshake_error(output: str) -> str:
    if output == "TIMEOUT":
        return "TIMEOUT"
    patterns = (
        r"(Name or service not known)",
        r"(Temporary failure in name resolution)",
        r"(nodename nor servname provided, or not known)",
        r"(Connection refused)",
        r"(Connection timed out)",
        r"(tlsv1 alert [^\n]+)",
        r"(sslv3 alert [^\n]+)",
        r"(\S*error[^\n]*)",
    )
    for pattern in patterns:
        match = re.search(pattern, output or "", re.I)
        if match:
            return match.group(1).strip()[:120]
    for line in (output or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return "handshake failed"


def extract_certificate(output: str) -> str | None:
    match = _CERT_RE.search(output or "")
    return match.group(0) if match else None


def parse_cert_text(text: str) -> dict[str, object]:
    algo = field(r"Public Key Algorithm: (\S+)", text)
    bits = field(r"Public-Key: \((\d+) bit\)", text)
    curve = field(r"NIST CURVE: (\S+)", text) or field(r"ASN1 OID: (\S+)", text)
    keytype = {
        "rsaEncryption": "RSA",
        "id-ecPublicKey": "ECDSA",
        "ED25519": "Ed25519",
    }.get(algo, algo)
    if keytype == "ECDSA" and curve:
        keytype = f"ECDSA {curve}"
    size = int(bits) if bits.isdigit() else None
    return {
        "cert_key": f"{keytype} {bits}".strip(),
        "cert_key_algorithm": keytype or "",
        "cert_key_size": size,
        "cert_sig_alg": field(r"Signature Algorithm: (\S+)", text),
        "issuer": field(r"Issuer: ([^\n]+)", text),
        "not_after": field(r"Not After : ([^\n]+)", text),
    }
