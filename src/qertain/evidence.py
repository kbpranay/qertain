# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Questionnaire evidence file, schema qertain.evidence.v1.

content_sha256 is the SHA-256 of the canonical JSON of the same document with
the content_sha256 field removed. Canonical JSON is json.dumps with indent 2,
sort_keys True, ensure_ascii False, and a trailing newline, encoded as UTF-8.
The hash detects edits. It does not mean a later scan will observe the same
handshake.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime

from qertain import __version__
from qertain.guidance import VENDOR_CISA, VENDOR_PDF, catalog_dicts, refs_for_host
from qertain.headline import headlines

SCHEMA = "qertain.evidence.v1"
SCHEMA_VERSION = "1.0.0"
NOTICE = (
    "Readiness evidence from external TLS handshakes on the discovered public "
    "endpoints. Not a certification, an attestation, or a complete cryptographic "
    "inventory."
)

RESULT_KEYS = (
    "domain",
    "host",
    "apex",
    "port",
    "role",
    "origin",
    "status",
    "reachable",
    "tls_version",
    "tls13",
    "default_group",
    "pq_kex",
    "x25519mlkem768",
    "pq_hybrid_groups",
    "classical_group",
    "cipher",
    "cert_key",
    "cert_key_algorithm",
    "cert_key_size",
    "cert_sig_alg",
    "handshake_sig",
    "issuer",
    "not_after",
    "days_left",
    "verdict",
    "error",
    "scanned_at",
)


def public_result(result: dict) -> dict:
    body = {}
    for key in RESULT_KEYS:
        if key not in result:
            continue
        value = result[key]
        if value is None and key not in {"days_left", "error"}:
            continue
        if key == "error" and not value:
            continue
        if key == "days_left" and value is None and result.get("status") == "unreachable":
            continue
        body[key] = value
    return body


def counts(results: list[dict]) -> dict[str, int]:
    summary = {"hybrid": 0, "classical": 0, "unreachable": 0, "total": len(results)}
    for result in results:
        status = result.get("status")
        if status in {"hybrid", "classical", "unreachable"}:
            summary[status] += 1
    return summary


def canonical_bytes(document: dict) -> bytes:
    body = {key: value for key, value in document.items() if key != "content_sha256"}
    text = json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    return text.encode("utf-8")


def content_sha256(document: dict) -> str:
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def apply_content_hash(document: dict) -> dict:
    document["content_sha256"] = content_sha256(document)
    return document


def verify_content_hash(document: dict) -> bool:
    claimed = document.get("content_sha256")
    if not isinstance(claimed, str) or len(claimed) != 64:
        return False
    return claimed == content_sha256(document)


def dumps(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def build_evidence(
    results: list[dict],
    *,
    openssl_info: dict,
    argv: list[str],
    discovery: list[dict],
    regressions: list[dict],
    method: dict,
    generated_at: str | None = None,
) -> dict:
    hosts = []
    for result in results:
        host = public_result(result)
        host["handshakes"] = result.get("handshakes") or []
        host["guidance_refs"] = refs_for_host(result)
        hosts.append(host)
    lines = headlines(results)
    document = {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "content_sha256": "",
        "generated_at": generated_at or datetime.now().astimezone().isoformat(timespec="seconds"),
        "notice": NOTICE,
        "tool": {
            "name": "qertain",
            "version": __version__,
            "information_uri": "https://qertain.com",
        },
        "openssl": {
            "version_string": openssl_info.get("version_string"),
            "library": openssl_info.get("library"),
            "path": openssl_info.get("path"),
        },
        "command": {"argv": list(argv)},
        "method": method,
        "discovery": discovery,
        "headline": lines[0] if lines else "",
        "headlines": lines,
        "counts": counts(results),
        "regressions": regressions,
        "guidance": catalog_dicts(),
        "hosts": hosts,
        "import": {
            "consumer": "Qertain PQC Passport",
            "schema_file": "schema/qertain-evidence-v1.schema.json",
            "hash": (
                "content_sha256 is the lowercase hex SHA-256 of the UTF-8 canonical "
                "JSON of this document with the content_sha256 key removed. Canonical "
                "JSON uses json.dumps(indent=2, sort_keys=True, ensure_ascii=False) "
                "and a single trailing newline. Verify by removing the key, "
                "reserializing, and comparing."
            ),
            "sources": {
                "nist_ir_8547": "https://doi.org/10.6028/NIST.IR.8547",
                "vendor_questions": "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors",
                "vendor_questions_cisa": VENDOR_CISA,
                "vendor_questions_pdf": VENDOR_PDF,
            },
            "numbering": (
                "The vendor publication does not number its questions. guidance[].id "
                "is a stable slug for import. It is not a question number, and the "
                "length of guidance is not a count of questions in the source."
            ),
        },
    }
    return apply_content_hash(document)


def build_report(
    results: list[dict],
    *,
    openssl_info: dict,
    discovery: list[dict],
    regressions: list[dict],
    generated_at: str,
) -> dict:
    return {
        "tool": {"name": "qertain", "version": __version__, "information_uri": "https://qertain.com"},
        "openssl": openssl_info.get("version_string"),
        "scanned_at": generated_at,
        "notice": NOTICE,
        "headline": headlines(results)[0] if results or discovery else "No hosts were scanned.",
        "headlines": headlines(results) if results else ["No hosts were scanned."],
        "counts": counts(results),
        "discovery": discovery,
        "regressions": regressions,
        "results": [public_result(result) for result in results],
    }
