# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
import json

from qertain.present import (
    COMMENT_MARKER,
    badge_payload,
    build_sarif,
    render_badge_svg,
    render_pr_comment,
    render_table,
)
from qertain.regressions import find_regressions


def _report():
    results = [
        {
            "host": "example.com",
            "port": 443,
            "role": "homepage",
            "status": "hybrid",
            "tls_version": "TLSv1.3",
            "pq_hybrid_groups": "X25519MLKEM768",
            "default_group": "X25519MLKEM768",
            "cert_key": "ECDSA P-256 256",
            "cert_sig_alg": "ecdsa-with-SHA256",
            "not_after": "Feb  1 23:47:08 2027 GMT",
            "days_left": 57,
            "scanned_at": "2026-12-06T00:00:00+00:00",
        },
        {
            "host": "api.example.com",
            "port": 443,
            "role": "product",
            "status": "classical",
            "tls_version": "TLSv1.3",
            "default_group": "X25519",
            "pq_hybrid_groups": "",
            "cert_key": "RSA 2048",
            "cert_sig_alg": "sha256WithRSAEncryption",
            "not_after": "Mar 17 23:59:59 2027 GMT",
            "days_left": 101,
            "scanned_at": "2026-12-06T00:00:01+00:00",
            "error": "",
        },
    ]
    return {
        "headline": "Homepage is PQ-ready, but the product host is classical-only.",
        "headlines": ["Homepage is PQ-ready, but the product host is classical-only."],
        "counts": {"hybrid": 1, "classical": 1, "unreachable": 0, "total": 2},
        "regressions": [],
        "results": results,
    }


def test_table_leads_with_the_headline_and_passport_link():
    text = render_table(_report(), color=False)
    first = text.splitlines()[0]
    assert first == "Homepage is PQ-ready, but the product host is classical-only."
    assert "PQC-ready" in text
    assert "classical-only" in text
    assert "ecdsa-with-SHA256" in text
    assert "2026-12-06T00:00:00+00:00" in text
    assert "https://qertain.com" in text
    assert (
        "More on post-quantum readiness: "
        "https://qertain.com/?utm_source=github&utm_medium=cli&utm_campaign=exp-006"
    ) in text
    assert "not a certification" in text


def test_sarif_is_2_1_0_and_points_at_a_line():
    sarif = build_sarif(_report())
    assert sarif["version"] == "2.1.0"
    rules = {rule["id"] for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {"QERTAIN001", "QERTAIN002", "QERTAIN003", "QERTAIN004"} <= rules
    levels = {result["level"] for result in sarif["runs"][0]["results"]}
    assert "warning" in levels
    assert "none" in levels
    location = sarif["runs"][0]["results"][1]["locations"][0]["physicalLocation"]
    assert location["region"]["startLine"] == 2
    assert location["artifactLocation"]["uri"].endswith(".txt")


def test_badge_and_comment_flag_a_regression():
    report = _report()
    previous = [dict(report["results"][1], status="hybrid", pq_kex=True)]
    previous[0]["host"] = "api.example.com"
    report["regressions"] = find_regressions(previous, report["results"])
    assert report["regressions"][0]["now"] == "classical"
    assert badge_payload(report)["message"] == "regression"
    assert badge_payload(report)["color"] == "red"
    svg = render_badge_svg(report)
    assert svg.startswith("<svg")
    assert "regression" in svg
    comment = render_pr_comment(report)
    assert comment.startswith(COMMENT_MARKER)
    assert "was PQ-ready and is now classical-only" in comment
    assert "Get your Qertain PQC Passport" in comment
    json.dumps(sarif_ok(report))


def sarif_ok(report):
    return build_sarif(report)
