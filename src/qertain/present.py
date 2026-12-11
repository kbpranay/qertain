# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Table, JSON, SARIF 2.1.0, shields.io badge, job summary, and PR comment."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from qertain import __version__
from qertain.classify import STATUS_LABEL, parse_not_after
from qertain.evidence import NOTICE, counts, dumps

PASSPORT = "https://qertain.com"
CLI_READINESS_URL = "https://qertain.com/?utm_source=github&utm_medium=cli&utm_campaign=exp-006"
COMMENT_MARKER = "<!-- qertain:summary -->"

_COLORS = {
    "brightgreen": "#4c1",
    "red": "#e05d44",
    "yellow": "#dfb317",
    "lightgrey": "#9f9f9f",
}
_ANSI = {
    "hybrid": "\033[32m",
    "classical": "\033[33m",
    "unreachable": "\033[31m",
}
_RESET = "\033[0m"


def _expires(row: dict) -> str:
    parsed = parse_not_after(row.get("not_after"))
    if parsed is None:
        return "-"
    return parsed.astimezone(timezone.utc).date().isoformat()


def _exchange(row: dict) -> str:
    if row.get("status") == "unreachable":
        return str(row.get("error") or "unreachable")[:42]
    groups = row.get("pq_hybrid_groups") or ""
    if row.get("status") == "hybrid":
        return groups or str(row.get("default_group") or "hybrid")
    group = row.get("default_group") or row.get("classical_group") or "classical"
    return f"classical {group}"


def render_table(report: dict, *, color: bool = False) -> str:
    rows = report.get("results") or []
    headers = ("Host", "Role", "Status", "TLS", "Key exchange", "Cert", "Signature", "Expires", "Days", "Scanned")
    body = []
    for row in rows:
        status = row.get("status") or ""
        label = STATUS_LABEL.get(status, status)
        if color and status in _ANSI:
            label = f"{_ANSI[status]}{label}{_RESET}"
        days = row.get("days_left")
        body.append(
            (
                str(row.get("host") or ""),
                str(row.get("role") or ""),
                label,
                str(row.get("tls_version") or "-"),
                _exchange(row),
                str(row.get("cert_key") or "-"),
                str(row.get("cert_sig_alg") or "-"),
                _expires(row),
                "-" if days is None else str(days),
                str(row.get("scanned_at") or "-"),
            )
        )
    widths = [len(header) for header in headers]
    plain = []
    for cells in body:
        stripped = [c.replace(_ANSI["hybrid"], "").replace(_ANSI["classical"], "").replace(_ANSI["unreachable"], "").replace(_RESET, "") for c in cells]
        plain.append(stripped)
        for index, cell in enumerate(stripped):
            widths[index] = max(widths[index], len(cell))
    def line(cells: tuple[str, ...] | list[str], raw: tuple[str, ...] | list[str] | None = None) -> str:
        shown = raw or cells
        parts = []
        for index, cell in enumerate(shown):
            text = cells[index]
            parts.append(cell + (" " * (widths[index] - len(text))))
        return "  ".join(parts).rstrip()
    lines = [line(list(headers))]
    lines.append(line(["-" * width for width in widths]))
    for cells, raw in zip(plain, body):
        lines.append(line(cells, raw))
    summary = report.get("counts") or counts(rows)
    footer = (
        f"{summary.get('total', 0)} hosts · {summary.get('hybrid', 0)} PQC-ready · "
        f"{summary.get('classical', 0)} classical-only · {summary.get('unreachable', 0)} unreachable"
    )
    headlines = report.get("headlines") or ([report["headline"]] if report.get("headline") else [])
    out = []
    out.extend(headlines)
    if headlines:
        out.append("")
    out.extend(lines)
    out.append("")
    out.append(footer)
    regressions = report.get("regressions") or []
    if regressions:
        out.append(f"{len(regressions)} regression(s): a host that was PQ-ready no longer is.")
    out.append("Readiness evidence, not a certification.")
    out.append(f"More on post-quantum readiness: {CLI_READINESS_URL}")
    return "\n".join(out) + "\n"


def render_json(report: dict) -> str:
    return dumps(report)


def endpoints_manifest(results: list[dict]) -> str:
    return "".join(f"{row.get('host')}:{row.get('port', 443)}\n" for row in results)


def _rule(rule_id: str, name: str, text: str, level: str) -> dict:
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": text},
        "fullDescription": {"text": text},
        "defaultConfiguration": {"level": level},
        "helpUri": PASSPORT,
        "help": {"text": text + " " + NOTICE},
    }


def build_sarif(report: dict, *, endpoints_uri: str = "qertain-endpoints.txt") -> dict:
    rules = [
        _rule("QERTAIN001", "ClassicalOnlyKeyExchange", "TLS endpoint negotiates classical-only key exchange.", "warning"),
        _rule("QERTAIN002", "EndpointUnreachable", "TLS endpoint could not be scanned.", "note"),
        _rule("QERTAIN003", "HybridKeyExchange", "TLS endpoint negotiates a hybrid post-quantum key exchange.", "none"),
        _rule("QERTAIN004", "PqcRegression", "A host that was PQ-ready no longer negotiates a hybrid key exchange.", "error"),
    ]
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    results = []
    regressions = {(item.get("host"), item.get("port")) for item in report.get("regressions") or []}
    for line, row in enumerate(report.get("results") or [], start=1):
        host = row.get("host")
        port = row.get("port", 443)
        status = row.get("status")
        if (host, port) in regressions:
            rule_id, level = "QERTAIN004", "error"
            message = f"{host}:{port} was PQ-ready and is now {STATUS_LABEL.get(status, status)}."
        elif status == "classical":
            rule_id, level = "QERTAIN001", "warning"
            message = (
                f"{host}:{port} negotiated classical-only key exchange"
                f" ({row.get('default_group') or 'unknown group'})."
            )
        elif status == "unreachable":
            rule_id, level = "QERTAIN002", "note"
            message = f"{host}:{port} could not be scanned: {row.get('error') or 'unreachable'}."
        else:
            rule_id, level = "QERTAIN003", "none"
            message = f"{host}:{port} negotiated hybrid key exchange ({row.get('pq_hybrid_groups') or row.get('default_group') or 'hybrid'})."
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_index[rule_id],
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": endpoints_uri, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": line, "startColumn": 1},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": f"{host}:{port}", "kind": "endpoint", "name": host}
                        ],
                    }
                ],
                "partialFingerprints": {"qertainHost/v1": f"{host}:{port}:{rule_id}"},
                "properties": {
                    "host": host,
                    "port": port,
                    "status": status,
                    "role": row.get("role"),
                    "tls_version": row.get("tls_version"),
                    "default_group": row.get("default_group"),
                    "pq_hybrid_groups": row.get("pq_hybrid_groups"),
                    "cert_key": row.get("cert_key"),
                    "cert_sig_alg": row.get("cert_sig_alg"),
                    "days_left": row.get("days_left"),
                    "scanned_at": row.get("scanned_at"),
                },
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qertain",
                        "version": __version__,
                        "informationUri": PASSPORT,
                        "rules": rules,
                    }
                },
                "results": results,
                "columnKind": "utf16CodeUnits",
                "properties": {
                    "headline": report.get("headline"),
                    "notice": NOTICE,
                },
            }
        ],
    }


def render_sarif(report: dict, *, endpoints_uri: str = "qertain-endpoints.txt") -> str:
    return json.dumps(build_sarif(report, endpoints_uri=endpoints_uri), indent=2) + "\n"


def badge_payload(report: dict) -> dict:
    summary = report.get("counts") or counts(report.get("results") or [])
    hybrid = summary.get("hybrid", 0)
    classical = summary.get("classical", 0)
    unreachable = summary.get("unreachable", 0)
    total = summary.get("total", 0)
    regressions = report.get("regressions") or []
    if regressions:
        message, color = "regression", "red"
    elif total == 0:
        message, color = "no hosts", "lightgrey"
    elif classical == 0 and unreachable == 0 and hybrid > 0:
        message, color = "pqc-ready", "brightgreen"
    elif hybrid == 0 and unreachable == 0 and classical > 0:
        message, color = "classical-only", "red"
    elif hybrid == 0 and classical == 0:
        message, color = "unreachable", "lightgrey"
    else:
        parts = []
        if hybrid:
            parts.append(f"{hybrid} hybrid")
        if classical:
            parts.append(f"{classical} classical")
        if unreachable:
            parts.append(f"{unreachable} unreachable")
        message = ", ".join(parts)
        color = "red" if classical and hybrid == 0 else "yellow"
    headline = report.get("headline") or ""
    if not regressions and "but " in headline and "classical-only" in headline:
        # Keep the shields message short. The headline is the long form.
        message = f"{classical} product classical" if classical else message
        color = "yellow"
    return {"schemaVersion": 1, "label": "PQC", "message": message, "color": color}


def render_badge_json(report: dict) -> str:
    return json.dumps(badge_payload(report), indent=2) + "\n"


def _xml(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def render_badge_svg(report: dict) -> str:
    payload = badge_payload(report)
    label = str(payload["label"])
    message = str(payload["message"])
    color = _COLORS.get(str(payload["color"]), "#9f9f9f")
    label_width = 8 + 7 * len(label)
    message_width = 10 + 7 * len(message)
    width = label_width + message_width
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img" '
        f'aria-label="{_xml(label)}: {_xml(message)}">\n'
        f'  <title>{_xml(label)}: {_xml(message)}</title>\n'
        f'  <rect width="{label_width}" height="20" fill="#555"/>\n'
        f'  <rect x="{label_width}" width="{message_width}" height="20" fill="{color}"/>\n'
        f'  <g fill="#fff" text-anchor="middle" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">\n'
        f'    <text x="{label_width / 2}" y="14">{_xml(label)}</text>\n'
        f'    <text x="{label_width + message_width / 2}" y="14">{_xml(message)}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


def render_summary(report: dict) -> str:
    rows = report.get("results") or []
    lines = ["## Qertain PQC readiness", ""]
    for headline in report.get("headlines") or []:
        lines.append(f"**{headline}**")
        lines.append("")
    regressions = report.get("regressions") or []
    if regressions:
        lines.append("### Regressions")
        lines.append("")
        for item in regressions:
            lines.append(
                f"- `{item.get('host')}:{item.get('port')}` was PQ-ready and is now "
                f"{STATUS_LABEL.get(item.get('now'), item.get('now'))}."
            )
        lines.append("")
    lines.append("| Host | Role | Status | TLS | Key exchange | Cert | Days |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for row in rows:
        days = row.get("days_left")
        lines.append(
            "| {host} | {role} | {status} | {tls} | {exchange} | {cert} | {days} |".format(
                host=row.get("host") or "",
                role=row.get("role") or "",
                status=STATUS_LABEL.get(row.get("status"), row.get("status")),
                tls=row.get("tls_version") or "-",
                exchange=_exchange(row).replace("|", "/"),
                cert=row.get("cert_key") or "-",
                days="-" if days is None else days,
            )
        )
    lines.append("")
    lines.append(NOTICE)
    lines.append("")
    lines.append("No signup is required to run this scan.")
    lines.append("")
    lines.append(f"[Get your Qertain PQC Passport]({PASSPORT})")
    lines.append("")
    return "\n".join(lines)


def render_pr_comment(report: dict) -> str:
    body = render_summary(report)
    return COMMENT_MARKER + "\n" + body


def workflow_annotations(report: dict) -> str:
    lines = []
    for item in report.get("regressions") or []:
        lines.append(
            f"::error title=PQC regression::{item.get('host')}:{item.get('port')} was PQ-ready and is now {item.get('now')}"
        )
    for row in report.get("results") or []:
        if row.get("status") == "classical":
            lines.append(
                f"::warning title=classical-only::{row.get('host')}:{row.get('port')} does not negotiate a hybrid key exchange"
            )
    return "\n".join(lines) + ("\n" if lines else "")
