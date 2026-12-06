# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""qertain command line. The scanner does not phone home."""

from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from qertain import __version__
from qertain.classify import CLASSICAL_GROUPS, HYBRID_GROUPS
from qertain.discover import discover
from qertain.dns import lookup
from qertain.evidence import build_evidence, build_report, dumps, verify_content_hash
from qertain.hosts import DEFAULT_PREFIXES, normalize_hostname, normalize_prefix, parse_list, parse_ports
from qertain.opensslutil import OpenSSLError, resolve_openssl
from qertain.present import (
    endpoints_manifest,
    render_badge_json,
    render_badge_svg,
    render_json,
    render_pr_comment,
    render_sarif,
    render_summary,
    render_table,
    workflow_annotations,
)
from qertain.probe import OpenSSLProbe
from qertain.regressions import find_regressions, load_baseline
from qertain.scan import scan_targets


class ToolError(Exception):
    def __init__(self, message: str, code: int = 1) -> None:
        super().__init__(message)
        self.code = code


def decide_exit(results: list[dict], regressions: list[dict], fail_on: str) -> tuple[int, str | None]:
    classical = sum(1 for row in results if row.get("status") == "classical")
    unreachable = sum(1 for row in results if row.get("status") == "unreachable")
    reasons: list[str] = []
    if fail_on in {"classical", "any"} and classical:
        reasons.append(f"{classical} host(s) are classical-only")
    if fail_on in {"error", "unreachable", "any"} and unreachable:
        reasons.append(f"{unreachable} host(s) were unreachable")
    if fail_on in {"regression", "any"} and regressions:
        reasons.append(f"{len(regressions)} host(s) lost hybrid key exchange")
    if reasons:
        return 2, "; ".join(reasons)
    return 0, None


def _write(path: str, text: str) -> None:
    destination = Path(path)
    if destination.parent and str(destination.parent) not in {"", "."}:
        destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")


def _default_cache() -> Path:
    root = os.environ.get("XDG_CACHE_HOME")
    base = Path(root) if root else Path.home() / ".cache"
    return base / "qertain"


def _color_enabled(choice: str) -> bool:
    if choice == "always":
        return True
    if choice == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qertain",
        description=(
            "Scan public TLS endpoints for hybrid post-quantum key exchange. "
            "Results are readiness evidence, not a certification."
        ),
    )
    parser.add_argument("--version", action="version", version=f"qertain {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan apex domains and the product hostnames in front of them")
    scan.add_argument("domains", nargs="+", help="apex domains, comma or space separated")
    scan.add_argument("--hosts", default="", help="extra hostnames to scan as given, comma or space separated")
    scan.add_argument(
        "--prefixes",
        default=None,
        help="comma-separated labels to expand under each domain (default: www and the product prefixes)",
    )
    scan.add_argument("--no-expand", action="store_true", help="do not add prefix hostnames")
    scan.add_argument("--no-ct", action="store_true", help="do not query certificate transparency")
    scan.add_argument("--include-nonprod", action="store_true", help="keep sandbox, staging, and test names from CT")
    scan.add_argument("--exclude", default="", help="regular expression; drop discovered names that match")
    scan.add_argument("--show-unresolved", action="store_true", help="scan prefix and CT names that do not resolve")
    scan.add_argument("--max-hosts", type=int, default=25, help="cap per apex, after the homepage (0 = no cap)")
    scan.add_argument("--port", default="443", help="port or comma-separated ports")
    scan.add_argument("--timeout", type=float, default=12, help="seconds per handshake")
    scan.add_argument("--workers", type=int, default=8)
    scan.add_argument("--dns", choices=("auto", "system", "doh"), default="auto")
    scan.add_argument("--ct-timeout", type=float, default=60)
    scan.add_argument("--ct-delay", type=float, default=2.0, help="minimum seconds between crt.sh requests")
    scan.add_argument("--cache-dir", default=None)
    scan.add_argument("--cache-ttl", type=float, default=24 * 60 * 60)
    scan.add_argument("--no-cache", action="store_true")
    scan.add_argument("--format", choices=("table", "json", "sarif"), default="table")
    scan.add_argument("--output", "-o", help="also write the selected format to this file")
    scan.add_argument("--json", dest="json_out")
    scan.add_argument("--sarif", dest="sarif_out")
    scan.add_argument("--endpoints", dest="endpoints_out")
    scan.add_argument("--badge", dest="badge_out", help="shields.io endpoint JSON")
    scan.add_argument("--badge-svg", dest="badge_svg_out")
    scan.add_argument("--evidence", dest="evidence_out", help="questionnaire evidence JSON")
    scan.add_argument("--baseline", help="previous evidence or results JSON; used to flag regressions")
    scan.add_argument("--github-summary", help="append a markdown job summary to this file")
    scan.add_argument("--comment-file", help="write the pull-request comment markdown here")
    scan.add_argument("--annotations", action="store_true", help="print GitHub workflow commands on stderr")
    scan.add_argument(
        "--fail-on",
        choices=("none", "classical", "error", "unreachable", "regression", "any"),
        default="none",
    )
    scan.add_argument("--openssl", help="OpenSSL 3.5+ binary")
    scan.add_argument("--color", choices=("auto", "always", "never"), default="auto")

    sub.add_parser("mcp", help="stdio MCP server for coding agents (requires the mcp extra)")

    evidence = sub.add_parser("evidence", help="check an evidence file")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    verify = evidence_sub.add_parser("verify", help="recompute content_sha256")
    verify.add_argument("path")
    return parser


def _domains(values: list[str]) -> list[str]:
    domains = []
    for value in values:
        for part in parse_list(value):
            domains.append(normalize_hostname(part))
    if not domains:
        raise ToolError("provide at least one domain")
    return domains


def _prefixes(args: argparse.Namespace) -> list[str]:
    if args.no_expand:
        return []
    if args.prefixes is None:
        return list(DEFAULT_PREFIXES)
    return [normalize_prefix(item) for item in parse_list(args.prefixes)]


def _extras(args: argparse.Namespace, apexes: list[str]) -> list[tuple[str, str]]:
    extras = []
    for item in parse_list(args.hosts):
        host = normalize_hostname(item)
        apex = host
        for candidate in apexes:
            if host == candidate or host.endswith("." + candidate):
                apex = candidate
                break
        extras.append((host, apex))
    return extras


def _method(args: argparse.Namespace, ports: list[int]) -> dict:
    return {
        "summary": (
            "External TLS handshakes with OpenSSL s_client. A hybrid group is accepted "
            "only when a handshake that offers just that group completes and the "
            "negotiated group name contains it."
        ),
        "hybrids": list(HYBRID_GROUPS),
        "classical_groups": CLASSICAL_GROUPS,
        "timeout_seconds": args.timeout,
        "ports": ports,
        "max_hosts_per_apex": args.max_hosts,
        "certificate_transparency": not args.no_ct,
        "prefixes": _prefixes(args),
    }


def run_scan(args: argparse.Namespace, argv: list[str]) -> int:
    if args.max_hosts < 0:
        raise ToolError("--max-hosts must be 0 or greater")
    if args.workers < 1:
        raise ToolError("--workers must be at least 1")
    apexes = _domains(args.domains)
    ports = parse_ports(args.port)
    exclude = re.compile(args.exclude) if args.exclude else None
    try:
        openssl_info = resolve_openssl(args.openssl)
    except OpenSSLError as exc:
        raise ToolError(str(exc)) from exc

    def resolver(host: str):
        return lookup(host, mode=args.dns, timeout=min(15, args.timeout + 3))

    targets, discovery = discover(
        apexes,
        prefixes=_prefixes(args),
        extra_hosts=_extras(args, apexes),
        ports=ports,
        resolver=resolver,
        max_hosts=args.max_hosts,
        no_ct=args.no_ct,
        include_nonprod=args.include_nonprod,
        exclude=exclude,
        show_unresolved=args.show_unresolved,
        ct_timeout=args.ct_timeout,
        ct_delay=args.ct_delay,
        cache_dir=Path(args.cache_dir) if args.cache_dir else _default_cache(),
        cache_ttl=args.cache_ttl,
        no_cache=args.no_cache,
        workers=args.workers,
    )
    probe = OpenSSLProbe(str(openssl_info["path"]), args.timeout)
    generated_at = datetime.now().astimezone().isoformat(timespec="seconds")
    results = scan_targets(targets, probe, workers=args.workers)
    regressions: list[dict] = []
    if args.baseline:
        baseline_path = Path(args.baseline)
        if baseline_path.is_file():
            regressions = find_regressions(load_baseline(baseline_path), results)
        else:
            print(f"qertain: no baseline at {baseline_path}; regressions were not compared", file=sys.stderr)
    report = build_report(
        results,
        openssl_info=openssl_info,
        discovery=discovery,
        regressions=regressions,
        generated_at=generated_at,
    )
    evidence = build_evidence(
        results,
        openssl_info=openssl_info,
        argv=["qertain", *argv],
        discovery=discovery,
        regressions=regressions,
        method=_method(args, ports),
        generated_at=generated_at,
    )
    _emit(args, report, evidence)
    code, reason = decide_exit(results, regressions, args.fail_on)
    if reason:
        print(f"qertain: failing because {reason} (--fail-on {args.fail_on})", file=sys.stderr)
    return code


def _relative(path: str) -> str:
    target = Path(path)
    try:
        return target.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return target.name


def _emit(args: argparse.Namespace, report: dict, evidence: dict) -> None:
    table = render_table(report, color=_color_enabled(args.color))
    payload = {"table": table, "json": render_json(report)}
    if args.endpoints_out:
        endpoints_path = args.endpoints_out
    elif args.sarif_out:
        endpoints_path = str(Path(args.sarif_out).with_name("qertain-endpoints.txt"))
    else:
        endpoints_path = "qertain-endpoints.txt"
    sarif = render_sarif(report, endpoints_uri=_relative(endpoints_path))
    selected = {"table": table, "json": payload["json"], "sarif": sarif}[args.format]
    sys.stdout.write(selected)
    if args.output:
        _write(args.output, selected)
    if args.json_out:
        _write(args.json_out, payload["json"])
    if args.sarif_out:
        _write(args.sarif_out, sarif)
    if args.endpoints_out or args.sarif_out:
        _write(endpoints_path, endpoints_manifest(report.get("results") or []))
    if args.badge_out:
        _write(args.badge_out, render_badge_json(report))
    if args.badge_svg_out:
        _write(args.badge_svg_out, render_badge_svg(report))
    if args.evidence_out:
        _write(args.evidence_out, dumps(evidence))
    if args.github_summary:
        with open(args.github_summary, "a", encoding="utf-8") as handle:
            handle.write(render_summary(report))
    if args.comment_file:
        _write(args.comment_file, render_pr_comment(report))
    if args.annotations:
        sys.stderr.write(workflow_annotations(report))


def verify_evidence(path: str) -> int:
    import json

    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != "qertain.evidence.v1":
        print(f"qertain: {path} is not a qertain.evidence.v1 document", file=sys.stderr)
        return 1
    if verify_content_hash(document):
        print(f"{document['content_sha256']}  {path}")
        return 0
    print(f"qertain: content_sha256 does not match {path}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    try:
        parser = _build_parser()
        args = parser.parse_args(raw)
        if args.command == "evidence":
            return verify_evidence(args.path)
        if args.command == "mcp":
            from qertain.mcp_server import main as mcp_main

            mcp_main()
            return 0
        return run_scan(args, raw)
    except ToolError as exc:
        print(f"qertain: {exc}", file=sys.stderr)
        return exc.code
    except (ValueError, re.error) as exc:
        print(f"qertain: {exc}", file=sys.stderr)
        return 1
