# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Build the scan list: the apex, live prefixes, then CT product names, then a cap."""

from __future__ import annotations

import concurrent.futures
import re
from collections.abc import Callable
from pathlib import Path

from qertain.ct import CtFetch, RateLimiter, fetch_ct_names
from qertain.dns import DnsStatus
from qertain.hosts import (
    DEFAULT_PREFIXES,
    SKIP_NONPROD,
    Target,
    is_ct_product_name,
    role_for_prefix,
)

Resolver = Callable[[str], DnsStatus]


def _keep(status: DnsStatus) -> bool:
    return status in {DnsStatus.FOUND, DnsStatus.UNKNOWN}


def discover(
    apexes: list[str],
    *,
    prefixes: tuple[str, ...] | list[str] = DEFAULT_PREFIXES,
    extra_hosts: list[tuple[str, str]] | None = None,
    ports: list[int] | None = None,
    resolver: Resolver,
    max_hosts: int = 25,
    no_ct: bool = False,
    include_nonprod: bool = False,
    exclude: re.Pattern[str] | None = None,
    show_unresolved: bool = False,
    ct_timeout: float = 60,
    ct_delay: float = 2,
    cache_dir: Path | None = None,
    cache_ttl: float = 24 * 60 * 60,
    no_cache: bool = False,
    workers: int = 10,
    ct_fetcher=None,
) -> tuple[list[Target], list[dict]]:
    """Return targets and one discovery record per apex.

    max_hosts is per apex. 0 means no cap. The apex is always kept. Explicit
    extra hosts are not counted against the cap.
    """
    ports = ports or [443]
    extras = extra_hosts or []
    cache = None if no_cache else cache_dir
    limiter = RateLimiter(ct_delay)
    targets: list[Target] = []
    records: list[dict] = []
    seen: set[tuple[str, int]] = set()

    def add(target: Target) -> bool:
        key = (target.host, target.port)
        if key in seen:
            return False
        seen.add(key)
        targets.append(target)
        return True

    for apex in apexes:
        ordered: list[Target] = []
        skipped: list[dict] = []
        prefix_names = [(f"{prefix}.{apex}", role_for_prefix(prefix)) for prefix in prefixes]
        ct_result = CtFetch(ok=False, names=set(), cached=False, error="disabled")
        if not no_ct:
            if ct_fetcher is not None:
                ct_result = ct_fetcher(apex)
            else:
                ct_result = fetch_ct_names(
                    apex,
                    timeout=ct_timeout,
                    limiter=limiter,
                    cache_dir=cache,
                    cache_ttl=cache_ttl,
                )
        ct_candidates: list[str] = []
        for name in sorted(ct_result.names):
            if exclude and exclude.search(name):
                continue
            if not include_nonprod and SKIP_NONPROD.search(name):
                continue
            if is_ct_product_name(name, apex):
                ct_candidates.append(name)

        to_resolve = [host for host, _role in prefix_names] + ct_candidates
        statuses = _resolve_many(to_resolve, resolver, workers)

        ordered.append(Target(apex, ports[0], apex, "homepage", "apex"))
        for host, role in prefix_names:
            status = statuses.get(host, DnsStatus.UNKNOWN)
            if _keep(status):
                ordered.append(Target(host, ports[0], apex, role, "prefix"))
            else:
                skipped.append({"host": host, "reason": "dns-missing", "origin": "prefix"})
                if show_unresolved:
                    ordered.append(Target(host, ports[0], apex, role, "prefix"))
        for host in ct_candidates:
            if any(item.host == host for item in ordered):
                continue
            status = statuses.get(host, DnsStatus.UNKNOWN)
            if _keep(status):
                ordered.append(Target(host, ports[0], apex, "product", "ct"))
            else:
                skipped.append({"host": host, "reason": "dns-missing", "origin": "ct"})
                if show_unresolved:
                    ordered.append(Target(host, ports[0], apex, "product", "ct"))

        cap = max_hosts if max_hosts > 0 else len(ordered)
        kept = ordered[:cap]
        omitted = ordered[cap:]
        for target in kept:
            for port in ports:
                add(Target(target.host, port, target.apex, target.role, target.origin))
        records.append(
            {
                "apex": apex,
                "ct_ok": ct_result.ok,
                "ct_cached": ct_result.cached,
                "ct_error": ct_result.error,
                "ct_names": len(ct_result.names) if ct_result.ok else 0,
                "ct_truncated": bool(ct_result.truncated),
                "product_candidates": len(ct_candidates) + sum(1 for _h, role in prefix_names if role == "product"),
                "selected": len(kept),
                "truncated": bool(omitted),
                "omitted": [item.host for item in omitted],
                "skipped_unresolved": len(skipped),
                "cap": None if max_hosts <= 0 else max_hosts,
            }
        )

    for host, apex in extras:
        for port in ports:
            add(Target(host, port, apex, "extra", "extra"))
    return targets, records


def _resolve_many(hosts: list[str], resolver: Resolver, workers: int) -> dict[str, DnsStatus]:
    unique = list(dict.fromkeys(hosts))
    if not unique:
        return {}

    def one(host: str) -> tuple[str, DnsStatus]:
        try:
            return host, resolver(host)
        except Exception:
            return host, DnsStatus.UNKNOWN

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, len(unique)))) as pool:
        return dict(pool.map(one, unique))
