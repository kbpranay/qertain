# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Certificate Transparency names from crt.sh, with a disk cache and a delay.

crt.sh is public and sometimes slow. Queries are serialized, retried, and
cached. Names are not sent anywhere else.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from qertain import __version__

CT_URL = "https://crt.sh/?q={query}&output=json&exclude=expired"


@dataclass
class CtFetch:
    ok: bool
    names: set[str]
    cached: bool
    error: str | None = None
    raw_count: int = 0
    truncated: bool = False

_NAME_RE = re.compile(r'"name_value"\s*:\s*"((?:\\.|[^"\\])*)"')
MAX_CT_BYTES = 8_000_000


class RateLimiter:
    def __init__(self, min_interval: float, sleeper=time.sleep, clock=time.monotonic) -> None:
        self.min_interval = max(0.0, min_interval)
        self._sleeper = sleeper
        self._clock = clock
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            delay = self._next - now
            if delay > 0:
                self._sleeper(delay)
                now = self._clock()
            self._next = now + self.min_interval


def names_from_ct_text(text: str, apex: str, *, max_records: int = 20000) -> tuple[set[str], int, bool]:
    """Pull name_value entries out of a crt.sh JSON body, including a cut-off body."""
    names: set[str] = set()
    suffix = apex.lower()
    records = 0
    truncated = False
    for match in _NAME_RE.finditer(text):
        records += 1
        if records > max_records:
            truncated = True
            break
        try:
            raw = json.loads('"' + match.group(1) + '"')
        except json.JSONDecodeError:
            continue
        for item in str(raw).lower().split("\n"):
            name = item.strip().strip(".")
            if not name or "*" in name:
                continue
            if name == suffix or name.endswith("." + suffix):
                names.add(name)
    return names, records, truncated


def read_ct_body(response, max_bytes: int = MAX_CT_BYTES) -> tuple[str, bool]:
    blob = b""
    while len(blob) < max_bytes:
        chunk = response.read(min(65536, max_bytes - len(blob)))
        if not chunk:
            break
        blob += chunk
    truncated = len(blob) >= max_bytes
    # One extra read tells a full body (empty) from a body that filled the cap.
    if truncated:
        extra = response.read(1)
        truncated = bool(extra)
    return blob.decode("utf-8", errors="replace"), truncated


def names_from_ct_payload(payload: object, apex: str) -> set[str]:
    names: set[str] = set()
    if not isinstance(payload, list):
        return names
    suffix = apex.lower()
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("name_value") or "")
        for item in raw.lower().split("\n"):
            name = item.strip().strip(".")
            if not name or "*" in name:
                continue
            if name == suffix or name.endswith("." + suffix):
                names.add(name)
    return names


def _cache_path(cache_dir: Path, apex: str) -> Path:
    digest = hashlib.sha256(apex.encode("ascii")).hexdigest()
    return cache_dir / "ct" / f"{digest}.json"


def read_cache(cache_dir: Path | None, apex: str, ttl: float, now: float | None = None) -> CtFetch | None:
    if cache_dir is None:
        return None
    path = _cache_path(cache_dir, apex)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        fetched = float(data["fetched_at"])
        age_ok = (now if now is not None else time.time()) - fetched <= ttl
        if not age_ok:
            return None
        names = set(data.get("names") or [])
        return CtFetch(
            ok=bool(data.get("ok")),
            names=names,
            cached=True,
            error=data.get("error"),
            raw_count=int(data.get("raw_count") or len(names)),
            truncated=bool(data.get("truncated")),
        )
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None


def write_cache(cache_dir: Path | None, apex: str, result: CtFetch, now: float | None = None) -> None:
    if cache_dir is None:
        return
    path = _cache_path(cache_dir, apex)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "apex": apex,
                "fetched_at": now if now is not None else time.time(),
                "ok": result.ok,
                "error": result.error,
                "raw_count": result.raw_count,
                "truncated": result.truncated,
                "names": sorted(result.names),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def fetch_ct_names(
    apex: str,
    *,
    timeout: float = 60,
    attempts: int = 3,
    limiter: RateLimiter | None = None,
    cache_dir: Path | None = None,
    cache_ttl: float = 24 * 60 * 60,
    failure_ttl: float = 10 * 60,
    opener=None,
    sleeper=time.sleep,
) -> CtFetch:
    cached = read_cache(cache_dir, apex, cache_ttl)
    if cached is not None:
        return cached
    url = CT_URL.format(query=urllib.parse.quote(f"%.{apex}"))
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"qertain/{__version__} (+https://qertain.com)"},
    )
    open_url = opener or urllib.request.urlopen
    last_error = "crt.sh request failed"
    for attempt in range(1, attempts + 1):
        if limiter is not None:
            limiter.wait()
        try:
            with open_url(request, timeout=timeout) as response:
                text, cut = read_ct_body(response)
            names, records, record_cut = names_from_ct_text(text, apex)
            result = CtFetch(
                ok=True,
                names=names,
                cached=False,
                raw_count=records,
                truncated=cut or record_cut,
            )
            write_cache(cache_dir, apex, result)
            return result
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"[:200]
            if attempt < attempts:
                sleeper(5 * attempt)
    result = CtFetch(ok=False, names=set(), cached=False, error=last_error)
    write_cache(cache_dir, apex, result)
    # Failures expire sooner than successes. Rewrite fetched_at so the short TTL applies.
    if cache_dir is not None and failure_ttl < cache_ttl:
        path = _cache_path(cache_dir, apex)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["fetched_at"] = time.time() - (cache_ttl - failure_ttl)
            path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except (OSError, json.JSONDecodeError):
            pass
    return result
