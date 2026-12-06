# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
import json

from qertain.ct import RateLimiter, fetch_ct_names, names_from_ct_payload
from qertain.discover import discover
from qertain.dns import DnsStatus
from qertain.hosts import is_ct_product_name


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self._payload).encode()


def test_ct_product_filter_matches_surface_rules():
    assert is_ct_product_name("api.example.com", "example.com")
    assert is_ct_product_name("login2.example.com", "example.com")
    assert not is_ct_product_name("www.example.com", "example.com")
    assert not is_ct_product_name("api.eu.example.com", "example.com")
    assert not is_ct_product_name("example.com", "example.com")
    payload = [
        {"name_value": "*.example.com\napi.example.com\nwww.example.com\nother.example.com"},
        {"name_value": "login.example.com"},
    ]
    names = names_from_ct_payload(payload, "example.com")
    assert names == {"api.example.com", "www.example.com", "other.example.com", "login.example.com"}


def test_cap_keeps_homepage_and_drops_the_rest():
    def resolver(host):
        return DnsStatus.FOUND

    def ct(_apex):
        from qertain.ct import CtFetch

        return CtFetch(
            ok=True,
            names={"api.example.com", "login.example.com", "sso.example.com", "auth.example.com"},
            cached=False,
            raw_count=4,
        )

    targets, records = discover(
        ["example.com"],
        resolver=resolver,
        max_hosts=2,
        ct_fetcher=ct,
        no_cache=True,
    )
    hosts = [item.host for item in targets]
    assert hosts[0] == "example.com"
    assert hosts[1] == "www.example.com"
    assert "api.example.com" not in hosts
    assert records[0]["truncated"] is True
    assert "api.example.com" in records[0]["omitted"]


def test_missing_dns_is_skipped_and_unknown_is_kept():
    def resolver(host):
        if host.startswith("api."):
            return DnsStatus.MISSING
        if host.startswith("login."):
            return DnsStatus.UNKNOWN
        return DnsStatus.FOUND

    targets, records = discover(
        ["example.com"],
        prefixes=("www", "api", "login"),
        resolver=resolver,
        no_ct=True,
        max_hosts=10,
    )
    hosts = [item.host for item in targets]
    assert "api.example.com" not in hosts
    assert "login.example.com" in hosts
    assert records[0]["skipped_unresolved"] == 1


def test_ct_cache_and_rate_limit(tmp_path):
    calls = {"n": 0}

    def opener(request, timeout):
        calls["n"] += 1
        return _Json([{"name_value": "api.example.com"}])

    class _Json:
        def __init__(self, payload):
            self.payload = json.dumps(payload).encode()
            self._sent = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _n=None):
            if self._sent:
                return b""
            self._sent = True
            return self.payload

    # urlopen is used as a context manager via open_url(request, timeout)
    def open_url(request, timeout=60):
        calls["n"] += 1
        return _Json([{"name_value": "api.example.com"}])

    first = fetch_ct_names("example.com", cache_dir=tmp_path, opener=open_url, limiter=RateLimiter(0), attempts=1)
    second = fetch_ct_names("example.com", cache_dir=tmp_path, opener=open_url, limiter=RateLimiter(0), attempts=1)
    assert first.ok and "api.example.com" in first.names
    assert second.cached is True
    assert calls["n"] == 1

    slept = []
    clock = {"now": 0.0}

    def sleeper(seconds):
        slept.append(seconds)
        clock["now"] += seconds

    limiter = RateLimiter(2, sleeper=sleeper, clock=lambda: clock["now"])
    limiter.wait()
    limiter.wait()
    assert slept == [2]
