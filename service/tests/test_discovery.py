"""Offline tests for opt-in product-host discovery. No network: DNS, CT and handshakes are stubbed."""
import asyncio, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from fastapi.testclient import TestClient

import main, scanner

D = "example.com"


def host(h, status="pq_hybrid", tls="TLSv1.3", group="X25519MLKEM768"):
    return {"host": h, "status": status, "negotiated_group": group, "tls_version": tls, "cert_key_algorithm": "RSA",
            "cert_key_size": 2048, "cert_issuer": "X", "cert_signature_algorithm": "sha256", "cert_not_after": "2027-01-01T00:00:00Z",
            "cert_trusted": True, "cdn": None, "error": None if status != "unreachable" else "timeout", "note": None}


def test_ct_filter_keeps_product_hosts_drops_admin_wildcard_dev():
    names = ["app.example.com", "admin.example.com", "api-admin.example.com", "login.example.com", "dev-api.example.com",
             "staging.example.com", "blog.example.com", "api2.example.com", "sso.eu.example.com", "x.app.example.com",
             "app.example.com", "evil.com", "BAD_label.example.com"]
    got = scanner.ct_product_hosts(D, names)
    assert got == ["app.example.com", "api2.example.com", "login.example.com", "sso.eu.example.com"]
    assert not any("admin" in h or "dev" in h or "staging" in h for h in got)
    assert len(got) == len(set(got))


def test_summary_line_gap():
    hosts = [host(D), host("www." + D), host("app." + D, "classical_only", "TLSv1.2", "secp256r1"),
             host("api." + D), host("login." + D, "classical_only", "TLSv1.3", "X25519"), host("sso." + D, "unreachable", None, None)]
    d = scanner.discovery_summary(D, hosts)
    assert d["line"] == "Homepage is PQ-ready, but 2 of 3 product hosts are classical-only."
    assert d["gap"] and d["product_unreachable"] == 1


def test_summary_line_no_gap_and_none():
    assert "all 2 product hosts" in scanner.discovery_summary(D, [host(D), host("app." + D), host("api." + D)])["line"]
    assert "No separate product hosts" in scanner.discovery_summary(D, [host(D)])["line"]
    assert scanner.discovery_summary(D, [host(D, "classical_only")])["line"].startswith("Homepage is classical-only")


@pytest.fixture()
def stubbed(monkeypatch):
    calls = {"hs": [], "ct": 0}

    async def fake_resolve(h):
        if h.startswith("qs-") or h.startswith("nx"):
            return scanner.Resolved(nx=True)
        return scanner.Resolved(["93.184.216.34"])

    async def fake_scan_host(h, res, retry_timeout=False, classical_fallback=True):
        assert retry_timeout and not classical_fallback        # discovery: one retry on timeout, no extra ClientHello fallback
        calls["hs"].append(h)
        return host(h, "classical_only", "TLSv1.2", "secp256r1") if h.startswith("app.") else host(h)

    async def fake_ct(domain):
        calls["ct"] += 1
        return ["app." + domain, "api." + domain, "admin." + domain, "billing." + domain, "auth.us." + domain], "ok"

    monkeypatch.setattr(scanner, "resolve", fake_resolve)
    monkeypatch.setattr(scanner, "scan_host", fake_scan_host)
    monkeypatch.setattr(scanner, "ct_lookup", fake_ct)
    monkeypatch.setattr(scanner, "DISCOVER_GAP", 0)
    monkeypatch.delenv("SCANNER_PROXY_SECRET", raising=False)
    for d in (main._cache, main._inflight, main._ip_scans, main._ip_dscans, main._ip_reqs):
        d.clear()
    main._global.clear(); main._d_global.clear()
    main._u_scans.clear(); main._u_dscans.clear()
    return calls


def test_discovery_result_shape(stubbed):
    c = TestClient(main.app)
    r = c.post("/scan", json={"domain": D, "discover": True}).json()
    assert r["discover"] is True and r["host_count"] == len(r["hosts"])
    assert r["discovery"]["summary_line"].startswith("Homepage is PQ-ready, but 1 of ")
    names = [h["host"] for h in r["hosts"]]
    assert names[0] == D and "admin." + D not in names and len(names) <= 25
    assert "auth.us." + D in names
    for k in ("domain", "scanned_at", "method", "summary", "hosts", "duration_ms", "disclaimer", "cached"):
        assert k in r
    assert max(1, len(stubbed["hs"])) == len(set(stubbed["hs"]))     # one handshake per host


def test_default_unchanged_and_no_discover_fields(stubbed, monkeypatch):
    async def fake_scan_host(h, res):
        return host(h)
    monkeypatch.setattr(scanner, "scan_host", fake_scan_host)
    r = TestClient(main.app).post("/scan", json={"domain": D}).json()
    assert "discover" not in r and "host_count" not in r and "discovery" not in r
    assert stubbed["ct"] == 0
    assert [h["host"] for h in r["hosts"]] == [D] + [f"{p}.{D}" for p in scanner.PREFIXES][:scanner.MAX_HOSTS - 1]   # unchanged


def test_discovery_limits(stubbed):
    c = TestClient(main.app, headers={"x-real-ip": "1.2.3.4"})
    assert c.post("/scan", json={"domain": D, "discover": True}).status_code == 200
    again = c.post("/scan", json={"domain": D, "discover": True}).json()      # per-domain: cached for 30 min
    assert again["cached"] is True and stubbed["ct"] == 1
    for i in range(2):
        assert c.post("/scan", json={"domain": f"site{i}.com", "discover": True}).status_code == 200
    r = c.post("/scan", json={"domain": "site9.com", "discover": True})        # per-IP: 3 fresh discovery scans / 10 min
    assert r.status_code == 429 and r.json()["error"] == "rate_limited"
    assert c.post("/scan", json={"domain": "site9.com"}).status_code == 200    # default scans have their own quota


def test_query_param_and_bad_value(stubbed):
    c = TestClient(main.app)
    assert c.post("/scan?discover=1", json={"domain": D}).json()["discover"] is True
    assert c.post("/scan", json={"domain": D, "discover": "maybe"}).status_code == 400


def test_ct_timeout_degrades(monkeypatch):
    monkeypatch.setattr(scanner, "DISCOVER_CT_WAIT", 0.05)
    monkeypatch.setattr(scanner, "_ct_fetch_sync", lambda d: __import__("time").sleep(0.5) or ["app." + d])
    scanner._ct_cache.clear(); scanner._ct_tasks.clear()
    async def go():
        names, st = await scanner.ct_lookup(D)
        assert (names, st) == ([], "timeout")
        await asyncio.sleep(0.8)                        # background fetch finishes and fills the cache for the retry
        return await scanner.ct_lookup(D)
    assert asyncio.run(go()) == (["app." + D], "cached")


SECRET = "test-secret"


def _discover(client, domain, headers=None):
    return client.post("/scan", json={"domain": domain, "discover": True}, headers=headers or {})


def _peer_client(host):
    """TestClient with a chosen socket peer. This Starlette build hardcodes client to testclient."""
    app = main.app

    async def wrapped(scope, receive, send):
        scope = dict(scope)
        scope["client"] = (host, 12345)
        await app(scope, receive, send)

    return TestClient(wrapped)


def test_trusted_proxy_splits_visitor_buckets(stubbed, monkeypatch):
    monkeypatch.setenv("SCANNER_PROXY_SECRET", SECRET)
    c = TestClient(main.app)
    for i, ip in enumerate(("203.0.113.10", "203.0.113.20")):
        headers = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": ip}
        for n in range(3):
            assert _discover(c, f"a{i}-{n}.com", headers).status_code == 200
        blocked = _discover(c, f"a{i}-over.com", headers)
        assert blocked.status_code == 429 and blocked.json()["error"] == "rate_limited"
    # Same /64 shares one bucket; a different /64 does not.
    v6 = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "2001:db8:1:2::1"}
    for n in range(3):
        assert _discover(c, f"v6-{n}.com", v6).status_code == 200
    other = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "2001:db8:1:2::abcd"}
    assert _discover(c, "v6-over.com", other).status_code == 429
    nxt = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "2001:db8:1:3::1"}
    assert _discover(c, "v6-next.com", nxt).status_code == 200


def test_untrusted_same_real_ip_shares_bucket_across_edge_peers(stubbed, monkeypatch):
    monkeypatch.setenv("SCANNER_PROXY_SECRET", SECRET)
    headers = {
        "X-Real-IP": "203.0.113.10",
        "X-Forwarded-For": "198.51.100.9, 104.28.1.1",
        "X-Qertain-Proxy-Secret": "nope",
        "X-Qertain-Client-IP": "198.51.100.50",
    }
    for i, peer in enumerate(("104.28.0.1", "104.28.4.8", "104.28.9.9")):
        assert _discover(_peer_client(peer), f"edge-{i}.com", headers).status_code == 200
    blocked = _discover(_peer_client("104.28.2.2"), "edge-over.com", headers)
    assert blocked.status_code == 429 and blocked.json()["error"] == "rate_limited"
    # A different Railway client IP is its own bucket. IPv6 /64 addresses share one.
    assert _discover(_peer_client("104.28.3.3"), "edge-other.com", {"X-Real-IP": "203.0.113.11"}).status_code == 200
    for n in range(3):
        assert _discover(_peer_client(f"104.28.5.{n + 1}"), f"edge-v6-{n}.com", {"X-Real-IP": f"2001:db8:9:9::{n + 1}"}).status_code == 200
    assert _discover(_peer_client("104.28.5.9"), "edge-v6-over.com", {"X-Real-IP": "2001:db8:9:9::abcd"}).status_code == 429
    assert _discover(_peer_client("104.28.6.6"), "edge-v6-next.com", {"X-Real-IP": "2001:db8:9:a::1"}).status_code == 200


def test_untrusted_xff_uses_rightmost_public_hop(stubbed):
    shared = {"X-Forwarded-For": "8.8.8.8, 10.0.0.1"}
    for n in range(3):
        assert _discover(_peer_client(f"104.28.1.{n + 1}"), f"xff-{n}.com", shared).status_code == 200
    # The private hop on the right is skipped, so this is the same 8.8.8.8 bucket.
    same = _discover(_peer_client("104.28.1.9"), "xff-over.com", {"X-Real-IP": "8.8.8.8"})
    assert same.status_code == 429
    other = {"X-Forwarded-For": "8.8.8.8, 1.1.1.1"}
    assert _discover(_peer_client("104.28.9.9"), "xff-other.com", other).status_code == 200


def test_invalid_client_ip_falls_back_to_caller(stubbed, monkeypatch):
    monkeypatch.setenv("SCANNER_PROXY_SECRET", SECRET)
    c = TestClient(main.app)
    for n, raw in enumerate(("not-an-ip", "999.1.1.1", "")):
        headers = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": raw, "X-Forwarded-For": f"203.0.113.{n + 1}"}
        assert _discover(c, f"badip-{n}.com", headers).status_code == 200
    blocked = _discover(c, "badip-over.com", {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "nope"})
    assert blocked.status_code == 429
    # A valid visitor address is its own bucket, not the caller fallback.
    ok = _discover(c, "visitor.com", {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "203.0.113.50"})
    assert ok.status_code == 200


def test_unset_secret_ignores_proxy_headers(stubbed, monkeypatch):
    monkeypatch.delenv("SCANNER_PROXY_SECRET", raising=False)
    c = TestClient(main.app)
    for n, ip in enumerate(("203.0.113.10", "203.0.113.20", "2001:db8::1")):
        headers = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": ip}
        assert _discover(c, f"unset-{n}.com", headers).status_code == 200
    blocked = _discover(c, "unset-over.com", {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "203.0.113.99"})
    assert blocked.status_code == 429 and blocked.json()["error"] == "rate_limited"


def test_untrusted_global_cap_spares_trusted(stubbed, monkeypatch):
    assert main.UNTRUSTED_DISCOVER_PER_HOUR == 30
    assert main.UNTRUSTED_SCAN_PER_HOUR == 120
    monkeypatch.setattr(main, "UNTRUSTED_DISCOVER_PER_HOUR", 2)
    monkeypatch.setenv("SCANNER_PROXY_SECRET", SECRET)
    for i in range(2):
        assert _discover(_peer_client(f"104.28.8.{i + 1}"), f"gcap-{i}.com", {"X-Real-IP": f"9.9.9.{i + 1}"}).status_code == 200
    blocked = _discover(_peer_client("104.28.8.9"), "gcap-over.com", {"X-Real-IP": "9.9.9.9"})
    assert blocked.status_code == 503 and blocked.json()["error"] == "busy"
    trusted = {"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "203.0.113.80"}
    assert _discover(_peer_client("104.28.8.9"), "gcap-trusted.com", trusted).status_code == 200

    async def plain(h, res, retry_timeout=False, classical_fallback=True):
        return host(h)
    monkeypatch.setattr(scanner, "scan_host", plain)
    monkeypatch.setattr(main, "UNTRUSTED_SCAN_PER_HOUR", 1)
    c = TestClient(main.app)
    assert c.post("/scan", json={"domain": "norm-1.com"}, headers={"X-Real-IP": "9.9.8.1"}).status_code == 200
    again = c.post("/scan", json={"domain": "norm-2.com"}, headers={"X-Real-IP": "9.9.8.2"})
    assert again.status_code == 503 and again.json()["error"] == "busy"
    ok = c.post("/scan", json={"domain": "norm-trusted.com"}, headers={"X-Qertain-Proxy-Secret": SECRET, "X-Qertain-Client-IP": "203.0.113.81"})
    assert ok.status_code == 200
