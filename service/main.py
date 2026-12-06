import asyncio, hmac, ipaddress, os, time
from collections import deque
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import scanner
from scanner import ScanError

ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS",
           "https://qertain.com,https://www.qertain.com,https://landing-production-5b0cf80b.up.railway.app").split(",") if o.strip()]
IP_SCANS, IP_WINDOW = 5, 600          # fresh scans per IP per 10 min
IP_REQS = 60                          # any /scan request per IP per 10 min (cache hits, errors) - abuse bound
DOMAIN_TTL = 600                      # one fresh scan per domain per 10 min; cached result in between
GLOBAL_PER_HOUR, MAX_INFLIGHT, CACHE_MAX = 600, 6, 2000
# Opt-in product-host discovery (discover=1) touches many third-party hosts per request, so it gets its own, tighter limits.
D_IP_SCANS = 3                        # fresh discovery scans per IP per 10 min
D_DOMAIN_TTL = 1800                   # one fresh discovery scan per domain per 30 min; cached result in between
D_DEGRADED_TTL = 120                  # a degraded (crt.sh slow) result is only cached briefly so a retry can use the CT cache
D_GLOBAL_PER_HOUR, D_MAX_INFLIGHT = 120, 2
TRUTHY = {"1", "true", "yes", "on"}

app = FastAPI(title="Qertain PQC host scan", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST", "OPTIONS"],
                   allow_headers=["Content-Type"], max_age=600)

_ip_scans, _ip_reqs, _global = {}, {}, deque()
_ip_dscans, _d_global, _d_active = {}, deque(), 0
_cache = {}            # domain -> (ts, result)
_inflight = {}         # domain -> Future
_active = 0


def client_ip(req: Request) -> str:
    """Railway's edge overwrites X-Real-IP and X-Forwarded-For with the real client address (verified: client-sent values are discarded)."""
    ip = req.headers.get("x-real-ip")
    if not ip:
        xff = req.headers.get("x-forwarded-for", "")
        ip = xff.split(",")[0].strip() if xff else ""
    return ip or (req.client.host if req.client else "unknown")


def _direct_caller(req: Request) -> str:
    return req.client.host if req.client and req.client.host else "unknown"


def _trusted_client_key(raw: str | None) -> str | None:
    """Validated visitor address for per-IP limits. IPv6 is keyed on the /64. None if missing or invalid."""
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address):
        network = ipaddress.ip_network(f"{parsed}/64", strict=False)
        return f"{network.network_address}/64"
    return str(parsed)


def limit_ip(req: Request) -> str:
    """Per-IP limit key.

    SCANNER_PROXY_SECRET unset: same as client_ip (the X-Qertain headers are ignored).
    Secret set and X-Qertain-Proxy-Secret matches: X-Qertain-Client-IP, or the direct caller if that address is missing or invalid.
    Secret set but the header is wrong or missing: direct caller. X-Forwarded-For and both X-Qertain headers are ignored.
    """
    secret = os.environ.get("SCANNER_PROXY_SECRET") or ""
    if not secret:
        return client_ip(req)
    presented = req.headers.get("x-qertain-proxy-secret") or ""
    if presented and hmac.compare_digest(presented, secret):
        key = _trusted_client_key(req.headers.get("x-qertain-client-ip"))
        if key is not None:
            return key
    return _direct_caller(req)


def _window(d, key, window, now):
    q = d.setdefault(key, deque())
    while q and now - q[0] > window:
        q.popleft()
    return q


def _err(status, code, message, **extra):
    headers = {"Retry-After": str(extra["retry_after"])} if "retry_after" in extra else None
    return JSONResponse({"error": code, "message": message, **extra}, status_code=status, headers=headers)


class ScanRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=300)
    discover: bool = False                # opt-in: also discover and scan product hosts (app/api/login/...). Default: current scan.


@app.exception_handler(RequestValidationError)
async def _validation(_, __):
    return _err(400, "invalid_request", 'Send JSON like {"domain": "example.com"}.')


@app.middleware("http")
async def _limits(request: Request, call_next):
    if int(request.headers.get("content-length") or 0) > 2048:
        return _err(413, "too_large", "Request too large.")
    resp = await call_next(request)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.get("/health")
async def health():
    v, mlkem = scanner.openssl_info()
    return {"status": "ok" if mlkem else "degraded", "openssl": v, "x25519mlkem768": mlkem}


@app.post("/scan")
async def scan(body: ScanRequest, request: Request):
    global _active, _d_active
    now, ip = time.monotonic(), limit_ip(request)
    discover = body.discover or request.query_params.get("discover", "").lower() in TRUTHY
    q = _window(_ip_reqs, ip, IP_WINDOW, now)
    if len(q) >= IP_REQS:
        return _err(429, "rate_limited", "Too many requests. Try again later.", retry_after=int(IP_WINDOW - (now - q[0])) + 1)
    q.append(now)
    try:
        domain, entered = scanner.normalise_domain(body.domain)
    except ScanError as e:
        return _err(e.status, e.code, e.message)

    key = domain + "|discover" if discover else domain       # default scans keep their original cache/inflight key
    ttl = D_DOMAIN_TTL if discover else DOMAIN_TTL
    hit = _cache.get(key)
    if hit and now - hit[0] < (D_DEGRADED_TTL if hit[1].get("discovery", {}).get("degraded") else ttl):
        life = D_DEGRADED_TTL if hit[1].get("discovery", {}).get("degraded") else ttl
        return {**hit[1], "cached": True, "cache_age_seconds": int(now - hit[0]), "retry_after": int(life - (now - hit[0])) + 1}
    fut = _inflight.get(key)
    if fut:                                        # same domain already being scanned: share it
        try:
            return {**(await asyncio.shield(fut)), "cached": False}
        except ScanError as e:
            return _err(e.status, e.code, e.message)

    sq = _window(_ip_dscans if discover else _ip_scans, ip, IP_WINDOW, now)
    quota = D_IP_SCANS if discover else IP_SCANS
    if len(sq) >= quota:
        msg = f"Discovery scan limit reached ({D_IP_SCANS} per 10 minutes). Try again later." if discover else "Scan limit reached (5 per 10 minutes). Try again later."
        return _err(429, "rate_limited", msg, retry_after=int(IP_WINDOW - (now - sq[0])) + 1)
    while _global and now - _global[0] > 3600:
        _global.popleft()
    while _d_global and now - _d_global[0] > 3600:
        _d_global.popleft()
    if len(_global) >= GLOBAL_PER_HOUR or _active >= MAX_INFLIGHT or (discover and (len(_d_global) >= D_GLOBAL_PER_HOUR or _d_active >= D_MAX_INFLIGHT)):
        return _err(503, "busy", "The scanner is busy. Try again in a minute.", retry_after=30)
    sq.append(now); _global.append(now)
    if discover:
        _d_global.append(now); _d_active += 1

    fut = asyncio.get_running_loop().create_future()
    _inflight[key] = fut
    _active += 1
    try:
        result = await (scanner.run_scan(domain, entered, discover=True) if discover else scanner.run_scan(domain, entered))
        if len(_cache) >= CACHE_MAX:
            for k in sorted(_cache, key=lambda k: _cache[k][0])[:CACHE_MAX // 4]:
                _cache.pop(k, None)
        _cache[key] = (time.monotonic(), result)
        fut.set_result(result)
        return {**result, "cached": False}
    except ScanError as e:
        fut.set_exception(e); fut.exception()
        sq.pop()                                   # failed lookups don't burn the user's scan quota
        return _err(e.status, e.code, e.message)
    except Exception:
        err = ScanError("scan_failed", "The scan failed. Please try again.", 500)
        fut.set_exception(err); fut.exception()
        return _err(500, "scan_failed", err.message)
    finally:
        _active -= 1
        if discover:
            _d_active -= 1
        _inflight.pop(key, None)
        if len(_ip_scans) > 5000:
            for k in [k for k, v in _ip_scans.items() if not v or now - v[-1] > IP_WINDOW]:
                _ip_scans.pop(k, None)
        if len(_ip_dscans) > 5000:
            for k in [k for k, v in _ip_dscans.items() if not v or now - v[-1] > IP_WINDOW]:
                _ip_dscans.pop(k, None)
        if len(_ip_reqs) > 5000:
            for k in [k for k, v in _ip_reqs.items() if not v or now - v[-1] > IP_WINDOW]:
                _ip_reqs.pop(k, None)
