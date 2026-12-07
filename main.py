import asyncio, os, time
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

app = FastAPI(title="Qertain PQC host scan", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST", "OPTIONS"],
                   allow_headers=["Content-Type"], max_age=600)

_ip_scans, _ip_reqs, _global = {}, {}, deque()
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
    global _active
    now, ip = time.monotonic(), client_ip(request)
    q = _window(_ip_reqs, ip, IP_WINDOW, now)
    if len(q) >= IP_REQS:
        return _err(429, "rate_limited", "Too many requests. Try again later.", retry_after=int(IP_WINDOW - (now - q[0])) + 1)
    q.append(now)
    try:
        domain, entered = scanner.normalise_domain(body.domain)
    except ScanError as e:
        return _err(e.status, e.code, e.message)

    hit = _cache.get(domain)
    if hit and now - hit[0] < DOMAIN_TTL:
        return {**hit[1], "cached": True, "cache_age_seconds": int(now - hit[0]), "retry_after": int(DOMAIN_TTL - (now - hit[0])) + 1}
    fut = _inflight.get(domain)
    if fut:                                        # same domain already being scanned: share it
        try:
            return {**(await asyncio.shield(fut)), "cached": False}
        except ScanError as e:
            return _err(e.status, e.code, e.message)

    sq = _window(_ip_scans, ip, IP_WINDOW, now)
    if len(sq) >= IP_SCANS:
        return _err(429, "rate_limited", "Scan limit reached (5 per 10 minutes). Try again later.", retry_after=int(IP_WINDOW - (now - sq[0])) + 1)
    while _global and now - _global[0] > 3600:
        _global.popleft()
    if len(_global) >= GLOBAL_PER_HOUR or _active >= MAX_INFLIGHT:
        return _err(503, "busy", "The scanner is busy. Try again in a minute.", retry_after=30)
    sq.append(now); _global.append(now)

    fut = asyncio.get_running_loop().create_future()
    _inflight[domain] = fut
    _active += 1
    try:
        result = await scanner.run_scan(domain, entered)
        if len(_cache) >= CACHE_MAX:
            for k in sorted(_cache, key=lambda k: _cache[k][0])[:CACHE_MAX // 4]:
                _cache.pop(k, None)
        _cache[domain] = (time.monotonic(), result)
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
        _inflight.pop(domain, None)
        if len(_ip_scans) > 5000:
            for k in [k for k, v in _ip_scans.items() if not v or now - v[-1] > IP_WINDOW]:
                _ip_scans.pop(k, None)
        if len(_ip_reqs) > 5000:
            for k in [k for k, v in _ip_reqs.items() if not v or now - v[-1] > IP_WINDOW]:
                _ip_reqs.pop(k, None)

