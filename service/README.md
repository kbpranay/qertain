# Qertain scanner (free external PQC host scan)
FastAPI + system OpenSSL >= 3.5 (`openssl s_client`, passive TLS handshake on 443 only).
Deploy: Railway service `scanner` (project ae168e05-..., env production), /up tarball: run /tmp-style `tar czf` of this folder (excl .venv) and POST to backboard /up (see deploy notes in the chat).
Local test on a box with synthetic DNS: `RESOLVER=doh ALLOW_TEST_NET=1 .venv/bin/uvicorn main:app --port 8099` (never set these in production).
Env: ALLOWED_ORIGINS (comma list), PORT, SCANNER_PROXY_SECRET (optional).

Per-IP limits. Set `SCANNER_PROXY_SECRET` in the environment only; do not put the value in the repo or in logs. When it is non-empty and the request header `X-Qertain-Proxy-Secret` matches it, the limit key is `X-Qertain-Client-IP` (checked with `ipaddress`; IPv6 is keyed on the /64). A missing or invalid client IP falls back to the direct caller. If the env var is unset, those two headers are ignored and limiting is unchanged. If it is set but the secret header is wrong or missing, both headers and `X-Forwarded-For` are ignored and the key is the direct caller. The per-domain cache and the global caps (120 discovery scans per hour, 2 concurrent) stay as they are.
