# Qertain scanner (free external PQC host scan)
FastAPI + system OpenSSL >= 3.5 (`openssl s_client`, passive TLS handshake on 443 only).
Deploy: Railway service `scanner` (project ae168e05-..., env production), /up tarball: run /tmp-style `tar czf` of this folder (excl .venv) and POST to backboard /up (see deploy notes in the chat).
Local test on a box with synthetic DNS: `RESOLVER=doh ALLOW_TEST_NET=1 .venv/bin/uvicorn main:app --port 8099` (never set these in production).
Env: ALLOWED_ORIGINS (comma list), PORT.
