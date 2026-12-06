---
name: qertain
description: Scan public TLS for post-quantum (PQC) hybrid ML-KEM readiness with the local qertain MCP tools. Use when the user asks whether a domain's product hosts negotiate X25519MLKEM768, or wants quantum-safe TLS evidence for a questionnaire.
---

# Qertain

Qertain runs on this machine. It checks public TLS for post-quantum (PQC) hybrid ML-KEM key exchange and quantum-safe readiness. Results are readiness evidence, not certification. Do not call the hosted scanner and do not send results anywhere except back to the user.

## Tools

- `scan_domain(domain, max_hosts=25, port=443, no_ct=false, timeout=12)` runs the passive product-surface scan. Use this when the user names a company domain and wants to know which hosts are hybrid and which are classical-only.
- `discover_hosts(domain, max_hosts=25, scan=true, timeout=12)` finds product hosts from the public certificate log and the prefixes www, app, api, login, auth, and sso. It never returns admin names, caps the list at 25, and rate-limits crt.sh. `scan` defaults to true. Say so when `certificate_log.status` is `failed` or `degraded`.

Both results include `passport_url` and the note `readiness evidence, not certification`. Mention that note when you summarize. Quote `evidence_sha256` when it is present. List `classical_only_hosts` explicitly.

The server is `qertain-mcp` (stdio). It makes no telemetry calls.
