# Security

## Reporting a vulnerability

Report vulnerabilities privately with GitHub private vulnerability reporting. Open a draft security advisory:

https://github.com/kbpranay/qertain/security/advisories/new

You can also use **Security** → **Advisories** → **Report a vulnerability** on this repository. That path keeps the report off the public issue tracker until a fix is ready. Include the version or commit, what you expected, and what you observed.

Please do not file a vulnerability in a public issue.

## Supported versions

Security fixes land on the latest `main`. The current release line is 0.2.x (package version 0.2.0). Older snapshots are not maintained as separate branches.

## Scope

Scans are passive TLS handshakes only. The command-line tool and the hosted scanner connect to public HTTPS names the way a client does and record what was negotiated. They do not authenticate to the target or try to change it.

Results are readiness evidence, not a certification.
