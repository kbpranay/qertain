# Qertain

![Live qertain scan of qertain.com](https://raw.githubusercontent.com/kbpranay/qertain/main/docs/demo.gif)

Check whether your public TLS endpoints use post-quantum (hybrid ML-KEM / X25519MLKEM768) key exchange, and get readiness evidence for security questionnaires: CLI, GitHub Action and MCP server.

```bash
pip install "git+https://github.com/kbpranay/qertain.git"
```

Qertain scans the public TLS names a customer actually uses and writes evidence you can attach to a security questionnaire. It checks whether those servers negotiate a hybrid post-quantum key exchange. It does not certify anything, and it does not need an account.

Want a shareable PQC Passport for your customers? [Get your Qertain Passport](https://qertain.com/?utm_source=github&utm_medium=readme&utm_campaign=exp-006)

## Hosted scanner

[`service/`](service/) is the hosted free scanner behind [qertain.com](https://qertain.com/?utm_source=github&utm_medium=readme&utm_campaign=exp-006). What it returns is readiness evidence, not a certification.

## How it works

A bank's questionnaire is rarely about the marketing homepage. The homepage often sits behind a CDN that already speaks a hybrid post-quantum handshake. The login page, the API, and the SSO host are separate machines, and those are the ones that still use classical key exchange.

You give Qertain a company domain. It looks up the usual product names (`www`, `app`, `api`, `login`, `auth`, `sso`, and a few more) and asks the public certificate-transparency logs for the same kind of name. It then connects to each one the way a browser does and records what was negotiated. The first line of the report is the contrast, for example:

```text
Homepage is PQ-ready, but 4 of 9 product hosts are classical-only.
```

That line is readiness evidence. It is not a letter that says the vendor is done, and it is not a finding that the vendor failed an audit. A CDN in front of the homepage can hide the origin. Certificate logs can miss a host, or include a customer's name. Internal systems, keys at rest, and HSMs are invisible from here.

No signup is required. The command-line tool and the GitHub Action run on your own runner. Nothing in this repository phones home.

## What this is not

Other open-source tools already answer "does this one TLS port speak a hybrid group?" Qertain is aimed at the questionnaire that follows.

* **[pqaudit](https://github.com/YasogaN/pqaudit)** (Apache-2.0) completes a real handshake with rustls, scores the endpoint from 0 to 100 against NIST IR 8547, CNSA 2.0, and FIPS 140-3, and can enumerate cipher suites, detect a HelloRetryRequest, and emit SARIF and a CBOM. You name the endpoints. It does not discover the product surface, and it does not write a hashed evidence file mapped to the vendor questions below.
* **[pqdoctor-action](https://github.com/Kalyan-Deva/pqdoctor-action)** (MIT scripts; the pqdoctor program itself is closed source and installed from npm) scans hosts you list, explains why a host is not post-quantum, checks ML-DSA certificate readiness, and can comment on a pull request or fail when a host regresses. Inventory, including certificate transparency, is a separate pqdoctor command. A fleet dashboard needs a token. Qertain does not install a closed-source binary and does not ask for a token.
* **[kemprobe](https://github.com/mhammaddiranyeng-cell/kemprobe)** (Apache-2.0) inventories TLS, SSH, SMTP, MQTT, Modbus-TLS, and OPC UA. Its TLS probe sends a ClientHello and stops at HelloRetryRequest, and it can write a CycloneDX CBOM. Qertain completes ordinary OpenSSL handshakes on the public HTTPS names of a product. It does not scan industrial protocols.

Qertain does not score an endpoint out of 100. A score implies a certification this scan cannot make.

## Install

Python 3.10 or newer, and OpenSSL 3.5 or newer. OpenSSL 3.0 cannot offer `X25519MLKEM768`, and using it would report post-quantum servers as classical-only. The tool refuses to scan in that case.

```bash
pip install "git+https://github.com/kbpranay/qertain.git"
script/ensure_openssl.sh          # builds the pinned OpenSSL 3.5.9 if you need it
export QERTAIN_OPENSSL="$HOME/.local/qertain/openssl-3.5.9/bin/openssl"
qertain scan example.com
```

From a checkout of this repository, `pip install .` installs the same package.

`script/ensure_openssl.sh` downloads the OpenSSL 3.5.9 tarball, checks SHA-256 `603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a`, and builds it. The GitHub Action runs the same script.

This package is not published to PyPI. The Action is not listed on the GitHub Marketplace.

## Usage

```bash
qertain scan example.com
qertain scan example.com --max-hosts 40 --format json --json report.json
qertain scan example.com --evidence qertain-evidence.json
qertain evidence verify qertain-evidence.json
qertain scan example.com --fail-on classical
qertain scan example.com --baseline qertain-evidence.json --fail-on regression
qertain scan example.com --no-ct --hosts vpn.example.com --port 443
```

`--max-hosts` caps discovered names per domain (default 25). `0` removes the cap. `--no-ct` skips certificate transparency. `--no-expand` scans only the names you typed. `--exclude` drops names matching a regular expression. Non-production names (`staging`, `dev`, `sandbox`, and similar) are skipped unless you pass `--include-nonprod`.

Exit status is `0` unless `--fail-on` matches. `classical` fails when a host answered with only a classical key exchange. `error` fails when a host could not be scanned. `regression` fails when a host in the baseline was PQ-ready and is not now. `any` is all three. The default is `none`.

## Evidence

`--evidence` writes `qertain.evidence.v1` JSON meant to be attached to a questionnaire and, later, imported by a Qertain PQC Passport. The file contains:

* the tool version and the OpenSSL version string, including the library version
* the command and arguments
* how the hybrid test was performed
* discovery notes (certificate-transparency result, cap, names that were left out)
* the headline, counts, and any regressions
* every host, with each handshake's parsed result and the raw OpenSSL text
* quotes and questions from the two documents below, each with what this scan can and cannot show
* `content_sha256`

`content_sha256` is the SHA-256 of the file's data with that field removed, serialized as UTF-8 JSON (`indent=2`, `sort_keys=true`, `ensure_ascii=false`, one trailing newline). It detects edits. It does not mean a later scan will see the same handshake. Check it with `qertain evidence verify`.

The schema is [`schema/qertain-evidence-v1.schema.json`](schema/qertain-evidence-v1.schema.json).

The vendor publication does not number its questions. Qertain does not invent question numbers or a count of questions in that document. Each mapping has a stable `id` for import, the section title, and the question or sentence as published.

Sources, quoted in the evidence file:

* NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, October 2026. [doi:10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547). In particular section 4.2 (TLS 1.3 and hybrid ML-KEM key exchange), section 4.1.2 (ML-KEM-768 as the recommended default parameter set, and harvest-now-decrypt-later for key establishment), section 3.2.1 (the definition of a hybrid key-establishment mode), and section 4.1.1 (quantum-vulnerable signatures deprecated after 2030 and disallowed after 2035).
* *Post-quantum questions to ask your vendors*, ASD's ACSC in partnership with CISA and NSA. First published July 2026, last updated November 2026. [cyber.gov.au](https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors) and [CISA](https://www.cisa.gov/resources-tools/resources/post-quantum-questions-ask-your-vendors).

NIST IR 8547 does not name the TLS group `X25519MLKEM768`. Seeing that group negotiated is evidence of a hybrid of X25519 and ML-KEM-768, which is the parameter set NIST recommends as the default. It is not a NIST certification of the TLS construction.

## GitHub Action

The Action is composite and lives at the root of this repository (`action.yml`). It installs OpenSSL 3.5 if the runner does not have it, runs the CLI, writes the job summary, the evidence file, SARIF, and a shields.io badge (`qertain-badge.json` plus an SVG). On a pull request it posts one comment and updates that comment on later runs. No Qertain account and no token beyond `GITHUB_TOKEN`.

A host that was PQ-ready in the baseline and is not now is called out in the comment and the summary. The baseline is `qertain-baseline.json` if that file is in the checkout. If it is not, the Action downloads the newest Actions artifact named `qertain-baseline`. The workflow below uploads that artifact at the end of the job, so the next run can see a regression. `fail-on: warn` (the default) reports the regression and still lets the job pass. Set `fail-on: regression` to fail the job.

```yaml
name: PQC readiness
on:
  pull_request:
  workflow_dispatch:
permissions:
  contents: read
  pull-requests: write
  actions: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kbpranay/qertain@v0.2.0
        with:
          domains: example.com
          fail-on: warn
          pr-comment: "true"
          baseline: qertain-baseline.json
          baseline-artifact: qertain-baseline
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: qertain-baseline
          path: |
            qertain-evidence.json
            qertain-results.json
            qertain-badge.json
            qertain-badge.svg
```

Set `sarif-upload: "true"` and add `security-events: write` when you want GitHub code scanning to ingest the SARIF 2.1.0 file. The same workflow is checked in as [`.github/workflows/pqc-scan.yml`](.github/workflows/pqc-scan.yml).

The badge JSON is a [shields.io endpoint](https://shields.io/endpoint) document. This repository does not host the badge for you.

## Use with coding agents (MCP)

`qertain-mcp` is a stdio MCP server. It runs the scan on the agent's machine. It does not call the hosted scanner, and it does not send telemetry. The only network is the TLS handshakes and the public crt.sh certificate log. Each result includes a Passport link and the note that this is readiness evidence, not certification.

```bash
pip install "qertain[mcp] @ git+https://github.com/kbpranay/qertain.git@v0.2.0"
```

<!-- mcp-name: com.qertain/qertain -->

The same server is packaged for the MCP Registry as `com.qertain/qertain`. The registry entry points at a public GitHub release asset, `qertain-0.2.0.mcpb` (an MCP bundle). Clients that install from the registry download that file and check its SHA-256. The bundle runs the server with uv over stdio. It is not a hosted remote, and it is not on PyPI.

Two tools: `scan_domain` (the passive product-surface scan) and `discover_hosts` (crt.sh plus `www`, `app`, `api`, `login`, `auth`, and `sso`, at most 25 names, never `admin`). `qertain mcp` starts the same server.

Claude Code:

```bash
claude mcp add qertain -- qertain-mcp
```

Cursor, in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "qertain": {
      "command": "qertain-mcp"
    }
  }
}
```

Claude Desktop, Windsurf, and other clients use the same shape:

```json
{
  "mcpServers": {
    "qertain": {
      "command": "qertain-mcp",
      "args": []
    }
  }
}
```

Example prompt: "Use qertain to scan example.com and tell me which product hosts are still classical-only. Remind me this is readiness evidence, not certification."

See [skills/qertain/SKILL.md](skills/qertain/SKILL.md) for when to call each tool.

## Methodology

For each selected host and port (443 unless you change it):

1. One default `openssl s_client` handshake. OpenSSL 3.5 offers hybrid groups first.
2. One handshake that offers only `X25519MLKEM768`, then only `SecP256r1MLKEM768`, then only `SecP384r1MLKEM1024`.
3. One handshake that offers only classical groups: `X25519:secp256r1:secp384r1:secp521r1:ffdhe2048`.
4. One handshake limited to TLS 1.3.

A hybrid group counts only when that dedicated handshake completes (a leaf certificate was received and the cipher is not `NONE`) and the negotiated group name contains the group that was offered. That is the same rule as the original probe. The default handshake is reported separately, because a server can prefer a classical group and still accept a hybrid when it is the only choice.

The leaf certificate is read with `openssl x509 -text`: public-key algorithm and size, signature algorithm, issuer, not-after, and days remaining. Each host gets a timestamp.

Classification:

| Status | Meaning |
| --- | --- |
| PQC-ready (`hybrid`) | At least one of the three hybrid groups was negotiated. |
| classical-only | A handshake completed and none of the hybrid probes succeeded. |
| unreachable | DNS failure, timeout, or a handshake that did not complete. This is not treated as classical. |

Discovery, before any handshake:

* The apex is always included. `www` is treated as part of the homepage.
* The other prefixes (`app`, `api`, `login`, `auth`, `portal`, `my`, `sso`, `platform`, `console`, `id`) are included when DNS says they exist.
* Certificate transparency is queried at crt.sh (`%.domain`, JSON, expired certificates excluded), then filtered to a single product label (`api`, `login`, `sso`, `auth`, and the same family of names). Wildcards are dropped. Sandbox and staging names are dropped unless `--include-nonprod` is set.
* Names that do not resolve are skipped, not marked classical. If the resolver fails rather than returning NXDOMAIN, the name is still scanned.
* crt.sh calls are at least two seconds apart, retried, and cached under `~/.cache/qertain` for 24 hours. A response is read up to 8 MiB; a larger log is marked truncated and the names already seen are kept. `--max-hosts` (default 25 per apex) keeps the homepage first and records what was left out.

Hosts are scanned in parallel. A timeout or a DNS error on one host does not stop the others.

Output is a table by default, or JSON (`--format json`) or SARIF 2.1.0 (`--format sarif`). The JSON report is the short form. The evidence file is the one to keep.

## Limits

* This is an external view of the TLS port that answered. It does not see application code, data at rest, KMS or HSM keys, partner links, or whether a server prefers a post-quantum group beyond what it negotiated with this client.
* The certificate and the handshake signature observed today are almost always classical. A hybrid key exchange protects that session against harvest-now-decrypt-later. It does not make the certificate post-quantum. NIST's signature timeline (deprecate after 2030, disallow after 2035) is cited as context, not applied as a pass/fail rule.
* A hybrid mode is a transition mechanism in the vendor guidance, not the end state. The scan can show that classical key exchange still works beside the hybrid. It cannot show the vendor's date for turning the classical algorithm off.
* Anycast, geo-DNS, and a CDN mean the host you reached may not be the only deployment.
* Certificate-transparency names are public, and they can identify a customer's hostname. They are included because they are the product surface. Review them before you forward a report. Use `--exclude` or `--no-ct` when you need to.
* The evidence file does not answer whether the vendor keeps a cryptographic inventory or a CBOM. That question is quoted so the gap is visible.
* Results are readiness evidence, not a certification, a penetration test, or a statement of compliance.

## Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Tests mock DNS, certificate transparency, and the TLS probe. CI runs them on Python 3.10 and 3.12.

## Security

Report a vulnerability privately through GitHub security advisories. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

Want a shareable PQC Passport for your customers? [Get your Qertain Passport](https://qertain.com/?utm_source=github&utm_medium=readme&utm_campaign=exp-006)
