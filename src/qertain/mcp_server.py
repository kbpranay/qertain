# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""stdio MCP server for coding agents.

Install with the mcp extra. The process speaks MCP on stdin/stdout and does
not phone home. Scans and crt.sh are the only network.
"""

from __future__ import annotations

from qertain.agent import discover_hosts, scan_domain

_INSTALL = 'pip install "qertain[mcp] @ git+https://github.com/kbpranay/qertain.git"'


def build_server():
    try:
        from mcp.server.fastmcp import FastMCP
    except ModuleNotFoundError as exc:
        raise ModuleNotFoundError(
            f"qertain-mcp needs the mcp extra: {_INSTALL}"
        ) from exc

    server = FastMCP(
        "qertain",
        instructions=(
            "Qertain scans public TLS names for a hybrid post-quantum key exchange. "
            "Results are readiness evidence, not certification. "
            "scan_domain runs the local passive scan. "
            "discover_hosts lists product hosts from crt.sh and the www/app/api/login/auth/sso prefixes. "
            "Do not call a hosted Qertain API; these tools run on this machine."
        ),
        website_url="https://qertain.com",
    )

    @server.tool(name="scan_domain")
    def scan_domain_tool(
        domain: str,
        max_hosts: int = 25,
        port: int = 443,
        no_ct: bool = False,
        timeout: float = 12,
    ) -> dict:
        """Scan a domain locally for hybrid post-quantum TLS.

        Passive OpenSSL handshakes only. Returns hosts, whether each negotiated
        a hybrid group, TLS version, classical-only hosts, certificate notes,
        and the evidence SHA-256. Readiness evidence, not certification.
        """
        return scan_domain(domain, max_hosts=max_hosts, port=port, no_ct=no_ct, timeout=timeout)

    @server.tool(name="discover_hosts")
    def discover_hosts_tool(
        domain: str,
        max_hosts: int = 25,
        scan: bool = True,
        timeout: float = 12,
    ) -> dict:
        """Discover product hosts passively, then optionally scan them.

        Uses the public crt.sh certificate log plus www, app, api, login, auth,
        and sso. At most 25 hosts. Names containing admin are omitted. crt.sh
        is rate-limited and times out. scan defaults to true. The result says
        when the certificate-log lookup failed or was degraded.
        Readiness evidence, not certification.
        """
        return discover_hosts(domain, max_hosts=max_hosts, scan=scan, timeout=timeout)

    return server


def main() -> None:
    try:
        server = build_server()
    except ModuleNotFoundError as exc:
        raise SystemExit(str(exc)) from exc
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
