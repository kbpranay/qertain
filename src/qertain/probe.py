# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""Run one OpenSSL s_client handshake. This is the only network path for TLS."""

from __future__ import annotations

import subprocess

from qertain.parse import extract_certificate, parse_cert_text


class OpenSSLProbe:
    def __init__(self, openssl: str, timeout: float) -> None:
        self.openssl = openssl
        self.timeout = timeout

    def handshake(
        self,
        host: str,
        port: int,
        groups: str | None = None,
        extra: list[str] | None = None,
    ) -> str:
        cmd = [
            self.openssl,
            "s_client",
            "-connect",
            f"{host}:{port}",
            "-servername",
            host,
            "-showcerts",
        ]
        if groups:
            cmd.extend(["-groups", groups])
        if extra:
            cmd.extend(extra)
        try:
            proc = subprocess.run(
                cmd,
                input=b"",
                capture_output=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            return "TIMEOUT"
        return proc.stdout.decode(errors="replace") + proc.stderr.decode(errors="replace")

    def certificate(self, handshake_output: str) -> dict:
        pem = extract_certificate(handshake_output)
        if not pem:
            return {}
        try:
            proc = subprocess.run(
                [self.openssl, "x509", "-noout", "-text"],
                input=pem.encode(),
                capture_output=True,
                timeout=self.timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {}
        return parse_cert_text(proc.stdout.decode(errors="replace"))
