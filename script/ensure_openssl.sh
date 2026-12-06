#!/usr/bin/env bash
# Build or reuse OpenSSL 3.5.9, the release the prototype scanner was written against.
# Hybrid groups (X25519MLKEM768 and the other ML-KEM hybrids) need OpenSSL 3.5+.
set -euo pipefail

VERSION="${QERTAIN_OPENSSL_VERSION:-3.5.9}"
SHA256="${QERTAIN_OPENSSL_SHA256:-603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a}"
PREFIX="${QERTAIN_OPENSSL_PREFIX:-${RUNNER_TOOL_CACHE:-${HOME}/.local/qertain}/openssl-${VERSION}}"

openssl_ok() {
  local bin="$1" line major minor
  [[ -n "$bin" && -x "$bin" ]] || return 1
  line="$("$bin" version 2>/dev/null || true)"
  [[ "$line" =~ OpenSSL[[:space:]]+([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 1
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  (( major > 3 || (major == 3 && minor >= 5) ))
}

export_openssl() {
  local bin="$1"
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "QERTAIN_OPENSSL=${bin}" >> "$GITHUB_ENV"
    echo "LD_LIBRARY_PATH=$(dirname "$(dirname "$bin")")/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" >> "$GITHUB_ENV"
  fi
  if [[ -n "${GITHUB_PATH:-}" ]]; then
    echo "$(dirname "$bin")" >> "$GITHUB_PATH"
  fi
  export QERTAIN_OPENSSL="$bin"
  echo "OpenSSL: $("$bin" version) ($bin)"
}

if [[ -n "${QERTAIN_OPENSSL:-}" ]] && openssl_ok "$QERTAIN_OPENSSL"; then
  export_openssl "$QERTAIN_OPENSSL"
  exit 0
fi
if command -v openssl >/dev/null 2>&1 && openssl_ok "$(command -v openssl)"; then
  export_openssl "$(command -v openssl)"
  exit 0
fi
if openssl_ok "${PREFIX}/bin/openssl"; then
  export_openssl "${PREFIX}/bin/openssl"
  exit 0
fi

if ! command -v gcc >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1 || ! command -v perl >/dev/null 2>&1; then
  if command -v sudo >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y build-essential perl curl ca-certificates
  else
    echo "gcc, make, perl, and curl are required to build OpenSSL ${VERSION}" >&2
    exit 1
  fi
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
tarball="${workdir}/openssl-${VERSION}.tar.gz"
url="https://github.com/openssl/openssl/releases/download/openssl-${VERSION}/openssl-${VERSION}.tar.gz"
curl -fL --retry 3 --retry-delay 2 -o "$tarball" "$url"
echo "${SHA256}  ${tarball}" | sha256sum -c -
tar -xzf "$tarball" -C "$workdir"
src="$(find "$workdir" -maxdepth 1 -type d -name "openssl-${VERSION}*")"
(
  cd "$src"
  ./Configure --prefix="$PREFIX" --libdir=lib "-Wl,-rpath,${PREFIX}/lib" linux-x86_64
  make -j"$(nproc)"
  make install_sw
)
export_openssl "${PREFIX}/bin/openssl"
if ! "${PREFIX}/bin/openssl" list -tls-groups 2>/dev/null | grep -q X25519MLKEM768; then
  echo "OpenSSL ${VERSION} did not advertise X25519MLKEM768" >&2
  exit 1
fi
