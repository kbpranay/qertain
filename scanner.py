"""Qertain external PQC host scanner core.

Passive TLS handshakes only (port 443), using the system OpenSSL (>= 3.5 for X25519MLKEM768).
Safety model: validate the domain, resolve each candidate host ONCE, drop any host with a
non-public address, and connect to the resolved IP (SNI = hostname), so DNS rebinding can't
redirect a handshake to an internal address.
"""
import asyncio, base64, datetime, ipaddress, json, os, random, re, socket, string, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

import tldextract
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, ed448, dsa

OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")
MAX_HOSTS = 15
HOST_TIMEOUT = 4.0        # per handshake attempt (connect + handshake)
SCAN_DEADLINE = 18.0      # whole scan, DNS included (API promises < ~20 s)
DNS_TIMEOUT = 3.0
METHOD = "Verified (external scan)"
RESOLVER_MODE = os.environ.get("RESOLVER", "system")   # "doh" is for local tests on a box with synthetic DNS only

# Product-facing subdomains, in priority order (union of prefixes.py and surface.py KEYS).
PREFIXES = ["app", "api", "login", "auth", "sso", "portal", "dashboard", "my", "secure", "id", "console",
            "platform", "account", "accounts", "signin", "connect", "gateway", "online", "cloud", "admin"]

INTERNAL_TLDS = {"localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp", "private",
                 "test", "example", "invalid", "onion", "arpa", "alt", "home.arpa", "railway.internal", "svc",
                 "cluster", "consul", "kubernetes", "docker", "lb", "wan", "domain", "belkin", "router"}

_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)   # bundled snapshot, no network
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_dns_pool = ThreadPoolExecutor(max_workers=24)

# ---------------------------------------------------------------- domain validation
class ScanError(Exception):
    def __init__(self, code, message, status=400):
        super().__init__(message); self.code, self.message, self.status = code, message, status


def normalise_domain(raw: str):
    """Return (registrable_domain, entered_host). Raises ScanError on anything that isn't a public DNS name."""
    s = (raw or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    s = re.split(r"[/?#\s]", s, maxsplit=1)[0]
    if "@" in s:
        raise ScanError("invalid_domain", "Enter a plain domain like example.com.")
    s = re.sub(r":\d{1,5}$", "", s).rstrip(".")
    if not s or len(s) > 253:
        raise ScanError("invalid_domain", "Enter a plain domain like example.com.")
    try:
        ipaddress.ip_address(s.strip("[]"))
        raise ScanError("ip_not_allowed", "IP addresses are not accepted; enter a domain name.")
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScanError("invalid_domain", "That doesn't look like a valid domain.")
    labels = s.split(".")
    if len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
        raise ScanError("invalid_domain", "That doesn't look like a valid domain.")
    if labels[-1].isdigit() or labels[-1].startswith("0x"):
        raise ScanError("ip_not_allowed", "IP addresses are not accepted; enter a domain name.")
    if labels[-1] in INTERNAL_TLDS or ".".join(labels[-2:]) in INTERNAL_TLDS or labels[0] == "localhost":
        raise ScanError("internal_domain", "Internal or reserved domains can't be scanned.")
    ext = _extract(s)
    if not ext.suffix or not ext.domain:
        raise ScanError("invalid_domain", "Enter a public domain with a real TLD, like example.com.")
    return ext.registered_domain, s

# ---------------------------------------------------------------- address policy
_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "100.100.100.200/32")]
_BLOCKED_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/12")]
ALLOW_TEST_NET = os.environ.get("ALLOW_TEST_NET") == "1"   # local tests only: lets the box's synthetic 198.18/15 DNS through


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    if ALLOW_TEST_NET and a.version == 4 and a in ipaddress.ip_network("198.18.0.0/15"):
        return True
    nets = _BLOCKED_V4 if a.version == 4 else _BLOCKED_V6
    if any(a in n for n in nets):
        return False
    return a.is_global and not (a.is_multicast or a.is_reserved or a.is_loopback or a.is_link_local or a.is_private)

# ---------------------------------------------------------------- DNS (resolve once)
class Resolved:
    def __init__(self, ips=(), cname=None, nx=False):
        self.ips, self.cname, self.nx = list(ips), cname, nx


def _resolve_system(host):
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
    except socket.gaierror as e:
        return Resolved(nx=e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)))
    ips, cname = [], None
    for fam, _, _, canon, sa in infos:
        if fam in (socket.AF_INET, socket.AF_INET6) and sa[0] not in ips:
            ips.append(sa[0])
        cname = cname or canon or None
    if cname and cname.rstrip(".").lower() == host:
        cname = None
    return Resolved(ips, cname)


def _resolve_doh(host):   # test mode only
    ips, cname = [], None
    for t in ("A", "AAAA"):
        try:
            req = urllib.request.Request(f"https://dns.google/resolve?name={host}&type={t}", headers={"User-Agent": "curl/8"})
            d = json.load(urllib.request.urlopen(req, timeout=5))
        except Exception:
            continue
        for a in d.get("Answer", []):
            if a["type"] in (1, 28):
                ips.append(a["data"])
            elif a["type"] == 5:
                cname = a["data"].rstrip(".").lower()
    return Resolved(sorted(set(ips), key=lambda x: ":" in x), cname, nx=not ips)


async def resolve(host) -> Resolved:
    fn = _resolve_doh if RESOLVER_MODE == "doh" else _resolve_system
    try:
        return await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(_dns_pool, fn, host), DNS_TIMEOUT)
    except Exception:
        return Resolved(nx=False)

# ---------------------------------------------------------------- CDN hints (cheap, best effort)
_CDN_CNAME = [("cloudflare", "Cloudflare"), ("cloudfront.net", "Amazon CloudFront"), ("akamaiedge.net", "Akamai"),
              ("edgekey.net", "Akamai"), ("edgesuite.net", "Akamai"), ("akamai.net", "Akamai"),
              ("akamaitechnologies.com", "Akamai"), ("fastly.net", "Fastly"), ("fastlylb.net", "Fastly"),
              ("azureedge.net", "Azure CDN / Front Door"), ("azurefd.net", "Azure CDN / Front Door"),
              ("trafficmanager.net", None), ("incapdns.net", "Imperva"), ("stackpathdns.com", "StackPath"),
              ("cdn77.org", "CDN77"), ("b-cdn.net", "Bunny CDN"), ("vercel-dns.com", "Vercel Edge"),
              ("netlify", "Netlify"), ("edgecastcdn.net", "Edgio/Edgecast"), ("llnwd.net", "Edgio/Limelight")]
_CF_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32")]


def detect_cdn(cname, ip, issuer):
    c = (cname or "").lower()
    for needle, name in _CDN_CNAME:
        if needle in c and name:
            return name
    try:
        if ip and any(ipaddress.ip_address(ip) in n for n in _CF_NETS):
            return "Cloudflare"
    except ValueError:
        pass
    if issuer and "cloudflare" in issuer.lower():
        return "Cloudflare"
    return None

# ---------------------------------------------------------------- TLS handshake via OpenSSL s_client
def _field(rx, text):
    m = re.search(rx, text)
    return m.group(1).strip() if m else ""


async def _s_client(ip, host, groups=None):
    target = f"[{ip}]:443" if ":" in ip else f"{ip}:443"
    cmd = [OPENSSL, "s_client", "-connect", target, "-servername", host, "-verify_hostname", host, "-showcerts"]
    if groups:
        cmd += ["-groups", groups]
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), HOST_TIMEOUT)
        return out.decode(errors="replace")[:60000]
    except asyncio.TimeoutError:
        return "TIMEOUT"
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), 1)
            except Exception:
                pass


def _parse_cert(out):
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not m:
        return {}
    try:
        cert = x509.load_pem_x509_certificate(m.group(0).encode())
    except Exception:
        return {}
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        algo, size = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        algo, size = "ECDSA " + {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pk.curve.name, pk.curve.name), pk.curve.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        algo, size = "Ed25519", 256
    elif isinstance(pk, ed448.Ed448PublicKey):
        algo, size = "Ed448", 456
    elif isinstance(pk, dsa.DSAPublicKey):
        algo, size = "DSA", pk.key_size
    else:
        algo, size = "unknown", None

    def name(n):
        cn = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        org = n.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        return (cn[0].value if cn else (org[0].value if org else None))
    issuer = name(cert.issuer)
    org = cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
    if issuer and org and org[0].value not in issuer:
        issuer = f"{issuer} ({org[0].value})"
    return {"cert_key_algorithm": algo, "cert_key_size": size, "cert_issuer": issuer,
            "cert_signature_algorithm": getattr(cert.signature_algorithm_oid, "_name", None),
            "cert_not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")}


def _parse(out):
    ok = "BEGIN CERTIFICATE" in out and "Cipher is (NONE)" not in out
    group = _field(r"Negotiated TLS1\.3 group: (\S+)", out)
    if not group:
        tk = _field(r"(?:Server|Peer) Temp Key: ([^\n]+)", out)          # e.g. "ECDH, prime256v1, 256 bits" or "X25519, 253 bits"
        parts = [x.strip() for x in tk.split(",")]
        group = parts[1] if parts and parts[0] in ("ECDH", "DH") and len(parts) > 1 else (parts[0] if parts else "")
        group = {"prime256v1": "secp256r1"}.get(group, group)
    return {"ok": ok, "tls": _field(r"Protocol\s*:\s*(\S+)", out) or _field(r"New, (TLSv[\d.]+)", out),
            "group": group, "trusted": "Verification: OK" in out or "Verify return code: 0 (ok)" in out}


def _fail_code(out):
    if out == "TIMEOUT":
        return "timeout"
    if "CONNECTED(" not in out:
        if re.search(r"refused|errno=111", out):
            return "connection_refused"
        if re.search(r"timed out|errno=110", out):
            return "timeout"
        return "connection_failed"
    return "tls_handshake_failed"


async def scan_host(host, res: Resolved):
    base = {"host": host, "status": "unreachable", "negotiated_group": None, "tls_version": None,
            "cert_key_algorithm": None, "cert_key_size": None, "cert_issuer": None, "cert_signature_algorithm": None,
            "cert_not_after": None, "cert_trusted": None, "cdn": None, "error": None, "note": None}
    ips = [i for i in res.ips if ":" not in i][:1] + [i for i in res.ips if ":" in i][:1]   # one v4, one v6 at most
    ips = sorted(ips, key=lambda x: ":" in x)
    last = "connection_failed"
    for ip in ips:
        out = await _s_client(ip, host)
        p = _parse(out)
        if not p["ok"] and "CONNECTED(" in out:
            # TCP worked but the handshake failed: some old middleboxes choke on the large ML-KEM ClientHello. Retry classical-only.
            out2 = await _s_client(ip, host, groups="X25519:secp256r1:secp384r1")
            p2 = _parse(out2)
            if p2["ok"]:
                out, p = out2, p2
                base["note"] = "Server rejected the post-quantum hybrid offer but accepted a classical-only handshake."
        if not p["ok"]:
            last = _fail_code(out)
            continue
        cert = _parse_cert(out)
        base.update(cert)
        pq = "mlkem" in p["group"].lower()
        base.update({"status": "pq_hybrid" if pq else "classical_only", "negotiated_group": p["group"] or None,
                     "tls_version": p["tls"] or None, "cert_trusted": p["trusted"], "error": None,
                     "cdn": detect_cdn(res.cname, ip, cert.get("cert_issuer"))})
        return base
    base["error"] = last
    base["cdn"] = detect_cdn(res.cname, ips[0] if ips else None, None)
    return base

# ---------------------------------------------------------------- orchestration
async def run_scan(domain, entered):
    t0 = time.monotonic()
    cands = []
    for h in ([entered] if entered != domain else []) + [domain] + [f"{p}.{domain}" for p in PREFIXES]:
        if h not in cands:
            cands.append(h)
    probe = "qs-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12)) + "." + domain
    results = await asyncio.gather(*[resolve(h) for h in cands + [probe]])
    wild = results[-1]
    wild_set = set(wild.ips) if wild.ips else None
    live, dropped_nonpublic = [], 0
    for h, r in zip(cands, results):
        if not r.ips:
            continue
        if not all(is_public_ip(i) for i in r.ips):
            dropped_nonpublic += 1
            continue
        if wild_set and h not in (domain, entered) and set(r.ips) == wild_set:
            continue     # wildcard DNS: this label doesn't exist, it's just the catch-all
        live.append((h, r))
    if not live:
        if dropped_nonpublic:
            raise ScanError("no_public_hosts", "That domain only resolves to non-public addresses, so there's nothing we can scan from the internet.", 422)
        raise ScanError("domain_not_found", "We couldn't find that domain in DNS.", 422)
    truncated = len(live) > MAX_HOSTS
    live = live[:MAX_HOSTS]
    tasks = {asyncio.ensure_future(scan_host(h, r)): h for h, r in live}
    remaining = max(1.0, SCAN_DEADLINE - (time.monotonic() - t0))
    done, pending = await asyncio.wait(tasks.keys(), timeout=remaining)
    hosts = []
    for t, h in tasks.items():
        if t in done and not t.cancelled() and t.exception() is None:
            hosts.append(t.result())
        else:
            t.cancel()
            hosts.append({"host": h, "status": "unreachable", "negotiated_group": None, "tls_version": None,
                          "cert_key_algorithm": None, "cert_key_size": None, "cert_issuer": None,
                          "cert_signature_algorithm": None, "cert_not_after": None, "cert_trusted": None,
                          "cdn": None, "error": "timeout", "note": None})
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    c = {"pq_hybrid": 0, "classical_only": 0, "unreachable": 0}
    for h in hosts:
        c[h["status"]] += 1
    return {
        "domain": domain,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": METHOD,
        "summary": {"hosts_scanned": len(hosts), **c,
                    "cdn_detected": sum(1 for h in hosts if h["cdn"]),
                    "truncated": truncated, "wildcard_dns": bool(wild_set),
                    "skipped_non_public": dropped_nonpublic},
        "hosts": hosts,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "disclaimer": "Readiness evidence from passive TLS handshakes on port 443 only. Not a certification or compliance assessment. "
                      "A CDN in front of a host can hide the origin's own configuration.",
    }


def openssl_info():
    import subprocess
    try:
        v = subprocess.run([OPENSSL, "version"], capture_output=True, text=True, timeout=5).stdout.strip()
        k = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=5).stdout
        return v, "X25519MLKEM768" in k
    except Exception:
        return "unavailable", False
