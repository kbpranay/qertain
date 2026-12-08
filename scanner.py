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

# ---- opt-in product-host discovery (discover=1). The default scan above is untouched.
DISCOVER_MAX_HOSTS = 25          # homepage + product hosts, hard cap
DISCOVER_SCAN_BUDGET = 26.0      # handshake phase budget (after the CT wait + DNS); whole scan <= ~50 s
DISCOVER_CT_WAIT = 20.0          # how long we wait for crt.sh before degrading to prefixes only
CT_FETCH_TIMEOUT = 60.0          # the background crt.sh fetch itself (result is cached for the next scan)
CT_CACHE_TTL = 6 * 3600
CT_MAX_BYTES = 20 * 1024 * 1024
DISCOVER_CONCURRENCY = 3         # handshakes in flight at once
DISCOVER_GAP = 0.25              # seconds between starting handshakes
DISCOVER_FIRST = ["www", "app", "api", "login", "auth", "sso"]
CT_KEYS = re.compile(r"^(app|api|login|auth|sso|portal|my|secure|console|dashboard|gateway|id|account|accounts|platform|online|ebanking|connect|cloud)[0-9-]*$")
CT_SKIP = re.compile(r"(sandbox|sanbox|staging|stage|stg|dev|test|tst|qa|uat|demo|preprod|internal|health)")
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


CHAIN_NOTE = ("Based on the certificates the server actually sent. Servers usually omit the root, so a P-256 CA that is not "
              "sent, or a root in the client's trust store, is not visible here.")


def _key_info(pk):
    """-> (algorithm label, key size, curve name or None) for a public key."""
    if isinstance(pk, rsa.RSAPublicKey):
        return "RSA", pk.key_size, None
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return ("ECDSA " + {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pk.curve.name, pk.curve.name),
                pk.curve.key_size, pk.curve.name)
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None
    if isinstance(pk, ed448.Ed448PublicKey):
        return "Ed448", 456, None
    if isinstance(pk, dsa.DSAPublicKey):
        return "DSA", pk.key_size, None
    return "unknown", None, None


def _parse_chain(out):
    """CA certificates as served by the server (every certificate after the leaf in `s_client -showcerts`).
    Parsed from the same handshake output: no extra connection. -> dict of additive chain fields."""
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    served, root_sent = [], False
    for pem in pems[1:]:
        try:
            c = x509.load_pem_x509_certificate(pem.encode())
            algo, size, curve = _key_info(c.public_key())
            root_sent = root_sent or c.subject == c.issuer
            served.append({"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
                           "key_algorithm": algo, "key_size": size, "curve": curve,
                           "self_signed": c.subject == c.issuer})
        except Exception:
            served.append({"subject": None, "issuer": None, "key_algorithm": "unparseable", "key_size": None,
                           "curve": None, "self_signed": None})
    return {"served_ca_certs": served,
            "chain_has_p256_ca": any(x["key_algorithm"] == "ECDSA P-256" for x in served),
            "chain_root_sent": root_sent,
            "chain_note": CHAIN_NOTE}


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


async def scan_host(host, res: Resolved, retry_timeout=False, classical_fallback=True):
    base = {"host": host, "status": "unreachable", "negotiated_group": None, "tls_version": None,
            "cert_key_algorithm": None, "cert_key_size": None, "cert_issuer": None, "cert_signature_algorithm": None,
            "cert_not_after": None, "cert_trusted": None, "cdn": None, "error": None, "note": None,
            "served_ca_certs": None, "chain_has_p256_ca": None, "chain_root_sent": None, "chain_note": None}
    ips = [i for i in res.ips if ":" not in i][:1] + [i for i in res.ips if ":" in i][:1]   # one v4, one v6 at most
    ips = sorted(ips, key=lambda x: ":" in x)
    last = "connection_failed"
    for ip in ips:
        out = await _s_client(ip, host)
        if retry_timeout and out == "TIMEOUT":
            out = await _s_client(ip, host)          # discovery mode: one retry on timeout
        p = _parse(out)
        if classical_fallback and not p["ok"] and "CONNECTED(" in out:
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
        base.update(_parse_chain(out))
        pq = "mlkem" in p["group"].lower()
        base.update({"status": "pq_hybrid" if pq else "classical_only", "negotiated_group": p["group"] or None,
                     "tls_version": p["tls"] or None, "cert_trusted": p["trusted"], "error": None,
                     "cdn": detect_cdn(res.cname, ip, cert.get("cert_issuer"))})
        return base
    base["error"] = last
    base["cdn"] = detect_cdn(res.cname, ips[0] if ips else None, None)
    return base

# ---------------------------------------------------------------- orchestration
async def run_scan(domain, entered, discover=False):
    if discover:
        return await run_discovery(domain, entered)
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
                          "cdn": None, "error": "timeout", "note": None,
                          "served_ca_certs": None, "chain_has_p256_ca": None, "chain_root_sent": None, "chain_note": None})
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


# ---------------------------------------------------------------- opt-in product-host discovery
_ct_cache = {}     # domain -> (ts, [names])
_ct_tasks = {}     # domain -> asyncio.Task (background crt.sh fetch; keeps running after we stop waiting)
_ct_pool = ThreadPoolExecutor(max_workers=4)


def _ct_fetch_sync(domain):
    """crt.sh Certificate Transparency lookup (public, no account). Returns a de-duplicated list of candidate names."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json&exclude=expired"
    req = urllib.request.Request(url, headers={"User-Agent": "qertain-scanner/1 (+https://qertain.com)"})
    raw = b""
    for attempt in range(3):                     # crt.sh is flaky (frequent 502s): retry fast failures
        try:
            with urllib.request.urlopen(req, timeout=CT_FETCH_TIMEOUT) as r:
                raw = r.read(CT_MAX_BYTES + 1)
            break
        except Exception:
            if attempt == 2:
                raise
            time.sleep(3)
    if len(raw) > CT_MAX_BYTES:
        raise ValueError("ct_response_too_large")
    names = set()
    for row in json.loads(raw):
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().rstrip(".")
            if n and "*" not in n and n.endswith("." + domain):
                names.add(n)
    return sorted(names)


async def _ct_job(domain):
    try:
        names = await asyncio.get_running_loop().run_in_executor(_ct_pool, _ct_fetch_sync, domain)
        if len(_ct_cache) >= 500:
            for k in sorted(_ct_cache, key=lambda k: _ct_cache[k][0])[:100]:
                _ct_cache.pop(k, None)
        _ct_cache[domain] = (time.monotonic(), names)
        return names
    finally:
        _ct_tasks.pop(domain, None)


async def ct_lookup(domain):
    """-> (names, status) with status in ok | cached | timeout | error. Never raises, never blocks longer than DISCOVER_CT_WAIT."""
    hit = _ct_cache.get(domain)
    if hit and time.monotonic() - hit[0] < CT_CACHE_TTL:
        return hit[1], "cached"
    task = _ct_tasks.get(domain)
    if task is None:
        task = _ct_tasks[domain] = asyncio.ensure_future(_ct_job(domain))
    done, _ = await asyncio.wait({task}, timeout=DISCOVER_CT_WAIT)
    if task in done:
        if task.exception() is not None:
            return [], "error"
        return task.result(), "ok"
    task.add_done_callback(lambda t: t.cancelled() or t.exception())   # silence "never retrieved" if it fails later
    return [], "timeout"


def ct_product_hosts(domain, names):
    """Keep product-surface names only (app/api/login/... prefixes), drop non-production-looking and admin hosts."""
    out = []
    for n in names:
        label = n[: -(len(domain) + 1)]
        first = label.split(".")[0]
        if "admin" in n or CT_SKIP.search(n) or not all(_LABEL.match(x) for x in n.split(".")):
            continue
        if CT_KEYS.match(first) and label.count(".") <= 1:
            out.append(n)
    def prio(n):
        first = n.split(".")[0]
        base = re.sub(r"[0-9-]+$", "", first)
        order = DISCOVER_FIRST + [p for p in PREFIXES if p not in DISCOVER_FIRST]
        return (order.index(base) if base in order else len(order), n.count("."), n)
    return sorted(set(out), key=prio)


def discovery_summary(domain, hosts):
    home = next((h for h in hosts if h["host"] == domain), None) or next((h for h in hosts if h["host"] == "www." + domain), None)
    home_hosts = {domain, "www." + domain}
    prod = [h for h in hosts if h["host"] not in home_hosts]
    reach = [h for h in prod if h["status"] != "unreachable"]
    classical = [h for h in reach if h["status"] == "classical_only"]
    hs = home["status"] if home else None
    m, n = len(reach), len(classical)
    if hs is None or hs == "unreachable":
        line = (f"{n} of {m} product hosts are classical-only." if m else "No product hosts could be reached.")
    elif m == 0:
        line = "Homepage is PQ-ready. No separate product hosts were found." if hs == "pq_hybrid" else "Homepage is classical-only. No separate product hosts were found."
    elif hs == "pq_hybrid":
        line = (f"Homepage is PQ-ready, but {n} of {m} product hosts are classical-only." if n
                else f"Homepage is PQ-ready, and all {m} product hosts negotiated a hybrid post-quantum group.")
    else:
        line = f"Homepage is classical-only, and {n} of {m} product hosts are classical-only."
    return {"homepage_host": home["host"] if home else None, "homepage_status": hs, "product_hosts": m,
            "product_pq_hybrid": m - n, "product_classical_only": n,
            "product_unreachable": len(prod) - m, "gap": bool(hs == "pq_hybrid" and n), "line": line}


async def run_discovery(domain, entered):
    t0 = time.monotonic()
    ct_names, ct_status = await ct_lookup(domain)
    ct_hosts = ct_product_hosts(domain, ct_names)
    cands = []
    first = ([entered] if entered != domain else []) + [domain] + [f"{p}.{domain}" for p in DISCOVER_FIRST]
    rest = [f"{p}.{domain}" for p in PREFIXES if p != "admin"]
    for h in first + rest + ct_hosts[:60]:
        if "admin" in h and h not in (domain, entered):
            continue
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
            continue
        live.append((h, r))
    if not live:
        if dropped_nonpublic:
            raise ScanError("no_public_hosts", "That domain only resolves to non-public addresses, so there's nothing we can scan from the internet.", 422)
        raise ScanError("domain_not_found", "We couldn't find that domain in DNS.", 422)
    truncated = len(live) > DISCOVER_MAX_HOSTS
    live = live[:DISCOVER_MAX_HOSTS]

    deadline = time.monotonic() + DISCOVER_SCAN_BUDGET
    sem = asyncio.Semaphore(DISCOVER_CONCURRENCY)
    results_by_host = {}

    async def one(h, r):
        async with sem:
            results_by_host[h] = await scan_host(h, r, retry_timeout=True, classical_fallback=False)

    tasks = []
    for i, (h, r) in enumerate(live):
        if time.monotonic() > deadline:
            break
        tasks.append(asyncio.ensure_future(one(h, r)))
        await asyncio.sleep(DISCOVER_GAP)                 # rate limit: staggered starts, at most 3 in flight
    remaining = max(1.0, deadline - time.monotonic())
    done, pending = await asyncio.wait(tasks, timeout=remaining) if tasks else (set(), set())
    for t in pending:
        t.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    hosts, timed_out = [], 0
    for h, _ in live:
        if h in results_by_host:
            hosts.append(results_by_host[h])
        else:
            timed_out += 1
            hosts.append({"host": h, "status": "unreachable", "negotiated_group": None, "tls_version": None,
                          "cert_key_algorithm": None, "cert_key_size": None, "cert_issuer": None,
                          "cert_signature_algorithm": None, "cert_not_after": None, "cert_trusted": None,
                          "cdn": None, "error": "skipped_time_budget", "note": None,
                          "served_ca_certs": None, "chain_has_p256_ca": None, "chain_root_sent": None, "chain_note": None})
    home_hosts = {domain, "www." + domain}
    for h in hosts:
        h["role"] = "homepage" if h["host"] in home_hosts else "product"
    c = {"pq_hybrid": 0, "classical_only": 0, "unreachable": 0}
    for h in hosts:
        c[h["status"]] += 1
    d = discovery_summary(domain, hosts)
    notes = []
    if ct_status == "timeout":
        notes.append("The Certificate Transparency lookup was slow, so this list covers common product hostnames only. Run the scan again in a minute for the full list.")
    elif ct_status == "error":
        notes.append("The Certificate Transparency lookup failed, so this list covers common product hostnames only.")
    if timed_out:
        notes.append(f"{timed_out} host(s) were not scanned because the scan ran out of time.")
    if truncated:
        notes.append(f"Capped at {DISCOVER_MAX_HOSTS} hosts.")
    return {
        "domain": domain,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": METHOD,
        "discover": True,
        "host_count": len(hosts),
        "summary": {"hosts_scanned": len(hosts), **c,
                    "cdn_detected": sum(1 for h in hosts if h["cdn"]),
                    "truncated": truncated, "wildcard_dns": bool(wild_set),
                    "skipped_non_public": dropped_nonpublic},
        "discovery": {**{k: v for k, v in d.items() if k != "line"}, "summary_line": d["line"], "ct_status": ct_status, "ct_names_found": len(ct_names),
                      "product_candidates_from_ct": len(ct_hosts), "max_hosts": DISCOVER_MAX_HOSTS,
                      "degraded": ct_status in ("timeout", "error") or bool(timed_out), "notes": notes},
        "hosts": hosts,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "disclaimer": "Readiness evidence from passive TLS handshakes on port 443 only (one handshake per host, no HTTP requests). Not a certification or compliance assessment. "
                      "A CDN in front of a host can hide the origin's own configuration.",
    }
