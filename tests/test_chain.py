"""Served-chain fields: parsed from the single handshake's `s_client -showcerts` output (no extra connection)."""
import datetime, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import scanner


def mk(subject_cn, issuer_cn, key, signer):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(name(subject_cn)).issuer_name(name(issuer_cn)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
         .sign(signer, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


def test_ecdsa_p256_intermediate_no_root():
    leaf_k, ca_k = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    out = "junk\n" + mk("leaf", "E7", leaf_k, ca_k) + "\n" + mk("E7", "ISRG Root X1", ca_k, ca_k)[:0] + mk("E7", "ISRG Root X1", ca_k, ca_k)
    r = scanner._parse_chain(out)
    assert len(r["served_ca_certs"]) == 1
    ca = r["served_ca_certs"][0]
    assert ca["subject"] == "CN=E7" and ca["issuer"] == "CN=ISRG Root X1" and ca["key_algorithm"] == "ECDSA P-256"
    assert ca["key_size"] == 256 and ca["curve"] == "secp256r1"
    assert r["chain_has_p256_ca"] is True and r["chain_root_sent"] is False and "root" in r["chain_note"]


def test_rsa_chain_with_root_sent():
    k1, k2, k3 = (rsa.generate_private_key(65537, 2048) for _ in range(3))
    out = mk("leaf", "Int", k1, k2) + mk("Int", "Root", k2, k3) + mk("Root", "Root", k3, k3)
    r = scanner._parse_chain(out)
    assert [c["key_algorithm"] for c in r["served_ca_certs"]] == ["RSA", "RSA"]
    assert r["served_ca_certs"][0]["key_size"] == 2048 and r["served_ca_certs"][0]["curve"] is None
    assert r["chain_has_p256_ca"] is False and r["chain_root_sent"] is True


def test_leaf_only_and_garbage():
    k = ec.generate_private_key(ec.SECP256R1())
    r = scanner._parse_chain(mk("leaf", "x", k, k))
    assert r["served_ca_certs"] == [] and r["chain_has_p256_ca"] is False and r["chain_root_sent"] is False
    assert scanner._parse_chain("no certs here")["served_ca_certs"] == []


def test_leaf_p256_is_not_counted():
    k = ec.generate_private_key(ec.SECP256R1()); rk = rsa.generate_private_key(65537, 2048)
    r = scanner._parse_chain(mk("leaf", "Int", k, rk) + mk("Int", "Root", rk, rk))
    assert r["chain_has_p256_ca"] is False        # only CA certs after the leaf count
