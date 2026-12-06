"""Generate synthetic Shodan host documents for offline tests and demos.

Uses documentation address space (198.51.100.0/24, RFC 5737). Certificates and SSH host
keys are real (freshly generated) so that PEM/key-blob parsing is exercised end to end.
Field names follow Shodan's banner specification (datapedia.shodan.io, reviewed 2026-12).

    python scripts/make_fixtures.py tests/fixtures/shodan
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import struct
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

NOW = dt.datetime(2026, 11, 28, 12, 0, tzinfo=dt.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(cn, key, issuer_cn, issuer_key, hash_alg, expired=False):
    not_after = NOW - dt.timedelta(days=30) if expired else NOW + dt.timedelta(days=300)
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer_cn))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - dt.timedelta(days=400)).not_valid_after(not_after)
            .sign(issuer_key, hash_alg))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def ssh_mpint(n: int) -> bytes:
    raw = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return ssh_string(raw)


def ssh_rsa_blob(bits: int) -> str:
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key().public_numbers()
    return base64.b64encode(ssh_string(b"ssh-rsa") + ssh_mpint(k.e) + ssh_mpint(k.n)).decode()


def ssh_key(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                         serialization.PublicFormat.OpenSSH).decode().split()[1]


def ssl_block(versions, cipher, ciphers, cert_pem, chain_pems, pubkey, sig_alg, cn, issuer_cn,
              expired=False, kex_groups=None, dh_bits=None, unstable=None):
    block = {
        "versions": versions,
        "cipher": cipher,
        "cert": {
            "sig_alg": sig_alg, "pubkey": pubkey, "expired": expired,
            "expires": (NOW - dt.timedelta(days=30) if expired else NOW + dt.timedelta(days=300)).strftime("%Y%m%d%H%M%SZ"),
            "issued": (NOW - dt.timedelta(days=400)).strftime("%Y%m%d%H%M%SZ"),
            "subject": {"CN": cn}, "issuer": {"CN": issuer_cn}, "version": 2, "serial": 1,
            "fingerprint": {"sha1": "00" * 20, "sha256": "00" * 32}, "extensions": [],
        },
        "chain": [cert_pem] + chain_pems,
        "jarm": "00000000000000000000000000000000000000000000000000000000000000",
        "alpn": ["h2", "http/1.1"],
    }
    if ciphers is not None:
        block["ciphers"] = ciphers
    if kex_groups is not None:
        block["kex_groups"] = kex_groups
    if dh_bits:
        block["dhparams"] = {"bits": dh_bits, "generator": 2, "prime": "...", "public_key": "..."}
    if unstable:
        block["unstable"] = unstable
    return block


def suites(version, names):
    return [{"version": version, "name": n} for n in names]


def banner(port, module, data, ts, transport="tcp", product=None, version=None, **extra):
    b = {"port": port, "transport": transport, "data": data, "timestamp": ts, "hostnames": [],
         "_shodan": {"module": module, "crawler": "fixture"}}
    if product:
        b["product"] = product
    if version:
        b["version"] = version
    b.update(extra)
    return b


def host(ip, banners, org="Example Org"):
    return {"ip_str": ip, "org": org, "asn": "AS64500", "last_update": max(b["timestamp"] for b in banners),
            "ports": sorted({b["port"] for b in banners}), "data": banners}


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    ca384 = ec.generate_private_key(ec.SECP384R1())
    ca_rsa = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_pem = make_cert("Example EC CA", ca384, "Example EC CA", ca384, hashes.SHA384())
    ca_rsa_pem = make_cert("Example RSA CA", ca_rsa, "Example RSA CA", ca_rsa, hashes.SHA256())

    # ---- 198.51.100.10: modern web + modern SSH (hybrid PQ)
    leaf256 = ec.generate_private_key(ec.SECP256R1())
    pem = make_cert("www.example.test", leaf256, "Example EC CA", ca384, hashes.SHA384())
    tls_modern = ssl_block(
        ["-SSLv2", "-SSLv3", "-TLSv1", "-TLSv1.1", "TLSv1.2", "TLSv1.3"],
        {"version": "TLSv1.3", "name": "TLS_AES_256_GCM_SHA384", "bits": 256},
        suites("TLSv1.3", ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"]) +
        suites("TLSv1.2", ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES128-GCM-SHA256"]),
        pem, [ca_pem], {"type": "ec", "bits": 256}, "ecdsa-with-SHA384",
        "www.example.test", "Example EC CA", kex_groups=["X25519MLKEM768"])
    ssh_modern = {
        "kex": {
            "kex_algorithms": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                               "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
                               "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
                               "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                               "diffie-hellman-group14-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
            "server_host_key_algorithms": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
            "encryption_algorithms": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
                                      "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
            "mac_algorithms": ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
                               "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
                               "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
            "compression_algorithms": ["none", "zlib@openssh.com"],
            "languages": [""], "kex_follows": False, "unused": 0,
        },
        "cipher": "aes128-ctr", "mac": "hmac-sha2-256", "type": "ssh-ed25519",
        "key": ssh_key(ed25519.Ed25519PrivateKey.generate()), "fingerprint": "aa:bb", "hassh": "0" * 32,
    }
    write(out, host("198.51.100.10", [
        banner(443, "https", "HTTP/1.1 200 OK\r\nServer: nginx\r\n", "2026-11-27T08:15:00.000000",
               product="nginx", version="1.27.3", ssl=tls_modern),
        banner(22, "ssh", "SSH-2.0-OpenSSH_10.0\r\nKey type: ssh-ed25519\r\n", "2026-11-25T10:00:00.000000",
               product="OpenSSH", version="10.0", ssh=ssh_modern),
    ]))

    # ---- 198.51.100.11: legacy web, legacy SSH, SMTP STARTTLS
    leaf_rsa2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_legacy = make_cert("legacy.example.test", leaf_rsa2048, "Example RSA CA", ca_rsa, hashes.SHA256(), expired=True)
    tls_legacy = ssl_block(
        ["-SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "-TLSv1.3"],
        {"version": "TLSv1.2", "name": "AES256-SHA", "bits": 256},
        suites("TLSv1.2", ["AES256-SHA", "AES128-SHA", "DES-CBC3-SHA", "ECDHE-RSA-AES256-SHA384",
                           "ECDHE-RSA-AES128-GCM-SHA256", "DHE-RSA-AES256-SHA"]) +
        suites("TLSv1.1", ["AES256-SHA", "DES-CBC3-SHA", "RC4-SHA"]) +
        suites("TLSv1", ["AES256-SHA", "DES-CBC3-SHA", "RC4-SHA"]) +
        suites("SSLv3", ["RC4-MD5", "DES-CBC3-SHA"]),
        pem_legacy, [ca_rsa_pem], {"type": "rsa", "bits": 2048}, "sha256WithRSAEncryption",
        "legacy.example.test", "Example RSA CA", expired=True, kex_groups=[], dh_bits=1024)
    smtp_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_smtp = make_cert("mail.example.test", smtp_rsa, "mail.example.test", smtp_rsa, hashes.SHA256())
    tls_smtp = ssl_block(["TLSv1", "TLSv1.2"], {"version": "TLSv1.2", "name": "ECDHE-RSA-AES256-GCM-SHA384", "bits": 256},
                         None, pem_smtp, [], {"type": "rsa", "bits": 2048}, "sha256WithRSAEncryption",
                         "mail.example.test", "mail.example.test")
    ssh_legacy = {
        "kex": {
            "kex_algorithms": ["diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1",
                               "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
            "server_host_key_algorithms": ["ssh-rsa", "ssh-dss"],
            "encryption_algorithms": ["aes128-ctr", "aes192-ctr", "aes256-ctr", "arcfour256", "arcfour128",
                                      "aes128-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc", "aes192-cbc",
                                      "aes256-cbc", "arcfour", "rijndael-cbc@lysator.liu.se"],
            "mac_algorithms": ["hmac-md5", "hmac-sha1", "umac-64@openssh.com", "hmac-ripemd160", "hmac-sha1-96",
                               "hmac-md5-96"],
            "compression_algorithms": ["none", "zlib@openssh.com"],
            "languages": [""], "kex_follows": False, "unused": 0,
        },
        "cipher": "aes128-ctr", "mac": "hmac-md5", "type": "ssh-rsa", "key": ssh_rsa_blob(1024),
        "fingerprint": "cc:dd", "hassh": "1" * 32,
    }
    write(out, host("198.51.100.11", [
        banner(443, "https", "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/7.5\r\n", "2026-11-20T03:00:00.000000",
               product="Microsoft IIS httpd", version="7.5", ssl=tls_legacy),
        banner(22, "ssh", "SSH-2.0-OpenSSH_5.3\r\nKey type: ssh-rsa\r\n", "2026-11-21T03:00:00.000000",
               product="OpenSSH", version="5.3", ssh=ssh_legacy),
        banner(25, "smtp", "220 mail.example.test ESMTP Postfix\r\n", "2026-11-22T03:00:00.000000",
               product="Postfix smtpd", ssl=tls_smtp),
    ]))

    # ---- 198.51.100.12: CNSA-oriented configuration
    leaf384 = ec.generate_private_key(ec.SECP384R1())
    pem384 = make_cert("secure.example.test", leaf384, "Example EC CA", ca384, hashes.SHA384())
    tls_cnsa = ssl_block(
        ["-SSLv2", "-SSLv3", "-TLSv1", "-TLSv1.1", "TLSv1.2", "TLSv1.3"],
        {"version": "TLSv1.3", "name": "TLS_AES_256_GCM_SHA384", "bits": 256},
        suites("TLSv1.3", ["TLS_AES_256_GCM_SHA384"]) + suites("TLSv1.2", ["ECDHE-ECDSA-AES256-GCM-SHA384"]),
        pem384, [ca_pem], {"type": "ec", "bits": 384}, "ecdsa-with-SHA384", "secure.example.test", "Example EC CA",
        kex_groups=["SecP384r1MLKEM1024", "X25519MLKEM768"])
    ssh_cnsa = {
        "kex": {
            "kex_algorithms": ["mlkem1024nistp384-sha384", "ecdh-sha2-nistp384", "diffie-hellman-group16-sha512",
                               "ext-info-s", "kex-strict-s-v00@openssh.com"],
            "server_host_key_algorithms": ["ecdsa-sha2-nistp384"],
            "encryption_algorithms": ["aes256-gcm@openssh.com"],
            "mac_algorithms": ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-512"],
            "compression_algorithms": ["none"], "languages": [""], "kex_follows": False, "unused": 0,
        },
        "cipher": "aes256-gcm@openssh.com", "mac": "hmac-sha2-512-etm@openssh.com", "type": "ecdsa-sha2-nistp384",
        "key": ssh_key(ec.generate_private_key(ec.SECP384R1())), "fingerprint": "ee:ff", "hassh": "2" * 32,
    }
    write(out, host("198.51.100.12", [
        banner(443, "https", "HTTP/1.1 200 OK\r\n", "2026-11-26T01:00:00.000000", ssl=tls_cnsa),
        banner(2222, "ssh", "SSH-2.0-OpenSSH_10.2\r\n", "2026-11-26T02:00:00.000000", product="OpenSSH",
               version="10.2", ssh=ssh_cnsa),
    ]))

    # ---- 198.51.100.13: services with little or no crypto metadata, stale data
    rsa4096 = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    pem4096 = make_cert("vpn.example.test", rsa4096, "Example RSA CA", ca_rsa, hashes.SHA384())
    tls_partial = ssl_block([], {"version": "TLSv1.3", "name": "TLS_AES_256_GCM_SHA384", "bits": 256}, None,
                            pem4096, [], {"type": "rsa", "bits": 4096}, "sha384WithRSAEncryption",
                            "vpn.example.test", "Example RSA CA", unstable=["versions"])
    tls_partial.pop("versions")
    write(out, host("198.51.100.13", [
        banner(80, "http", "HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\n", "2026-11-23T00:00:00.000000",
               product="nginx"),
        banner(3389, "rdp", "Remote Desktop Protocol\n", "2026-11-23T01:00:00.000000"),
        banner(8443, "https", "HTTP/1.1 200 OK\r\n", "2026-05-02T01:00:00.000000", ssl=tls_partial),
        banner(500, "ike", "VendorID: ...\n", "2026-11-23T02:00:00.000000", transport="udp",
               isakmp={"version": "1.0", "exchange_type": 2}),
    ]))
    print(f"Fixtures written to {out}")


def write(out: Path, doc: dict) -> None:
    (out / f"{doc['ip_str']}.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures/shodan"))
