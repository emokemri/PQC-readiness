"""SSH extractor for Shodan's ``ssh`` banner property.

Shodan semantics (Datapedia, reviewed 2026-12):
  ssh.kex.*_algorithms -> the server's SSH_MSG_KEXINIT name-lists          => ADVERTISED, first = preferred
  ssh.cipher / ssh.mac -> algorithms negotiated in the crawler's session    => NEGOTIATED_BY_SCANNER
  ssh.type / ssh.key   -> host key presented to the crawler (base64 blob)   => PRESENTED

Note: in SSH the *client's* preference order decides the negotiated algorithm (RFC 4253 7.1),
so the server's first-listed algorithm is its preferred *advertised* algorithm, not
necessarily what real clients end up using.
"""

from __future__ import annotations

import base64
import re
import struct

from ..models import AlgorithmObservation, CryptoFunction, Evidence, InformationGap, ServiceRecord

Component = tuple[str, dict]

KEX: dict[str, Component] = {
    "mlkem1024-sha384": ("ML-KEM", {"level": 1024, "hash": "SHA-384"}),
    "mlkem768x25519-sha256": ("HYBRID-KEM", {"pq": "ML-KEM-768", "classical": "X25519", "hash": "SHA-256"}),
    "mlkem768nistp256-sha256": ("HYBRID-KEM", {"pq": "ML-KEM-768", "classical": "P-256", "hash": "SHA-256"}),
    "mlkem1024nistp384-sha384": ("HYBRID-KEM", {"pq": "ML-KEM-1024", "classical": "P-384", "hash": "SHA-384"}),
    "sntrup761x25519-sha512": ("HYBRID-KEM", {"pq": "sntrup761", "classical": "X25519", "hash": "SHA-512"}),
    "sntrup761x25519-sha512@openssh.com": ("HYBRID-KEM", {"pq": "sntrup761", "classical": "X25519", "hash": "SHA-512"}),
    "curve25519-sha256": ("ECDH", {"curve": "X25519", "hash": "SHA-256"}),
    "curve25519-sha256@libssh.org": ("ECDH", {"curve": "X25519", "hash": "SHA-256"}),
    "curve448-sha512": ("ECDH", {"curve": "X448", "hash": "SHA-512"}),
    "ecdh-sha2-nistp256": ("ECDH", {"curve": "P-256", "hash": "SHA-256"}),
    "ecdh-sha2-nistp384": ("ECDH", {"curve": "P-384", "hash": "SHA-384"}),
    "ecdh-sha2-nistp521": ("ECDH", {"curve": "P-521", "hash": "SHA-512"}),
    "diffie-hellman-group1-sha1": ("DH", {"bits": 1024, "hash": "SHA-1"}),
    "diffie-hellman-group14-sha1": ("DH", {"bits": 2048, "hash": "SHA-1"}),
    "diffie-hellman-group14-sha256": ("DH", {"bits": 2048, "hash": "SHA-256"}),
    "diffie-hellman-group15-sha512": ("DH", {"bits": 3072, "hash": "SHA-512"}),
    "diffie-hellman-group16-sha512": ("DH", {"bits": 4096, "hash": "SHA-512"}),
    "diffie-hellman-group17-sha512": ("DH", {"bits": 6144, "hash": "SHA-512"}),
    "diffie-hellman-group18-sha512": ("DH", {"bits": 8192, "hash": "SHA-512"}),
    # group exchange: modulus size chosen at runtime -> unknown
    "diffie-hellman-group-exchange-sha1": ("DH", {"hash": "SHA-1", "group_exchange": True}),
    "diffie-hellman-group-exchange-sha256": ("DH", {"hash": "SHA-256", "group_exchange": True}),
    "rsa1024-sha1": ("RSA-KT", {"bits": 1024, "hash": "SHA-1"}),
    "rsa2048-sha256": ("RSA-KT", {"bits": 2048, "hash": "SHA-256"}),
}
SIGNALLING = re.compile(r"^(ext-info-[cs]|kex-strict-[cs]-v\d+@openssh\.com|kex-strict-[cs]|ping@openssh\.com)$")

HOSTKEY: dict[str, Component] = {
    "ssh-rsa": ("RSA", {"hash": "SHA-1"}),
    "rsa-sha2-256": ("RSA", {"hash": "SHA-256"}),
    "rsa-sha2-512": ("RSA", {"hash": "SHA-512"}),
    "ssh-dss": ("DSA", {"hash": "SHA-1"}),
    "ecdsa-sha2-nistp256": ("ECDSA", {"hash": "SHA-256", "key_curve": "P-256"}),
    "ecdsa-sha2-nistp384": ("ECDSA", {"hash": "SHA-384", "key_curve": "P-384"}),
    "ecdsa-sha2-nistp521": ("ECDSA", {"hash": "SHA-512", "key_curve": "P-521"}),
    "ssh-ed25519": ("EdDSA", {"curve": "Ed25519"}),
    "ssh-ed448": ("EdDSA", {"curve": "Ed448"}),
    "ssh-mldsa87": ("ML-DSA", {"level": 87}),
    "ssh-mldsa-87": ("ML-DSA", {"level": 87}),
    "ssh-mldsa65": ("ML-DSA", {"level": 65}),
    "ssh-mldsa-65": ("ML-DSA", {"level": 65}),
    "ssh-mldsa44": ("ML-DSA", {"level": 44}),
    "ssh-mldsa-44": ("ML-DSA", {"level": 44}),
}

CIPHERS: dict[str, Component] = {
    "aes256-gcm@openssh.com": ("AES", {"key_bits": 256, "mode": "GCM"}),
    "aead_aes_256_gcm": ("AES", {"key_bits": 256, "mode": "GCM"}),
    "aes128-gcm@openssh.com": ("AES", {"key_bits": 128, "mode": "GCM"}),
    "aead_aes_128_gcm": ("AES", {"key_bits": 128, "mode": "GCM"}),
    "chacha20-poly1305@openssh.com": ("CHACHA20-POLY1305", {"key_bits": 256}),
    "aes256-ctr": ("AES", {"key_bits": 256, "mode": "CTR"}),
    "aes192-ctr": ("AES", {"key_bits": 192, "mode": "CTR"}),
    "aes128-ctr": ("AES", {"key_bits": 128, "mode": "CTR"}),
    "aes256-cbc": ("AES", {"key_bits": 256, "mode": "CBC"}),
    "aes192-cbc": ("AES", {"key_bits": 192, "mode": "CBC"}),
    "aes128-cbc": ("AES", {"key_bits": 128, "mode": "CBC"}),
    "rijndael-cbc@lysator.liu.se": ("AES", {"key_bits": 256, "mode": "CBC"}),
    "3des-cbc": ("3DES", {"key_bits": 168, "mode": "CBC"}),
    "3des-ctr": ("3DES", {"key_bits": 168, "mode": "CTR"}),
    "des-cbc": ("DES", {}),
    "blowfish-cbc": ("BLOWFISH", {}),
    "cast128-cbc": ("CAST128", {}),
    "idea-cbc": ("IDEA", {}),
    "arcfour": ("RC4", {}), "arcfour128": ("RC4", {}), "arcfour256": ("RC4", {}),
    "none": ("NULL", {}),
}
AEAD_CIPHERS = {"aes256-gcm@openssh.com": "AES-256-GCM", "aead_aes_256_gcm": "AES-256-GCM",
                "aes128-gcm@openssh.com": "AES-128-GCM", "aead_aes_128_gcm": "AES-128-GCM",
                "chacha20-poly1305@openssh.com": "CHACHA20-POLY1305"}


def parse_mac(name: str) -> Component | None:
    n = name.lower()
    if n == "none":
        return "NONE", {}
    if n.startswith("aead_aes_256_gcm"):
        return "AEAD", {"cipher": "AES-256-GCM"}
    if n.startswith("aead_aes_128_gcm"):
        return "AEAD", {"cipher": "AES-128-GCM"}
    m = re.match(r"umac-(64|128)", n)
    if m:
        return "UMAC", {"bits": int(m.group(1)), "etm": "etm" in n}
    m = re.match(r"hmac-(sha2-256|sha2-512|sha1|sha256|sha512|md5|ripemd160)", n)
    if m:
        h = {"sha2-256": "SHA-256", "sha256": "SHA-256", "sha2-512": "SHA-512", "sha512": "SHA-512",
             "sha1": "SHA-1", "md5": "MD5", "ripemd160": "RIPEMD-160"}[m.group(1)]
        return "HMAC", {"hash": h, "etm": "etm" in n, "truncated": n.split("@")[0].endswith("-96")}
    return None


def parse_kex(name: str) -> Component | None:
    n = name.lower()
    if n in KEX:
        fam, params = KEX[n]
        return fam, dict(params)
    if SIGNALLING.match(n):
        return "SIGNAL", {}
    if n.startswith("gss-"):
        return "GSSAPI", {}
    if "mlkem" in n or "kyber" in n or "sntrup" in n:
        return "HYBRID-KEM", {}
    return None


def parse_hostkey_alg(name: str) -> Component | None:
    n = name.lower()
    base = re.sub(r"-cert-v01@openssh\.com$", "", n)
    base = re.sub(r"^sk-", "", base).replace("@openssh.com", "")
    if base in HOSTKEY:
        fam, params = HOSTKEY[base]
        params = dict(params)
        if base != n:
            params["certificate"] = n.endswith("-cert-v01@openssh.com")
            params["security_key"] = n.startswith("sk-")
        return fam, params
    if "mldsa" in base or "ml-dsa" in base:
        return "ML-DSA", {}
    return None


def parse_host_key_blob(key_b64: str) -> tuple[str | None, dict]:
    """Decode an SSH public key blob (RFC 4253 6.6) to obtain the key type and size/curve."""
    try:
        blob = base64.b64decode(key_b64.strip().split()[-1] if " " in key_b64.strip() else key_b64, validate=False)
        fields, off = [], 0
        while off < len(blob) and len(fields) < 3:
            (length,) = struct.unpack(">I", blob[off:off + 4])
            off += 4
            fields.append(blob[off:off + length])
            off += length
        ktype = fields[0].decode("ascii")
    except Exception:  # noqa: BLE001 - malformed blob -> unknown
        return None, {}
    if ktype == "ssh-rsa" and len(fields) >= 3:
        modulus = fields[2].lstrip(b"\x00")
        return "RSA", {"bits": len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else 0}
    if ktype.startswith("ecdsa-sha2-") and len(fields) >= 2:
        curve = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}.get(fields[1].decode("ascii", "replace"))
        return "EC", ({"curve": curve} if curve else {})
    if ktype == "ssh-ed25519":
        return "EdDSA", {"curve": "Ed25519"}
    if ktype == "ssh-ed448":
        return "EdDSA", {"curve": "Ed448"}
    if ktype == "ssh-dss" and len(fields) >= 2:
        p = fields[1].lstrip(b"\x00")
        return "DSA", {"bits": len(p) * 8}
    if "mldsa" in ktype:
        lvl = re.search(r"(44|65|87)", ktype)
        return "ML-DSA", ({"level": int(lvl.group(1))} if lvl else {})
    return None, {"type": ktype}


class SSHExtractor:
    protocol = "ssh"

    def applies(self, banner: dict) -> bool:
        return isinstance(banner.get("ssh"), dict)

    def extract(self, banner: dict, service: ServiceRecord) -> None:
        ssh = banner["ssh"]
        kex = ssh.get("kex") or {}
        meta: dict = {}
        service.metadata["ssh"] = meta
        obs = service.observations

        # protocol version from the identification string ("SSH-2.0-OpenSSH_9.6")
        data = str(banner.get("data") or "")
        m = re.search(r"SSH-(\d\.\d+)-(\S*)", data)
        if m:
            meta["identification"] = f"SSH-{m.group(1)}-{m.group(2)}"
            obs.append(AlgorithmObservation(raw=f"SSH-{m.group(1)}", function=CryptoFunction.PROTOCOL, family="SSH",
                                            params={"version": m.group(1)}, evidence=Evidence.PRESENTED,
                                            context="SSH identification string", source_field="data"))
        else:
            service.gaps.append(InformationGap(CryptoFunction.PROTOCOL, "SSH identification string not available", "data"))

        lists = [
            ("kex_algorithms", CryptoFunction.KEY_EXCHANGE, parse_kex),
            ("server_host_key_algorithms", CryptoFunction.SIGNATURE, parse_hostkey_alg),
            ("encryption_algorithms", CryptoFunction.SYMMETRIC, self._cipher),
            ("mac_algorithms", CryptoFunction.MAC, parse_mac),
            ("compression_algorithms", CryptoFunction.COMPRESSION, self._compression),
        ]
        if not kex:
            service.gaps.append(InformationGap(None, "SSH KEXINIT algorithm lists not reported", "ssh.kex"))
        for field, function, parser in lists:
            names = kex.get(field)
            if not isinstance(names, list) or not names:
                if kex:
                    service.gaps.append(InformationGap(function, f"No '{field}' list reported", f"ssh.kex.{field}"))
                continue
            meta[field] = list(names)
            real_idx = 0
            for name in names:
                parsed = parser(str(name))
                fam, params = parsed if parsed else (None, {})
                fn = CryptoFunction.SIGNALLING if fam == "SIGNAL" else function
                # signalling pseudo-algorithms do not take part in preference order
                position = None if fn == CryptoFunction.SIGNALLING else real_idx
                obs.append(AlgorithmObservation(
                    raw=str(name), function=fn, family=fam, params=params, evidence=Evidence.ADVERTISED,
                    context=f"Server KEXINIT {field}", source_field=f"ssh.kex.{field}",
                    position=position, preferred=position == 0))
                if position is not None:
                    real_idx += 1

        meta["strict_kex"] = any("kex-strict-s" in str(n) for n in kex.get("kex_algorithms") or [])
        meta["pq_kex_preferred"] = bool(kex.get("kex_algorithms")) and \
            (parse_kex(str(kex["kex_algorithms"][0])) or ("",))[0] in ("HYBRID-KEM", "ML-KEM")

        # negotiated by Shodan's crawler
        if ssh.get("cipher"):
            parsed = self._cipher(str(ssh["cipher"]))
            obs.append(AlgorithmObservation(
                raw=str(ssh["cipher"]), function=CryptoFunction.SYMMETRIC, family=parsed[0] if parsed else None,
                params=parsed[1] if parsed else {}, evidence=Evidence.NEGOTIATED_BY_SCANNER,
                context="Cipher negotiated by Shodan crawler", source_field="ssh.cipher"))
            meta["negotiated_cipher"] = ssh["cipher"]
        if ssh.get("mac"):
            mac_name = str(ssh["mac"])
            parsed = parse_mac(mac_name)
            if parsed is None and str(ssh.get("cipher", "")).lower() in AEAD_CIPHERS:
                parsed = ("AEAD", {"cipher": AEAD_CIPHERS[str(ssh["cipher"]).lower()]})
            obs.append(AlgorithmObservation(
                raw=mac_name, function=CryptoFunction.MAC, family=parsed[0] if parsed else None,
                params=parsed[1] if parsed else {}, evidence=Evidence.NEGOTIATED_BY_SCANNER,
                context="MAC negotiated by Shodan crawler", source_field="ssh.mac"))
            meta["negotiated_mac"] = ssh["mac"]

        # host key presented
        if ssh.get("key"):
            fam, params = parse_host_key_blob(str(ssh["key"]))
            if fam is None and ssh.get("type"):
                parsed = parse_hostkey_alg(str(ssh["type"]))
                fam = {"RSA": "RSA", "DSA": "DSA", "ECDSA": "EC", "EdDSA": "EdDSA", "ML-DSA": "ML-DSA"}.get(
                    parsed[0]) if parsed else None
            meta["host_key_type"] = ssh.get("type")
            meta["host_key_fingerprint"] = ssh.get("fingerprint")
            obs.append(AlgorithmObservation(
                raw=f"{ssh.get('type') or 'host key'} {params.get('bits') or params.get('curve') or ''}".strip(),
                function=CryptoFunction.PUBLIC_KEY, family=fam, params={k: v for k, v in params.items() if k != "type"},
                evidence=Evidence.PRESENTED, context="Host key presented to Shodan crawler", source_field="ssh.key"))
            # RSA host-key signature algorithms are made with this key: attach its size
            if fam == "RSA" and params.get("bits"):
                for o in obs:
                    if o.function == CryptoFunction.SIGNATURE and o.family == "RSA" and o.source_field.startswith("ssh."):
                        o.params["key_bits"] = params["bits"]
        else:
            service.gaps.append(InformationGap(CryptoFunction.PUBLIC_KEY, "SSH host key not reported", "ssh.key"))

        # group-exchange sizes are negotiated at runtime -> explicit gap
        if any("group-exchange" in str(n) for n in kex.get("kex_algorithms") or []):
            service.gaps.append(InformationGap(CryptoFunction.KEY_EXCHANGE,
                                               "Diffie-Hellman group-exchange modulus size cannot be determined passively",
                                               "ssh.kex.kex_algorithms"))

    @staticmethod
    def _cipher(name: str) -> Component | None:
        n = name.lower()
        if n in CIPHERS:
            fam, params = CIPHERS[n]
            return fam, dict(params)
        return None

    @staticmethod
    def _compression(name: str) -> Component | None:
        n = name.lower()
        return {"none": ("NONE", {}), "zlib": ("ZLIB", {}), "zlib@openssh.com": ("ZLIB-DELAYED", {})}.get(n)
