"""Decomposition of TLS identifiers (cipher suites, groups, signature algorithms, versions).

Cipher suites are decomposed into their cryptographic functions so that each component
can be classified independently. Both OpenSSL names (``ECDHE-RSA-AES256-GCM-SHA384``,
used by Shodan) and IANA names (``TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384``) are accepted.
Unknown tokens yield ``None`` components rather than guesses.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

Component = tuple[str, dict]        # (family, params)


@dataclass
class SuiteComponents:
    name: str
    tls13: bool = False
    kex: Component | None = None       # None for TLS 1.3 (negotiated separately)
    auth: str | None = None            # RSA / ECDSA / DSA / ANON / PSK / None (TLS 1.3: from cert)
    cipher: Component | None = None
    mac: Component | None = None
    prf_hash: str | None = None
    unparsed: list[str] = field(default_factory=list)

    @property
    def parsed(self) -> bool:
        return self.cipher is not None and not self.unparsed


# --- bulk ciphers -----------------------------------------------------------------------
# (regex over the normalised name, family, params, aead?)
_CIPHERS: list[tuple[str, str, dict, bool]] = [
    (r"CHACHA20[-_]POLY1305", "CHACHA20-POLY1305", {"key_bits": 256}, True),
    (r"AES[-_]?256[-_]GCM", "AES", {"key_bits": 256, "mode": "GCM"}, True),
    (r"AES[-_]?128[-_]GCM", "AES", {"key_bits": 128, "mode": "GCM"}, True),
    (r"AES[-_]?256[-_]CCM(?:[-_]?8)?", "AES", {"key_bits": 256, "mode": "CCM"}, True),
    (r"AES[-_]?128[-_]CCM(?:[-_]?8)?", "AES", {"key_bits": 128, "mode": "CCM"}, True),
    (r"AES[-_]?256(?:[-_]CBC)?", "AES", {"key_bits": 256, "mode": "CBC"}, False),
    (r"AES[-_]?128(?:[-_]CBC)?", "AES", {"key_bits": 128, "mode": "CBC"}, False),
    (r"ARIA[-_]?256[-_]GCM", "ARIA", {"key_bits": 256, "mode": "GCM"}, True),
    (r"ARIA[-_]?128[-_]GCM", "ARIA", {"key_bits": 128, "mode": "GCM"}, True),
    (r"ARIA[-_]?(256|128)(?:[-_]CBC)?", "ARIA", {"mode": "CBC"}, False),
    (r"CAMELLIA[-_]?256(?:[-_]CBC)?", "CAMELLIA", {"key_bits": 256, "mode": "CBC"}, False),
    (r"CAMELLIA[-_]?128(?:[-_]CBC)?", "CAMELLIA", {"key_bits": 128, "mode": "CBC"}, False),
    (r"CAMELLIA[-_]?(256|128)[-_]GCM", "CAMELLIA", {"mode": "GCM"}, True),
    (r"(?:DES[-_]CBC3|3DES[-_]EDE[-_]CBC|DES[-_]EDE3[-_]CBC)", "3DES", {"key_bits": 168, "mode": "CBC"}, False),
    (r"DES(?:40)?[-_]CBC", "DES", {"key_bits": 56, "mode": "CBC"}, False),
    (r"RC4(?:[-_](?:40|128))?", "RC4", {}, False),
    (r"RC2(?:[-_]CBC)?(?:[-_]40)?", "RC2", {}, False),
    (r"SEED(?:[-_]CBC)?", "SEED", {"key_bits": 128, "mode": "CBC"}, False),
    (r"IDEA(?:[-_]CBC)?", "IDEA", {"key_bits": 128, "mode": "CBC"}, False),
    (r"NULL", "NULL", {}, False),
]

_HASHES = {"SHA": "SHA-1", "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "MD5": "MD5"}

# key exchange / authentication prefixes (OpenSSL and IANA spellings normalised to '-')
_PREFIXES: dict[str, tuple[Component | None, str | None]] = {
    "": (("RSA-KT", {}), "RSA"),
    "RSA": (("RSA-KT", {}), "RSA"),
    "ECDHE-RSA": (("ECDH", {"ephemeral": True}), "RSA"),
    "ECDHE-ECDSA": (("ECDH", {"ephemeral": True}), "ECDSA"),
    "DHE-RSA": (("DH", {"ephemeral": True}), "RSA"),
    "EDH-RSA": (("DH", {"ephemeral": True}), "RSA"),
    "DHE-DSS": (("DH", {"ephemeral": True}), "DSA"),
    "EDH-DSS": (("DH", {"ephemeral": True}), "DSA"),
    "ECDH-RSA": (("ECDH", {"ephemeral": False}), "RSA"),
    "ECDH-ECDSA": (("ECDH", {"ephemeral": False}), "ECDSA"),
    "DH-RSA": (("DH", {"ephemeral": False}), "RSA"),
    "DH-DSS": (("DH", {"ephemeral": False}), "DSA"),
    "ADH": (("ANON-DH", {}), "ANON"),
    "AECDH": (("ANON-DH", {}), "ANON"),
    "DH-ANON": (("ANON-DH", {}), "ANON"),
    "ECDH-ANON": (("ANON-DH", {}), "ANON"),
    "PSK": (("PSK", {}), "PSK"),
    "DHE-PSK": (("PSK", {"ephemeral": True}), "PSK"),
    "ECDHE-PSK": (("PSK", {"ephemeral": True}), "PSK"),
    "RSA-PSK": (("PSK", {}), "PSK"),
}
_EXPORT = re.compile(r"(^|-)EXP(1024)?(-|$)|EXPORT")


def parse_cipher_suite(name: str) -> SuiteComponents:
    raw = name.strip()
    norm = raw.upper()
    result = SuiteComponents(name=raw)

    if norm.startswith("TLS_") and "_WITH_" not in norm:
        # TLS 1.3 suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, ...
        result.tls13 = True
        body = norm[4:]
        prefix = ""
    elif "_WITH_" in norm:
        left, body = norm.split("_WITH_", 1)
        prefix = left.removeprefix("TLS_").removeprefix("SSL_").replace("_", "-")
        if "EXPORT" in prefix:
            prefix = "EXPORT"
    else:
        body, prefix = norm, None

    # locate the bulk cipher
    for pattern, family, params, aead in _CIPHERS:
        m = re.search(r"(?:^|[-_])(" + pattern + r")(?=$|[-_])", body)
        if not m:
            continue
        result.cipher = (family, dict(params))
        before = body[: m.start(1)].strip("-_")
        after = body[m.end(1):].strip("-_")
        if prefix is None:            # OpenSSL format: kex/auth precedes the cipher
            prefix = before
        tail = after.replace("_", "").replace("-", "")
        tail = tail.removesuffix("8")  # CCM8 remnants
        hash_name = _HASHES.get(tail) if tail else None
        if tail and hash_name is None:
            result.unparsed.append(after)
        if aead:
            result.mac = ("AEAD", {"cipher": _aead_label(family, params)})
            result.prf_hash = hash_name or ("SHA-256" if family == "CHACHA20-POLY1305" else None)
        elif family == "NULL" and hash_name is None:
            result.mac = ("NONE", {})
        else:
            result.mac = ("HMAC", {"hash": hash_name}) if hash_name else None
            if hash_name in ("SHA-256", "SHA-384"):
                result.prf_hash = hash_name
        break
    else:
        result.unparsed.append(body)
        return result

    if result.tls13:
        return result

    if _EXPORT.search(norm) or prefix == "EXPORT":
        result.kex, result.auth = ("EXPORT", {}), None
        return result
    prefix = (prefix or "").replace("_", "-")
    if prefix in _PREFIXES:
        kex, auth = _PREFIXES[prefix]
        result.kex = (kex[0], dict(kex[1])) if kex else None
        result.auth = auth
    else:
        result.unparsed.append(prefix)
    return result


def _aead_label(family: str, params: dict) -> str:
    if family == "AES":
        return f"AES-{params.get('key_bits')}-{params.get('mode')}"
    return family


# --- TLS 1.3 key exchange groups reported by Shodan (ssl.kex_groups) ---------------------
TLS_GROUPS: dict[str, Component] = {
    "X25519MLKEM768": ("HYBRID-KEM", {"pq": "ML-KEM-768", "classical": "X25519"}),
    "SECP256R1MLKEM768": ("HYBRID-KEM", {"pq": "ML-KEM-768", "classical": "P-256"}),
    "SECP384R1MLKEM1024": ("HYBRID-KEM", {"pq": "ML-KEM-1024", "classical": "P-384"}),
    "MLKEM512": ("ML-KEM", {"level": 512}),
    "MLKEM768": ("ML-KEM", {"level": 768}),
    "MLKEM1024": ("ML-KEM", {"level": 1024}),
    "X25519KYBER768DRAFT00": ("HYBRID-KEM", {"pq": "Kyber-768-draft", "classical": "X25519"}),
    "SECP256R1KYBER768DRAFT00": ("HYBRID-KEM", {"pq": "Kyber-768-draft", "classical": "P-256"}),
    # classical groups, in case future Shodan data includes them
    "X25519": ("ECDH", {"curve": "X25519"}),
    "X448": ("ECDH", {"curve": "X448"}),
    "SECP256R1": ("ECDH", {"curve": "P-256"}),
    "SECP384R1": ("ECDH", {"curve": "P-384"}),
    "SECP521R1": ("ECDH", {"curve": "P-521"}),
    "FFDHE2048": ("DH", {"bits": 2048}),
    "FFDHE3072": ("DH", {"bits": 3072}),
    "FFDHE4096": ("DH", {"bits": 4096}),
    "FFDHE6144": ("DH", {"bits": 6144}),
    "FFDHE8192": ("DH", {"bits": 8192}),
}


def parse_group(name: str) -> Component | None:
    key = re.sub(r"[^A-Z0-9]", "", name.upper())
    if key in TLS_GROUPS:
        fam, params = TLS_GROUPS[key]
        return fam, dict(params)
    if "MLKEM" in key or "KYBER" in key:
        return "HYBRID-KEM", {}
    return None


# --- protocol versions --------------------------------------------------------------------
def parse_version(raw: str) -> tuple[bool, str | None, str | None]:
    """Return (supported, family, version) for Shodan strings like 'TLSv1.2' or '-SSLv3'."""
    s = raw.strip()
    supported = not s.startswith("-")
    s = s.lstrip("-").upper().replace(" ", "")
    m = re.fullmatch(r"(TLS|SSL|DTLS)V?(\d)(?:\.(\d))?", s)
    if not m:
        return supported, None, None
    fam, major, minor = m.group(1), m.group(2), m.group(3) or "0"
    if fam == "DTLS":
        return supported, "DTLS", f"{major}.{minor}"
    return supported, fam, f"{major}.{minor}"


# --- certificate signature algorithms --------------------------------------------------------
def parse_signature_algorithm(sig_alg: str) -> Component | None:
    s = sig_alg.strip().lower().replace("_", "-")
    hash_m = re.search(r"(sha-?(?:1|224|256|384|512)|md5|md2)", s)
    hash_name = None
    if hash_m:
        h = hash_m.group(1).replace("-", "")
        hash_name = {"sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
                     "sha512": "SHA-512", "md5": "MD5", "md2": "MD5"}[h]
    params: dict = {"hash": hash_name} if hash_name else {}
    if "ml-dsa" in s or "mldsa" in s:
        lvl = re.search(r"(44|65|87)", s)
        return "ML-DSA", ({"level": int(lvl.group(1))} if lvl else {})
    if "slh-dsa" in s or "sphincs" in s:
        return "SLH-DSA", {}
    if "ed25519" in s or "ed448" in s:
        return "EdDSA", {"curve": "Ed25519" if "25519" in s else "Ed448"}
    if "ecdsa" in s:
        return "ECDSA", params
    if "pss" in s:
        params["padding"] = "PSS"
        return "RSA", params
    if "rsa" in s:
        params["padding"] = "PKCS1v1.5"
        return "RSA", params
    if "dsa" in s:
        return "DSA", params
    return None


CURVE_NAMES = {
    "secp256r1": "P-256", "prime256v1": "P-256", "nistp256": "P-256", "p-256": "P-256",
    "secp384r1": "P-384", "nistp384": "P-384", "p-384": "P-384",
    "secp521r1": "P-521", "nistp521": "P-521", "p-521": "P-521",
}


def normalise_curve(name: str | None) -> str | None:
    if not name:
        return None
    return CURVE_NAMES.get(name.lower(), name)
