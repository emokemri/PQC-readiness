import pytest

from pqc_readiness.extractors.tls_names import parse_cipher_suite, parse_group, parse_signature_algorithm, parse_version


@pytest.mark.parametrize("name,kex,auth,cipher,mac,prf", [
    ("ECDHE-RSA-AES256-GCM-SHA384", "ECDH", "RSA", ("AES", 256, "GCM"), "AEAD", "SHA-384"),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDH", "ECDSA", ("AES", 128, "GCM"), "AEAD", "SHA-256"),
    ("AES256-SHA", "RSA-KT", "RSA", ("AES", 256, "CBC"), "HMAC", None),
    ("DES-CBC3-SHA", "RSA-KT", "RSA", ("3DES", 168, "CBC"), "HMAC", None),
    ("EDH-RSA-DES-CBC3-SHA", "DH", "RSA", ("3DES", 168, "CBC"), "HMAC", None),
    ("DHE-RSA-AES256-SHA", "DH", "RSA", ("AES", 256, "CBC"), "HMAC", None),
    ("ECDHE-ECDSA-CHACHA20-POLY1305", "ECDH", "ECDSA", ("CHACHA20-POLY1305", 256, None), "AEAD", "SHA-256"),
    ("ADH-AES256-GCM-SHA384", "ANON-DH", "ANON", ("AES", 256, "GCM"), "AEAD", "SHA-384"),
    ("TLS_RSA_WITH_RC4_128_MD5", "RSA-KT", "RSA", ("RC4", None, None), "HMAC", None),
    ("ECDHE-RSA-AES256-SHA384", "ECDH", "RSA", ("AES", 256, "CBC"), "HMAC", "SHA-384"),
])
def test_tls12_suites(name, kex, auth, cipher, mac, prf):
    c = parse_cipher_suite(name)
    assert c.parsed and not c.tls13
    assert c.kex[0] == kex and c.auth == auth
    assert c.cipher[0] == cipher[0]
    assert c.cipher[1].get("key_bits") == cipher[1] and c.cipher[1].get("mode") == cipher[2]
    assert c.mac[0] == mac
    assert c.prf_hash == prf


def test_tls13_suite_has_no_kex():
    c = parse_cipher_suite("TLS_AES_256_GCM_SHA384")
    assert c.tls13 and c.kex is None and c.cipher == ("AES", {"key_bits": 256, "mode": "GCM"})
    assert c.prf_hash == "SHA-384"


def test_export_and_unknown():
    assert parse_cipher_suite("EXP-RC4-MD5").kex[0] == "EXPORT"
    assert parse_cipher_suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5").kex[0] == "EXPORT"
    assert not parse_cipher_suite("FOO-BAR").parsed
    assert not parse_cipher_suite("SRP-AES-256-CBC-SHA").parsed   # prefix not understood -> not guessed


def test_groups_and_versions():
    assert parse_group("X25519MLKEM768") == ("HYBRID-KEM", {"pq": "ML-KEM-768", "classical": "X25519"})
    assert parse_group("SecP384r1MLKEM1024")[1]["pq"] == "ML-KEM-1024"
    assert parse_group("MLKEM1024") == ("ML-KEM", {"level": 1024})
    assert parse_group("SomethingNew") is None
    assert parse_version("-TLSv1.1") == (False, "TLS", "1.1")
    assert parse_version("TLSv1") == (True, "TLS", "1.0")
    assert parse_version("SSLv3") == (True, "SSL", "3.0")


def test_signature_algorithms():
    assert parse_signature_algorithm("sha256WithRSAEncryption") == ("RSA", {"hash": "SHA-256", "padding": "PKCS1v1.5"})
    assert parse_signature_algorithm("ecdsa-with-SHA384") == ("ECDSA", {"hash": "SHA-384"})
    assert parse_signature_algorithm("ML-DSA-87") == ("ML-DSA", {"level": 87})
    assert parse_signature_algorithm("sha1WithRSAEncryption")[1]["hash"] == "SHA-1"
