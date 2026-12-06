import pytest
import yaml

from pqc_readiness.classification import DatabaseError, load_database
from pqc_readiness.models import AlgorithmObservation, Category, CryptoFunction, Evidence


def obs(function, family, **params):
    return AlgorithmObservation(raw="x", function=CryptoFunction(function), family=family, params=params,
                                evidence=Evidence.ADVERTISED, context="", source_field="")


def test_database_loads_and_every_rule_cites_known_sources(db):
    assert db.version and len(db.rules) > 50
    for r in db.rules:
        assert r.sources and all(s in db.sources for s in r.sources)


@pytest.mark.parametrize("o,rule,cnsa1,cnsa2,category", [
    (obs("key_exchange", "ECDH", curve="P-384"), "kex.ecdh.p384", "approved", "not_in_profile", "classical"),
    (obs("key_exchange", "ECDH"), "kex.ecdh.unknown", "insufficient_information", "not_in_profile", "classical"),
    (obs("key_exchange", "ML-KEM", level=1024), "kex.ml-kem-1024", "not_in_profile", "approved", "approved"),
    (obs("key_exchange", "HYBRID-KEM", pq="ML-KEM-768", classical="X25519"), "kex.hybrid.mlkem768",
     "not_in_profile", "outside_parameters", "post_quantum"),
    (obs("key_exchange", "DH", bits=1024, hash="SHA-1"), "kex.dh.1024", "outside_parameters", "not_in_profile",
     "legacy_or_deprecated"),
    (obs("key_exchange", "DH", bits=2048, hash="SHA-1"), "kex.dh.2048-sha1", "outside_parameters", "not_in_profile",
     "legacy_or_deprecated"),
    (obs("key_exchange", "DH", bits=4096), "kex.dh.3072", "approved", "not_in_profile", "classical"),
    (obs("public_key", "RSA", bits=2048), "pk.rsa.2048", "outside_parameters", "not_in_profile", "classical"),
    (obs("public_key", "RSA", bits=4096), "pk.rsa.3072", "approved", "not_in_profile", "classical"),
    (obs("public_key", "EC", bits=384), "pk.ec.bits384", "insufficient_information", "not_in_profile", "classical"),
    (obs("public_key", "EC", curve="brainpoolP384r1"), "pk.ec.other-curve", "outside_parameters", "not_in_profile",
     "classical"),
    (obs("symmetric_encryption", "AES", key_bits=256, mode="GCM"), "sym.aes256-gcm", "approved", "approved", "approved"),
    (obs("symmetric_encryption", "AES", key_bits=128, mode="GCM"), "sym.aes128", "outside_parameters",
     "outside_parameters", "outside_profile"),
    (obs("symmetric_encryption", "CHACHA20-POLY1305"), "sym.chacha20", "not_in_profile", "not_in_profile",
     "outside_profile"),
    (obs("symmetric_encryption", "RC4"), "sym.rc4", "not_in_profile", "not_in_profile", "legacy_or_deprecated"),
    (obs("signature", "SLH-DSA"), "sig.slh-dsa", "not_in_profile", "explicitly_excluded", "post_quantum"),
    (obs("signature", "RSA", hash="SHA-1"), "sig.sha1", "outside_parameters", "not_in_profile", "legacy_or_deprecated"),
    (obs("signature", "ECDSA", hash="SHA-384", key_curve="P-384"), "sig.ecdsa.p384-sha384", "approved",
     "not_in_profile", "classical"),
    (obs("protocol_version", "TLS", version="1.2"), "proto.tls12", "approved", "explicitly_excluded", "outside_profile"),
    (obs("protocol_version", "TLS", version="1.0"), "proto.tls10", "explicitly_excluded", "explicitly_excluded",
     "legacy_or_deprecated"),
    (obs("hash", "SHA-512"), "hash.sha512", "not_in_profile", "approved", "approved"),
    (obs("compression", "ZLIB"), "comp.any", "not_covered", "not_covered", "not_covered"),
])
def test_rule_matching(db, o, rule, cnsa1, cnsa2, category):
    c = db.classify(o)
    assert c.rule_id == rule
    assert c.profiles["cnsa1"].value == cnsa1
    assert c.profiles["cnsa2"].value == cnsa2
    assert c.category.value == category


def test_not_in_profile_is_not_explicitly_excluded(db):
    """ChaCha20 is absent from CNSA, which must not be reported as prohibited."""
    c = db.classify(obs("symmetric_encryption", "CHACHA20-POLY1305"))
    assert c.profiles["cnsa2"].value == "not_in_profile"


def test_dimensions_are_independent(db):
    # quantum-resistant but explicitly excluded from CNSA 2.0
    c = db.classify(obs("signature", "SLH-DSA"))
    assert c.quantum.value == "resistant" and c.profiles["cnsa2"].value == "explicitly_excluded"
    # quantum-vulnerable but CNSA 1.0 approved and recommended
    c = db.classify(obs("key_exchange", "ECDH", curve="P-384"))
    assert c.quantum.value == "vulnerable" and c.security.value == "recommended" and c.profiles["cnsa1"].value == "approved"


def test_unknown_family_is_unclassified(db):
    c = db.classify(obs("key_exchange", "NEWTHING"))
    assert c.category == Category.UNCLASSIFIED and c.rule_id == "unclassified"
    c = db.classify(obs("key_exchange", None))
    assert c.category == Category.UNCLASSIFIED


def test_invalid_database_rejected(tmp_path):
    bad = {"schema_version": 1, "database_version": "t", "profiles": {"cnsa1": {}, "cnsa2": {}},
           "rules": [{"id": "x", "function": "hash", "family": "SHA-1", "quantum": "unknown", "security": "unknown",
                      "cnsa1": "approved", "cnsa2": "approved", "sources": ["NOPE"]}]}
    (tmp_path / "algorithms.yaml").write_text(yaml.safe_dump(bad))
    (tmp_path / "sources.yaml").write_text(yaml.safe_dump({"A": {"title": "a"}}))
    with pytest.raises(DatabaseError, match="unknown source"):
        load_database(tmp_path / "algorithms.yaml")


def test_custom_database_overrides(tmp_path):
    data = {"schema_version": 1, "database_version": "custom-1", "profiles": {"cnsa1": {}, "cnsa2": {}},
            "rules": [{"id": "h", "function": "hash", "family": "SHA-256", "quantum": "resistant",
                       "security": "recommended", "cnsa1": "approved", "cnsa2": "approved", "sources": ["A"]}]}
    (tmp_path / "algorithms.yaml").write_text(yaml.safe_dump(data))
    (tmp_path / "sources.yaml").write_text(yaml.safe_dump({"A": {"title": "a"}}))
    db = load_database(tmp_path / "algorithms.yaml")
    assert db.version == "custom-1"
    assert db.classify(obs("hash", "SHA-256")).profiles["cnsa1"].value == "approved"
