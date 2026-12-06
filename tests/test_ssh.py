import base64
import struct

from pqc_readiness.extractors import EXTRACTORS, build_service
from pqc_readiness.extractors.ssh import parse_host_key_blob, parse_hostkey_alg, parse_kex, parse_mac
from pqc_readiness.models import CryptoFunction, Evidence


def _s(b):
    return struct.pack(">I", len(b)) + b


def test_parse_names():
    assert parse_kex("mlkem768x25519-sha256")[0] == "HYBRID-KEM"
    assert parse_kex("ext-info-s") == ("SIGNAL", {})
    assert parse_kex("diffie-hellman-group14-sha1") == ("DH", {"bits": 2048, "hash": "SHA-1"})
    assert parse_kex("unknown-kex@example.com") is None
    assert parse_hostkey_alg("ssh-ed25519-cert-v01@openssh.com")[0] == "EdDSA"
    assert parse_hostkey_alg("sk-ecdsa-sha2-nistp256@openssh.com")[1]["key_curve"] == "P-256"
    assert parse_mac("hmac-sha2-512-etm@openssh.com")[1]["hash"] == "SHA-512"
    assert parse_mac("umac-64@openssh.com") == ("UMAC", {"bits": 64, "etm": False})


def test_host_key_blob_rsa_size():
    n = (1 << 3071) | 1
    blob = _s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(b"\x00" + n.to_bytes(384, "big"))
    assert parse_host_key_blob(base64.b64encode(blob).decode()) == ("RSA", {"bits": 3072})
    blob = _s(b"ecdsa-sha2-nistp384") + _s(b"nistp384") + _s(b"\x04" + b"\x01" * 96)
    assert parse_host_key_blob(base64.b64encode(blob).decode()) == ("EC", {"curve": "P-384"})
    assert parse_host_key_blob("not base64!!")[0] is None


def test_ssh_extraction_order_and_evidence():
    banner = {"port": 22, "data": "SSH-2.0-OpenSSH_9.6", "ssh": {
        "kex": {"kex_algorithms": ["ext-info-s", "curve25519-sha256", "sntrup761x25519-sha512@openssh.com"],
                "server_host_key_algorithms": ["ssh-ed25519"], "encryption_algorithms": ["aes256-gcm@openssh.com"],
                "mac_algorithms": ["hmac-sha2-256"], "compression_algorithms": ["none"]},
        "cipher": "aes256-gcm@openssh.com", "mac": "hmac-sha2-256"}}
    svc = build_service("192.0.2.1", banner, EXTRACTORS)
    kex = [o for o in svc.observations if o.function == CryptoFunction.KEY_EXCHANGE]
    # signalling pseudo-algorithm does not consume the "preferred" slot
    assert kex[0].raw == "curve25519-sha256" and kex[0].preferred and kex[0].position == 0
    assert kex[1].family == "HYBRID-KEM" and not kex[1].preferred
    assert any(o.function == CryptoFunction.SIGNALLING for o in svc.observations)
    neg = [o for o in svc.observations if o.evidence == Evidence.NEGOTIATED_BY_SCANNER]
    assert {o.function for o in neg} == {CryptoFunction.SYMMETRIC, CryptoFunction.MAC}
    assert svc.metadata["ssh"]["pq_kex_preferred"] is False
    assert any("host key" in g.description for g in svc.gaps)
