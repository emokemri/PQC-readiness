"""Recommendations generated from findings. Each recommendation states why it applies,
which services it affects and which sources support it. Order = suggested sequence."""

from __future__ import annotations

from .service import ServiceAssessment


def _affected(services: list[ServiceAssessment], *finding_ids: str) -> list[str]:
    return [s.service_id for s in services if any(f.id in finding_ids for f in s.findings)]


def build_recommendations(services: list[ServiceAssessment]) -> list[dict]:
    assessed = [s for s in services if s.assessed]
    recs: list[dict] = []

    def add(rid, title, rationale, actions, affected, sources, always=False):
        if affected or always:
            recs.append({"id": rid, "title": title, "rationale": rationale, "actions": actions,
                         "affected_services": affected, "sources": sources})

    add("R1", "Remove broken and deprecated protocols and algorithms",
        "Classical weaknesses can be exploited today and complicate PQC migration testing.",
        ["Disable SSL 2.0/3.0, TLS 1.0/1.1 and SSH-1 compatibility.",
         "Remove RC4, DES/3DES, NULL, EXPORT and anonymous suites; remove SHA-1/MD5 based signatures and MACs.",
         "Replace RSA keys below 2048 bits and DH groups below 2048 bits.",
         "Make sure the server's preferred algorithms are modern AEAD ciphers with ephemeral key exchange."],
        _affected(assessed, "F-LEGACY-PROTOCOL", "F-BROKEN-ALGORITHM", "F-DEPRECATED-ALGORITHM", "F-WEAK-PREFERRED"),
        ["RFC8996", "RFC7465", "NIST-SP800-131A", "RFC9142"])

    add("R2", "Enable TLS 1.3 where it is missing",
        "Standardised hybrid PQ key exchange for TLS is only available in TLS 1.3, and the CNSA 2.0 TLS profile "
        "requires TLS 1.3. Services without TLS 1.3 cannot adopt PQC key exchange without a stack upgrade.",
        ["Upgrade TLS libraries, web servers, load balancers and appliances to versions supporting TLS 1.3.",
         "Prioritise services also lacking forward secrecy (RSA key transport)."],
        _affected(assessed, "F-NO-TLS13"), ["DRAFT-CNSA2-TLS", "RFC9151"])

    add("R3", "Enable hybrid post-quantum key exchange on internet-facing services",
        "Key exchange is the part of the stack exposed to harvest-now-decrypt-later collection. Hybrid ML-KEM key "
        "exchange is widely available and keeps classical security if the PQ component fails.",
        ["TLS 1.3: enable X25519MLKEM768 (broad client support) and, where CNSA 2.0 applies, SecP384r1MLKEM1024 "
         "or ML-KEM-1024.",
         "SSH: upgrade to a release that supports mlkem768x25519-sha256 (OpenSSH 9.9+, default since 10.0) and list "
         "it first; where CNSA 2.0 applies, use mlkem1024nistp384-sha384 / mlkem1024-sha384 when supported.",
         "Start with services carrying long-lived confidential data (remote access, APIs, data transfer).",
         "Prioritise web servers and cloud services, where CNSA 2.0 expects support and preference by 2025 and exclusive use by 2033."],
        _affected(assessed, "F-NO-PQ-KEX"), ["CNSA2-FAQ", "FIPS203", "RFC10042", "OPENSSH-PQ"])

    add("R4", "Eliminate RSA key transport",
        "Without forward secrecy, one future key recovery decrypts all recorded sessions.",
        ["Disable TLS_RSA_* suites; use ECDHE/DHE (TLS 1.2) or TLS 1.3."],
        _affected(assessed, "F-NO-FORWARD-SECRECY"), ["RFC9151", "EXPERT-JUDGEMENT"])

    add("R5", "Prefer PQ key exchange and align parameters with CNSA 2.0 where required",
        "PQ support only helps if it is negotiated; CNSA 2.0 requires ML-KEM-1024 rather than ML-KEM-768.",
        ["Order PQ/hybrid methods first in server configuration.",
         "Where the CNSA profile applies, plan the move from ML-KEM-768 hybrids to ML-KEM-1024 variants."],
        _affected(assessed, "F-PQ-NOT-PREFERRED", "F-PQ-NOT-CNSA2"), ["CNSA2-FAQ", "DRAFT-CNSA2-TLS", "DRAFT-CNSA2-SSH"])

    add("R6", "Plan the migration of certificates and host keys",
        "All observed authentication keys are quantum-vulnerable. Authentication is not exposed to harvest-now-"
        "decrypt-later, but PKI changes need CA, client and HSM support and take years.",
        ["Inventory certificate issuers, key types, lifetimes and automation (ACME etc.).",
         "Ask CAs, HSM and appliance vendors about ML-DSA roadmaps (CNSA 2.0: ML-DSA-87).",
         "Improve crypto-agility: automated certificate rotation, configurable algorithms.",
         "Meanwhile meet classical baselines (RSA ≥ 3072 or P-384 with SHA-384 where CNSA 1.0 applies)."],
        _affected(assessed, "F-CLASSICAL-AUTH"), ["CNSA2-FAQ", "FIPS204", "NIST-IR-8547"])

    add("R7", "Close information gaps with authorised active or internal testing",
        "Passive data could not establish some parameters (e.g. curves, DH sizes, TLS 1.3 groups). Do not treat "
        "missing data as compliant or non-compliant.",
        ["Run authorised TLS/SSH configuration scans (e.g. testssl.sh, sslyze, ssh-audit) against these services.",
         "Confirm with system owners which protocols and clients are actually in use."],
        _affected(assessed, "F-INSUFFICIENT-INFO", "F-UNCLASSIFIED", "F-STALE-DATA"), ["EXPERT-JUDGEMENT"])

    add("R8", "Extend the inventory beyond the external perimeter",
        "External passive data covers only what Shodan observed on public IPs. Most cryptography (internal TLS, VPN "
        "tunnels, databases, code signing, data at rest) is invisible here.",
        ["Build an organisation-wide cryptographic inventory (CBOM) including internal services, VPN/IPsec, "
         "applications, libraries and HSMs.",
         "Identify data with long confidentiality requirements to prioritise harvest-now-decrypt-later exposure.",
         "Align plans with the CNSA 2.0 timeline (exclusive use for most categories by 2030–2033)."],
        [], ["CNSA2-FAQ", "NIST-IR-8547"], always=True)
    for i, r in enumerate(recs, start=1):
        r["order"] = i
    return recs
