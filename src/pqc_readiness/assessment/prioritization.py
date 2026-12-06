"""Transparent, rule-based prioritisation (no numeric risk score).

Each assessed service is placed in exactly one tier by the first rule that matches, in order.
Within a tier, services are ordered by explicit, reported ranking factors. The tier and the
reasons are both shown in the report, so a reader can verify every placement.

Tier order reasoning (see docs/METHODOLOGY.md):
  1. Classical weaknesses are exploitable today; fixing them is a prerequisite for a clean
     PQC migration and usually the cheapest win.
  2. Quantum-vulnerable key exchange without any PQ option is the harvest-now-decrypt-later
     exposure, the only PQC risk that accrues *before* a quantum computer exists.
  3. Where passive data cannot establish the key-exchange posture, the gap itself is the
     finding: investigate before deciding.
  4. Services that already offer PQ key exchange still need authentication (certificate /
     host key) migration and CNSA 2.0 parameter alignment, which is less time-critical.
"""

from __future__ import annotations

from .service import ServiceAssessment

TIERS = {
    1: {"name": "Remediate classical weaknesses", "summary":
        "Broken or deprecated protocols/algorithms are accepted, or a legacy algorithm is preferred/negotiated."},
    2: {"name": "Address harvest-now-decrypt-later exposure", "summary":
        "Only quantum-vulnerable key exchange was observed."},
    3: {"name": "Investigate (insufficient information)", "summary":
        "Passive data does not establish the key-exchange posture."},
    4: {"name": "Continue migration (authentication and CNSA 2.0 alignment)", "summary":
        "PQ/hybrid key exchange observed; remaining work is signatures/certificates and parameter alignment."},
}

TIER1_FINDINGS = {"F-LEGACY-PROTOCOL", "F-BROKEN-ALGORITHM", "F-DEPRECATED-ALGORITHM", "F-WEAK-PREFERRED"}


def prioritise(services: list[ServiceAssessment]) -> list[ServiceAssessment]:
    """Assign tiers in place and return assessed services sorted by priority."""
    ranked = []
    for sa in services:
        if not sa.assessed:
            sa.priority = {"tier": None, "tier_name": "Not assessed",
                           "reasons": ["No cryptographic metadata available for this service"], "factors": {}}
            continue
        ids = {f.id for f in sa.findings}
        reasons: list[str] = []
        if ids & TIER1_FINDINGS:
            tier = 1
            reasons = [f.title for f in sa.findings if f.id in TIER1_FINDINGS]
        elif sa.pq_kex_status == "classical_only":
            tier = 2
            reasons = ["Only quantum-vulnerable key exchange observed"]
        elif sa.pq_kex_status == "unknown":
            tier = 3
            reasons = ["Key exchange posture could not be determined from passive data"]
        else:
            tier = 4
            reasons = ["PQ/hybrid key exchange observed (" + sa.pq_kex_status.replace("_", " ") + ")"]
        # cross-tier context, shown but not used for tier placement
        if tier != 2 and sa.pq_kex_status == "classical_only":
            reasons.append("Also: only quantum-vulnerable key exchange observed")
        factors = _factors(sa)
        sa.priority = {"tier": tier, "tier_name": TIERS[tier]["name"], "reasons": reasons, "factors": factors}
        ranked.append(sa)

    ranked.sort(key=lambda s: (s.priority["tier"], *_sort_key(s.priority["factors"]), s.ip, s.port))
    for rank, sa in enumerate(ranked, start=1):
        sa.priority["rank"] = rank
    return ranked


def _factors(sa: ServiceAssessment) -> dict:
    ids = {f.id for f in sa.findings}
    weak = next((f for f in sa.findings if f.id == "F-BROKEN-ALGORITHM"), None)
    return {
        "broken_algorithms": len(weak.evidence) if weak else 0,
        "legacy_protocol": "F-LEGACY-PROTOCOL" in ids,
        "legacy_preferred_or_negotiated": "F-WEAK-PREFERRED" in ids,
        "no_forward_secrecy": "F-NO-FORWARD-SECRECY" in ids,
        "no_tls13": "F-NO-TLS13" in ids,
        "insufficient_information": "F-INSUFFICIENT-INFO" in ids,
        "stale": sa.stale,
    }


def _sort_key(f: dict) -> tuple:
    # Higher is worse -> negate for ascending sort. Order of fields = documented precedence.
    return (-int(f["legacy_preferred_or_negotiated"]), -f["broken_algorithms"], -int(f["legacy_protocol"]),
            -int(f["no_forward_secrecy"]), -int(f["no_tls13"]), -int(f["insufficient_information"]))
