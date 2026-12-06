"""Service-level assessment: findings, PQ key-exchange posture and CNSA alignment per IP:port.

Findings are produced by explicit, named rules (``FINDING_RULES``) so that every statement in
the report can be traced back to observations and classification rule ids.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..models import (
    AlgorithmObservation,
    Category,
    CryptoFunction,
    Evidence,
    ProfileStatus,
    QuantumStatus,
    SecurityStatus,
    ServiceRecord,
)

# Functions that make up a protocol's cryptographic configuration, per protocol.
CORE_FUNCTIONS = {
    "tls": [CryptoFunction.PROTOCOL, CryptoFunction.KEY_EXCHANGE, CryptoFunction.PUBLIC_KEY,
            CryptoFunction.SIGNATURE, CryptoFunction.SYMMETRIC, CryptoFunction.MAC, CryptoFunction.HASH],
    "ssh": [CryptoFunction.PROTOCOL, CryptoFunction.KEY_EXCHANGE, CryptoFunction.PUBLIC_KEY,
            CryptoFunction.SIGNATURE, CryptoFunction.SYMMETRIC, CryptoFunction.MAC],
}
# Functions that must offer an approved option for "capable" CNSA alignment
CNSA_REQUIRED = [CryptoFunction.PROTOCOL, CryptoFunction.KEY_EXCHANGE, CryptoFunction.PUBLIC_KEY,
                 CryptoFunction.SYMMETRIC]

PQ_FAMILIES = {"HYBRID-KEM", "ML-KEM"}


@dataclass
class Finding:
    id: str
    kind: str              # weakness | quantum_exposure | readiness | information | positive
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)


@dataclass
class FunctionSummary:
    function: str
    status: str                                   # observed | not_observed
    preferred: list[dict] = field(default_factory=list)
    negotiated: list[dict] = field(default_factory=list)
    offered: list[dict] = field(default_factory=list)   # unique advertised / accepted / presented / inferred
    worst_category: str | None = None


@dataclass
class ServiceAssessment:
    service_id: str
    ip: str
    port: int
    transport: str
    protocols: list[str]
    module: str | None
    product: str | None
    version: str | None
    hostnames: list[str]
    timestamp: str | None
    stale: bool
    assessed: bool
    pq_kex_status: str            # pq_preferred | pq_supported | classical_only | unknown | not_assessed
    functions: dict[str, FunctionSummary] = field(default_factory=dict)
    cnsa: dict[str, dict] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    gaps: list[dict] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    priority: dict = field(default_factory=dict)  # filled by prioritization


def _obs_view(o: AlgorithmObservation) -> dict:
    c = o.classification
    return {
        "raw": o.raw, "family": o.family, "params": o.params, "evidence": o.evidence.value,
        "context": o.context, "source_field": o.source_field, "position": o.position, "preferred": o.preferred,
        "derived_from": o.derived_from,
        "label": c.label if c else o.raw, "rule_id": c.rule_id if c else None,
        "category": c.category.value if c else Category.UNCLASSIFIED.value,
        "quantum": c.quantum.value if c else "unknown", "security": c.security.value if c else "unknown",
        "cnsa1": c.profiles.get("cnsa1").value if c else "unclassified",
        "cnsa2": c.profiles.get("cnsa2").value if c else "unclassified",
    }


_CATEGORY_RANK = [Category.LEGACY, Category.UNCLASSIFIED, Category.INSUFFICIENT_INFORMATION, Category.CLASSICAL,
                  Category.OUTSIDE_PROFILE, Category.POST_QUANTUM, Category.APPROVED, Category.NOT_COVERED]


def _worst(categories: list[str]) -> str | None:
    for cat in _CATEGORY_RANK:
        if cat.value in categories:
            return cat.value
    return None


def _dedupe(views: list[dict]) -> list[dict]:
    seen, out = set(), []
    for v in views:
        key = (v["label"], v["raw"] if v["rule_id"] == "unclassified" else "", str(sorted(v["params"].items())))
        if key in seen:
            continue
        seen.add(key)
        out.append(v)
    return out


def _is_stale(ts: str | None, stale_days: int, now: datetime) -> bool:
    if not ts:
        return False
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return False
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (now - dt).days > stale_days


def assess_service(svc: ServiceRecord, stale_days: int = 90, now: datetime | None = None) -> ServiceAssessment:
    now = now or datetime.now(timezone.utc)
    assessed = bool(svc.crypto_protocols)
    sa = ServiceAssessment(
        service_id=svc.service_id, ip=svc.ip, port=svc.port, transport=svc.transport,
        protocols=list(svc.crypto_protocols), module=svc.module, product=svc.product, version=svc.version,
        hostnames=svc.hostnames, timestamp=svc.timestamp, stale=_is_stale(svc.timestamp, stale_days, now),
        assessed=assessed, pq_kex_status="not_assessed",
        gaps=[{"function": g.function.value if g.function else None, "description": g.description,
               "source_field": g.source_field} for g in svc.gaps],
        metadata=svc.metadata,
    )
    if not assessed:
        return sa

    obs = svc.observations
    functions = []
    for proto in svc.crypto_protocols:
        for fn in CORE_FUNCTIONS.get(proto, []):
            if fn not in functions:
                functions.append(fn)
    for fn in functions:
        fobs = [o for o in obs if o.function == fn]
        views = [_obs_view(o) for o in fobs]
        summary = FunctionSummary(function=fn.value, status="observed" if fobs else "not_observed")
        summary.preferred = _dedupe([v for v in views if v["preferred"]])
        summary.negotiated = _dedupe([v for v in views if v["evidence"] == Evidence.NEGOTIATED_BY_SCANNER.value])
        summary.offered = _dedupe([v for v in views if v["evidence"] != Evidence.NEGOTIATED_BY_SCANNER.value])
        summary.worst_category = _worst([v["category"] for v in views]) if views else Category.NOT_OBSERVED.value
        sa.functions[fn.value] = summary

    sa.pq_kex_status = _pq_status(svc)
    sa.cnsa = {pid: _cnsa_alignment(obs, pid) for pid in ("cnsa1", "cnsa2")}
    sa.findings = _findings(svc, sa)
    return sa


def _pq_status(svc: ServiceRecord) -> str:
    kex = [o for o in svc.observations if o.function == CryptoFunction.KEY_EXCHANGE]
    pq = [o for o in kex if o.family in PQ_FAMILIES]
    if pq:
        if any(o.preferred for o in pq):
            return "pq_preferred"
        return "pq_supported"
    if not kex:
        return "unknown"
    tls = svc.metadata.get("tls")
    if tls is not None and tls.get("tls13_supported") and not tls.get("pq_groups_tested"):
        # TLS 1.3 offered but Shodan did not test PQ groups for this banner
        return "unknown"
    return "classical_only"


def _cnsa_alignment(obs: list[AlgorithmObservation], pid: str) -> dict:
    """Capability: every required function offers at least one approved option.
    Exclusivity: every observed (non-signalling) algorithm is approved."""
    relevant = [o for o in obs if o.classification and o.function not in
                (CryptoFunction.COMPRESSION, CryptoFunction.SIGNALLING)]
    missing, unknown = [], []
    for fn in CNSA_REQUIRED:
        statuses = [o.classification.profiles[pid] for o in relevant if o.function == fn]
        if not statuses:
            unknown.append(fn.value)
        elif ProfileStatus.APPROVED not in statuses:
            if ProfileStatus.INSUFFICIENT_INFORMATION in statuses:
                unknown.append(fn.value)
            else:
                missing.append(fn.value)
    capable = "no" if missing else ("indeterminate" if unknown else "yes")
    non_approved = sorted({o.classification.label for o in relevant
                           if o.classification.profiles[pid] != ProfileStatus.APPROVED})
    exclusive = "yes" if not non_approved else "no"
    return {"capable": capable, "exclusive": exclusive, "functions_without_approved_option": missing,
            "functions_indeterminate": unknown, "non_approved_observed": non_approved}


def _labels(obs: list[AlgorithmObservation]) -> list[str]:
    out = []
    for o in obs:
        lbl = f"{o.raw} [{o.evidence.value}]"
        if o.classification and o.classification.label and o.classification.label != o.raw:
            lbl = f"{o.raw} → {o.classification.label} [{o.evidence.value}]"
        if lbl not in out:
            out.append(lbl)
    return out


def _rules(obs: list[AlgorithmObservation]) -> list[str]:
    return sorted({o.classification.rule_id for o in obs if o.classification})


def _findings(svc: ServiceRecord, sa: ServiceAssessment) -> list[Finding]:
    obs = [o for o in svc.observations if o.classification]
    out: list[Finding] = []

    def sec(o, *levels):
        return o.classification.security in levels

    # --- classical weaknesses
    weak_proto = [o for o in obs if o.function == CryptoFunction.PROTOCOL
                  and sec(o, SecurityStatus.BROKEN, SecurityStatus.DEPRECATED)]
    if weak_proto:
        out.append(Finding("F-LEGACY-PROTOCOL", "weakness", "Deprecated or broken protocol versions supported",
                           "The service accepts protocol versions that current guidance says must not be used.",
                           _labels(weak_proto), _rules(weak_proto)))
    broken = [o for o in obs if o.function != CryptoFunction.PROTOCOL and sec(o, SecurityStatus.BROKEN)]
    if broken:
        out.append(Finding("F-BROKEN-ALGORITHM", "weakness", "Broken algorithms accepted or advertised",
                           "Algorithms with practical classical attacks (e.g. RC4, DES, NULL, EXPORT, anonymous key "
                           "exchange, MD5) were accepted or advertised.", _labels(broken), _rules(broken)))
    deprecated = [o for o in obs if o.function != CryptoFunction.PROTOCOL and sec(o, SecurityStatus.DEPRECATED)]
    if deprecated:
        out.append(Finding("F-DEPRECATED-ALGORITHM", "weakness", "Deprecated algorithms or key sizes",
                           "Algorithms or parameters that mainstream guidance has deprecated or disallowed.",
                           _labels(deprecated), _rules(deprecated)))
    legacy = [o for o in obs if sec(o, SecurityStatus.LEGACY)]
    if legacy:
        out.append(Finding("F-LEGACY-ALGORITHM", "weakness", "Legacy algorithms still offered",
                           "Not broken, but below current best practice (e.g. CBC modes, SHA-1 HMAC, RSA key "
                           "transport). Plan removal together with PQC changes.", _labels(legacy), _rules(legacy)))
    weak_negotiated = [o for o in obs if o.evidence == Evidence.NEGOTIATED_BY_SCANNER
                       and sec(o, SecurityStatus.BROKEN, SecurityStatus.DEPRECATED, SecurityStatus.LEGACY)]
    weak_preferred = [o for o in obs if o.preferred
                      and sec(o, SecurityStatus.BROKEN, SecurityStatus.DEPRECATED, SecurityStatus.LEGACY)]
    if weak_negotiated or weak_preferred:
        out.append(Finding("F-WEAK-PREFERRED", "weakness", "Legacy algorithm preferred or negotiated",
                           "A legacy/deprecated algorithm was the server's first choice or was negotiated in "
                           "Shodan's own handshake, so ordinary clients are likely to use it too.",
                           _labels(weak_negotiated + weak_preferred), _rules(weak_negotiated + weak_preferred)))

    # --- quantum exposure / readiness
    kex = [o for o in obs if o.function == CryptoFunction.KEY_EXCHANGE]
    if sa.pq_kex_status == "classical_only":
        out.append(Finding("F-NO-PQ-KEX", "quantum_exposure", "Only quantum-vulnerable key exchange observed",
                           "No post-quantum or hybrid key exchange was observed. Traffic protected by this service is "
                           "exposed to harvest-now-decrypt-later collection.", _labels(kex), _rules(kex)))
    elif sa.pq_kex_status in ("pq_supported", "pq_preferred"):
        pq = [o for o in kex if o.family in PQ_FAMILIES]
        detail = ("Post-quantum/hybrid key exchange is listed first by the server." if sa.pq_kex_status == "pq_preferred"
                  else "Post-quantum/hybrid key exchange is supported. Whether clients use it depends on client "
                       "support and preference; passive data cannot confirm actual use.")
        out.append(Finding("F-PQ-KEX", "positive", "Post-quantum key exchange support observed", detail,
                           _labels(pq), _rules(pq)))
        if any(o.classification.profiles["cnsa2"] != ProfileStatus.APPROVED for o in pq) and \
                not any(o.classification.profiles["cnsa2"] == ProfileStatus.APPROVED for o in pq):
            out.append(Finding("F-PQ-NOT-CNSA2", "readiness", "PQ key exchange does not meet CNSA 2.0 parameters",
                               "The observed PQ/hybrid method uses ML-KEM-768 or a pre-standard KEM; CNSA 2.0 "
                               "requires ML-KEM-1024.", _labels(pq), _rules(pq)))
        ssh_meta = svc.metadata.get("ssh")
        if ssh_meta is not None and not ssh_meta.get("pq_kex_preferred"):
            out.append(Finding("F-PQ-NOT-PREFERRED", "readiness", "PQ key exchange supported but not preferred",
                               "The server lists a classical key exchange before its PQ/hybrid method.",
                               _labels([o for o in kex if o.preferred]), []))
    rsa_kt = [o for o in kex if o.family == "RSA-KT"]
    if rsa_kt:
        out.append(Finding("F-NO-FORWARD-SECRECY", "quantum_exposure", "RSA key transport accepted",
                           "RSA key transport has no forward secrecy: recorded sessions can be decrypted with the "
                           "server's private key, by a future quantum computer or by key compromise.",
                           _labels(rsa_kt), _rules(rsa_kt)))
    tls = svc.metadata.get("tls")
    if tls is not None and tls.get("versions_supported") and not tls.get("tls13_supported"):
        out.append(Finding("F-NO-TLS13", "readiness", "TLS 1.3 not supported",
                           "Standardised hybrid/PQ key exchange for TLS is only defined for TLS 1.3, and the CNSA 2.0 "
                           "TLS profile requires TLS 1.3. This service needs a TLS stack upgrade before PQC can be "
                           "enabled.", [f"versions: {', '.join(tls['versions_supported'])}"], ["proto.tls12"]))
    auth = [o for o in obs if o.function == CryptoFunction.PUBLIC_KEY
            and o.classification.quantum == QuantumStatus.VULNERABLE]
    if auth:
        out.append(Finding("F-CLASSICAL-AUTH", "quantum_exposure", "Quantum-vulnerable authentication keys",
                           "Certificates/host keys use RSA, ECC or EdDSA. This is not a harvest-now-decrypt-later "
                           "risk, but these keys must be migrated (e.g. ML-DSA) before a cryptographically relevant "
                           "quantum computer exists, and certificate ecosystems take time to change.",
                           _labels(auth), _rules(auth)))
    if tls and (tls.get("certificate") or {}).get("expired"):
        out.append(Finding("F-CERT-EXPIRED", "weakness", "Expired certificate",
                           "The certificate presented to Shodan had expired.",
                           [f"expires: {tls['certificate'].get('expires')}"], []))

    # --- information quality
    unclassified = [o for o in svc.observations if o.classification and o.classification.category == Category.UNCLASSIFIED]
    if unclassified:
        out.append(Finding("F-UNCLASSIFIED", "information", "Algorithms not covered by the classification database",
                           "These identifiers could not be parsed or matched; extend the parser or rules.",
                           _labels(unclassified), []))
    insufficient = [o for o in obs if o.classification.category == Category.INSUFFICIENT_INFORMATION
                    or ProfileStatus.INSUFFICIENT_INFORMATION in o.classification.profiles.values()]
    key_gaps = [g for g in svc.gaps if g.function in (CryptoFunction.KEY_EXCHANGE, CryptoFunction.PUBLIC_KEY, None)]
    if insufficient or key_gaps or sa.pq_kex_status == "unknown":
        ev = _labels(insufficient) + [g.description for g in key_gaps]
        out.append(Finding("F-INSUFFICIENT-INFO", "information", "Insufficient information for a complete assessment",
                           "Some parameters needed for classification were not available in passive data.",
                           ev, _rules(insufficient)))
    if sa.stale:
        out.append(Finding("F-STALE-DATA", "information", "Observation may be outdated",
                           "The Shodan banner is older than the configured freshness threshold.",
                           [f"timestamp: {svc.timestamp}"], []))
    return out
