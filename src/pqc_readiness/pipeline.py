"""End-to-end pipeline: discovery -> extraction -> classification -> assessment -> result document."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .assessment import TIERS, aggregate, assess_service, build_recommendations, prioritise
from .classification import ClassificationDatabase
from .config import Settings
from .discovery import HostSource, collect_hosts
from .extractors import EXTRACTORS, build_service
from .models import HostRecord, HostStatus, to_jsonable
from .targets import TargetSet

log = logging.getLogger(__name__)

LIMITATIONS = [
    "Passive data: all observations come from Shodan's crawlers. They show what a server accepted or advertised "
    "to Shodan at a point in time, not which algorithms real clients negotiate in operation.",
    "Negotiated values (ssl.cipher, ssh.cipher, ssh.mac) reflect Shodan's own client offer. Other clients may "
    "negotiate different algorithms.",
    "In SSH the client's preference decides negotiation; the server's first-listed algorithm is only its "
    "preferred advertised algorithm.",
    "Shodan reports TLS 1.3 post-quantum groups (ssl.kex_groups) but not the classical groups or ECDHE curves; "
    "classical TLS 1.3 key exchange is therefore recorded as inferred with the group unknown.",
    "Coverage depends on Shodan's crawl: ports, protocols and timestamps vary per IP, data may be weeks old, and "
    "absence of a service in Shodan does not mean it is not exposed.",
    "Only TLS (on any port) and SSH are decomposed. Other protocols (IPsec/IKE, RDP without TLS data, VPNs, "
    "proprietary protocols) are listed but not cryptographically assessed.",
    "CNSA results describe whether *observed algorithms* fall inside the CNSA 1.0/2.0 profiles. They are not a "
    "compliance determination, which also depends on configuration, validation (e.g. FIPS/NIAP), and use case.",
    "CNSA 2.0 TLS/SSH protocol profiles used here are IETF Internet-Drafts and may change.",
    "Certificate details are taken from Shodan's summary unless the optional 'cryptography' package is installed, "
    "in which case the PEM chain is parsed for exact curves and issuer key sizes.",
]


def run_assessment(source: HostSource, targets: TargetSet, settings: Settings, db: ClassificationDatabase,
                   raw_dir: Path | None = None, progress: Callable[[int, int, str], None] | None = None,
                   now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    hosts: list[HostRecord] = []
    for ip, doc, error in collect_hosts(source, targets.ips, raw_dir, progress):
        if error:
            hosts.append(HostRecord(ip=ip, status=HostStatus.ERROR, error=error))
            continue
        if doc is None:
            hosts.append(HostRecord(ip=ip, status=HostStatus.NO_DATA))
            continue
        host = HostRecord(ip=ip, status=HostStatus.DATA, last_update=doc.get("last_update"),
                          org=doc.get("org"), asn=doc.get("asn"))
        banners = doc.get("data") or []
        for banner in banners:
            if not isinstance(banner, dict):
                continue
            svc = build_service(ip, banner, EXTRACTORS)
            db.classify_all(svc.observations)
            host.services.append(svc)
        hosts.append(host)
        log.info("%s: %d services", ip, len(host.services))

    services = [assess_service(svc, settings.assessment.stale_after_days, now)
                for h in hosts for svc in h.services]
    ranked = prioritise(services)
    infra = aggregate(hosts, services, len(targets.ips), targets.skipped)
    recs = build_recommendations(services)

    used_rules = sorted({o.classification.rule_id for h in hosts for s in h.services for o in s.observations
                         if o.classification})
    interpretation_used = [rid for rid in used_rules if (r := db.rule(rid)) and r.interpretation]

    return {
        "meta": {
            "tool": "pqc-readiness", "tool_version": __version__,
            "generated_at": now.isoformat(timespec="seconds"),
            "organization": settings.organization,
            "source": source.name,
            "targets": targets.inputs,
            "classification_database": db.describe(),
            "rules_used": used_rules,
            "interpretation_rules_used": interpretation_used,
            "stale_after_days": settings.assessment.stale_after_days,
        },
        "infrastructure": infra,
        "priority_tiers": TIERS,
        "prioritized_services": [s.service_id for s in ranked],
        "services": to_jsonable(services),
        "hosts": [{"ip": h.ip, "status": h.status.value, "last_update": h.last_update, "org": h.org, "asn": h.asn,
                   "error": h.error, "services": [s.service_id for s in h.services]} for h in hosts],
        "observations": to_jsonable([{"service_id": s.service_id, "observations": s.observations}
                                     for h in hosts for s in h.services]),
        "recommendations": recs,
        "limitations": LIMITATIONS,
    }
