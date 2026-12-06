"""Infrastructure-level aggregation and plain-language answers to the key assessment questions."""

from __future__ import annotations

from collections import Counter, defaultdict

from ..models import Category, HostRecord, HostStatus
from .service import ServiceAssessment


def _pct(n: int, d: int) -> str:
    return f"{(100.0 * n / d):.0f}%" if d else "n/a"


def aggregate(hosts: list[HostRecord], services: list[ServiceAssessment], requested_ips: int,
              skipped_inputs: list) -> dict:
    assessed = [s for s in services if s.assessed]
    status = Counter(h.status.value for h in hosts)
    timestamps = sorted(s.timestamp for s in services if s.timestamp)

    inventory = {
        "ips_in_scope": requested_ips,
        "ips_with_data": status.get(HostStatus.DATA.value, 0),
        "ips_without_data": status.get(HostStatus.NO_DATA.value, 0),
        "ips_with_errors": status.get(HostStatus.ERROR.value, 0),
        "skipped_inputs": [{"input": i, "reason": r} for i, r in skipped_inputs],
        "services": len(services),
        "services_with_crypto_metadata": len(assessed),
        "open_ports": sorted({s.port for s in services}),
        "crypto_protocols": dict(Counter(p for s in assessed for p in s.protocols)),
        "service_modules": dict(Counter((s.module or "unknown") for s in services).most_common()),
        "oldest_observation": timestamps[0] if timestamps else None,
        "newest_observation": timestamps[-1] if timestamps else None,
        "stale_services": sum(1 for s in services if s.stale),
    }

    pq = Counter(s.pq_kex_status for s in assessed)
    tiers = Counter(s.priority.get("tier") for s in assessed)

    # algorithm inventory across services (unique algorithm per service counted once per role)
    algos: dict[tuple, dict] = {}
    for s in assessed:
        for fn, summary in s.functions.items():
            for role, views in (("offered", summary.offered), ("negotiated", summary.negotiated),
                                ("preferred", summary.preferred)):
                for v in views:
                    key = (fn, v["label"], v["rule_id"], v["raw"] if v["rule_id"] == "unclassified" else "")
                    entry = algos.setdefault(key, {
                        "function": fn, "label": v["label"], "rule_id": v["rule_id"], "category": v["category"],
                        "quantum": v["quantum"], "security": v["security"], "cnsa1": v["cnsa1"], "cnsa2": v["cnsa2"],
                        "raw_names": set(), "services": {"offered": set(), "negotiated": set(), "preferred": set()},
                    })
                    entry["raw_names"].add(v["raw"] if not v["derived_from"] else v["derived_from"])
                    entry["services"][role].add(s.service_id)
    algorithm_inventory = []
    for e in algos.values():
        all_services = set().union(*e["services"].values())
        algorithm_inventory.append({
            **{k: v for k, v in e.items() if k not in ("raw_names", "services")},
            "raw_names": sorted(e["raw_names"])[:25],
            "service_count": len(all_services),
            "offered_count": len(e["services"]["offered"]),
            "negotiated_count": len(e["services"]["negotiated"]),
            "preferred_count": len(e["services"]["preferred"]),
            "services": sorted(all_services),
        })
    algorithm_inventory.sort(key=lambda a: (a["function"], -a["service_count"], a["label"]))

    # category distribution: number of services where each category appears, per function
    cat_by_function: dict[str, Counter] = defaultdict(Counter)
    for s in assessed:
        for fn, summary in s.functions.items():
            cats = {v["category"] for v in summary.offered + summary.negotiated} or {Category.NOT_OBSERVED.value}
            for c in cats:
                cat_by_function[fn][c] += 1
    category_totals = Counter(a["category"] for a in algorithm_inventory)

    # CNSA alignment per profile
    cnsa = {}
    for pid in ("cnsa1", "cnsa2"):
        cnsa[pid] = {
            "capable": dict(Counter(s.cnsa[pid]["capable"] for s in assessed)),
            "exclusive": dict(Counter(s.cnsa[pid]["exclusive"] for s in assessed)),
            "by_function": _profile_by_function(algorithm_inventory, pid),
        }

    findings = Counter(f.id for s in assessed for f in s.findings)
    cert_keys = Counter()
    for s in assessed:
        for v in s.functions.get("public_key").offered if s.functions.get("public_key") else []:
            cert_keys[v["label"]] += 1

    return {
        "inventory": inventory,
        "pq_kex_status": dict(pq),
        "priority_tiers": {str(k): v for k, v in tiers.items()},
        "algorithm_inventory": algorithm_inventory,
        "category_by_function": {fn: dict(c) for fn, c in cat_by_function.items()},
        "category_totals": dict(category_totals),
        "cnsa": cnsa,
        "finding_counts": dict(findings),
        "authentication_keys": dict(cert_keys),
        "key_questions": key_questions(assessed, services, inventory, pq, findings),
    }


def _profile_by_function(inventory: list[dict], pid: str) -> dict:
    out: dict[str, Counter] = defaultdict(Counter)
    for a in inventory:
        if a["function"] in ("compression", "signalling"):
            continue
        out[a["function"]][a[pid]] += 1
    return {fn: dict(c) for fn, c in out.items()}


def key_questions(assessed: list[ServiceAssessment], services: list[ServiceAssessment], inventory: dict,
                  pq: Counter, findings: Counter) -> list[dict]:
    n = len(assessed)
    classical = pq.get("classical_only", 0)
    pq_any = pq.get("pq_supported", 0) + pq.get("pq_preferred", 0)
    unknown = pq.get("unknown", 0)
    legacy = [s.service_id for s in assessed if {f.id for f in s.findings} &
              {"F-LEGACY-PROTOCOL", "F-BROKEN-ALGORITHM", "F-DEPRECATED-ALGORITHM", "F-WEAK-PREFERRED"}]
    insufficient = [s.service_id for s in assessed if any(f.id == "F-INSUFFICIENT-INFO" for f in s.findings)]
    pq_services = [s.service_id for s in assessed if s.pq_kex_status in ("pq_supported", "pq_preferred")]
    auth_classical = findings.get("F-CLASSICAL-AUTH", 0)
    top = [s for s in assessed if s.priority.get("tier") in (1, 2)][:5]
    not_assessed = len(services) - n

    return [
        {"question": "How much of the externally exposed infrastructure relies on classical cryptography?",
         "answer": (f"{classical} of {n} services with cryptographic metadata ({_pct(classical, n)}) showed only "
                    f"quantum-vulnerable key exchange. {auth_classical} of {n} present quantum-vulnerable "
                    f"certificates or host keys. {not_assessed} further services had no cryptographic metadata."),
         "services": []},
        {"question": "Where is there evidence of post-quantum cryptographic support?",
         "answer": (f"{pq_any} of {n} services ({_pct(pq_any, n)}) accepted or advertised a PQ/hybrid key exchange. "
                    "This shows capability, not that clients actually use it.") if pq_any else
                   "No PQ/hybrid key exchange was observed on any assessed service.",
         "services": pq_services},
        {"question": "Which services advertise legacy or potentially unsuitable algorithms?",
         "answer": f"{len(legacy)} services accept or advertise broken, deprecated or legacy-preferred cryptography.",
         "services": legacy},
        {"question": "Which services require further investigation because of insufficient information?",
         "answer": (f"{len(insufficient)} services have gaps in the passive data, and the key-exchange posture is "
                    f"undetermined for {unknown}."),
         "services": insufficient},
        {"question": "Which systems should receive attention first?",
         "answer": ("See the prioritisation section. Highest priority: " +
                    ", ".join(f"{s.service_id} (tier {s.priority['tier']})" for s in top)) if top else
                   "No service fell into tier 1 or 2.",
         "services": [s.service_id for s in top]},
        {"question": "What are the recommended initial steps towards PQC migration?",
         "answer": "See the recommendations section, which is ordered and lists the affected services.",
         "services": []},
    ]
