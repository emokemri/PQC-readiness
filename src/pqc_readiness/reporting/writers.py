"""Report writers. The HTML report is rendered from the same result document as the JSON,
so ``pqc-assess report`` can re-render HTML from a saved ``assessment.json``."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

CATEGORY_ORDER = ["approved", "post_quantum", "outside_profile", "classical", "insufficient_information",
                  "legacy_or_deprecated"]
CATEGORY_LABELS = {
    "approved": "CNSA 2.0 approved", "post_quantum": "Post-quantum / hybrid (not CNSA 2.0 as-is)",
    "classical": "Classical (quantum-vulnerable)", "outside_profile": "Outside CNSA profiles",
    "insufficient_information": "Insufficient information", "legacy_or_deprecated": "Legacy / deprecated",
    "not_covered": "Not covered by guidance", "unclassified": "Unclassified", "not_observed": "Not observed",
}
# Colour classes (see docs/METHODOLOGY.md "Report colours"): blue, aqua, violet, yellow, neutral grey, red.
# Stack order = CATEGORY_ORDER; adjacent pairs validated for colour-vision deficiency in light and dark mode.
CATEGORY_SLOT = {"approved": 1, "post_quantum": 3, "outside_profile": 7, "classical": 4,
                 "insufficient_information": 9, "legacy_or_deprecated": 8}
PQ_ORDER = ["pq_preferred", "pq_supported", "classical_only", "unknown"]
PQ_LABELS = {"pq_preferred": "PQ/hybrid preferred", "pq_supported": "PQ/hybrid supported",
             "classical_only": "Classical only", "unknown": "Undetermined", "not_assessed": "Not assessed"}
FUNCTION_LABELS = {
    "protocol_version": "Protocol version", "key_exchange": "Key exchange", "public_key": "Public key (cert/host key)",
    "signature": "Signature / authentication", "symmetric_encryption": "Symmetric encryption",
    "mac": "Message authentication", "hash": "Hash (PRF/HKDF)", "compression": "Compression",
    "signalling": "Signalling",
}
PROFILE_STATUS_LABELS = {
    "approved": "Approved", "outside_parameters": "Parameters outside profile",
    "not_in_profile": "Not in profile", "explicitly_excluded": "Explicitly excluded",
    "insufficient_information": "Insufficient information", "not_covered": "Not covered", "unclassified": "Unclassified",
}


def write_json(result: dict, path: Path) -> Path:
    path.write_text(json.dumps(result, indent=2, default=_default), encoding="utf-8")
    return path


def _default(o):
    if isinstance(o, set):
        return sorted(o)
    raise TypeError(f"not serialisable: {type(o)}")


def write_csv(result: dict, path: Path) -> Path:
    """One row per observation, suitable for spreadsheets / CBOM tooling."""
    fields = ["service_id", "function", "raw", "family", "params", "evidence", "context", "source_field", "position",
              "preferred", "derived_from", "rule_id", "label", "category", "quantum", "security", "cnsa1", "cnsa2"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for entry in result["observations"]:
            for o in entry["observations"]:
                c = o.get("classification") or {}
                prof = c.get("profiles") or {}
                w.writerow({
                    "service_id": entry["service_id"], "function": o["function"], "raw": o["raw"],
                    "family": o["family"], "params": json.dumps(o["params"], sort_keys=True), "evidence": o["evidence"],
                    "context": o["context"], "source_field": o["source_field"], "position": o["position"],
                    "preferred": o["preferred"], "derived_from": o["derived_from"], "rule_id": c.get("rule_id"),
                    "label": c.get("label"), "category": c.get("category"), "quantum": c.get("quantum"),
                    "security": c.get("security"), "cnsa1": prof.get("cnsa1"), "cnsa2": prof.get("cnsa2"),
                })
    return path


def _stack(counts: dict, order: list[str]) -> list[dict]:
    total = sum(counts.get(k, 0) for k in counts)
    segs = []
    for k in order + sorted(k for k in counts if k not in order):
        n = counts.get(k, 0)
        if n:
            segs.append({"key": k, "n": n, "pct": 100.0 * n / total if total else 0})
    return segs


def render_html(result: dict) -> str:
    env = Environment(loader=PackageLoader("pqc_readiness", "reporting/templates"),
                      autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["fn"] = lambda f: FUNCTION_LABELS.get(f, f)
    env.filters["cat"] = lambda c: CATEGORY_LABELS.get(c, c)
    env.filters["pst"] = lambda s: PROFILE_STATUS_LABELS.get(s, s)
    env.filters["pq"] = lambda s: PQ_LABELS.get(s, s)
    env.filters["slot"] = lambda c: CATEGORY_SLOT.get(c, 0)
    env.filters["human"] = lambda s: str(s).replace("_", " ")
    env.filters["params"] = lambda p: ", ".join(f"{k}={v}" for k, v in sorted((p or {}).items()))

    infra = result["infrastructure"]
    services = {s["service_id"]: s for s in result["services"]}
    ranked = [services[sid] for sid in result["prioritized_services"]]
    cat_rows = []
    for fn in FUNCTION_LABELS:
        counts = infra["category_by_function"].get(fn)
        if counts and fn not in ("compression", "signalling"):
            cat_rows.append({"function": fn, "counts": counts,
                             "segments": _stack(counts, CATEGORY_ORDER + ["not_observed", "not_covered", "unclassified"])})
    pq_counts = infra["pq_kex_status"]
    gaps = {}
    for s in result["services"]:
        for g in s["gaps"]:
            gaps.setdefault(g["description"], []).append(s["service_id"])
    tpl = env.get_template("report.html.j2")
    return tpl.render(
        r=result, meta=result["meta"], infra=infra, inv=infra["inventory"], ranked=ranked,
        services=result["services"], cat_rows=cat_rows, category_order=CATEGORY_ORDER,
        category_labels=CATEGORY_LABELS, pq_segments=_stack(pq_counts, PQ_ORDER), pq_counts=pq_counts,
        pq_order=PQ_ORDER, function_labels=FUNCTION_LABELS, tiers=result["priority_tiers"],
        sources=result["meta"]["classification_database"]["sources"], gaps=gaps,
        profile_status_labels=PROFILE_STATUS_LABELS,
        n_assessed=sum(1 for s in result["services"] if s["assessed"]),
    )


def write_html(result: dict, path: Path) -> Path:
    path.write_text(render_html(result), encoding="utf-8")
    return path
