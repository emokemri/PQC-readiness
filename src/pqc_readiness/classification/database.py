"""Versioned, source-traceable classification database and rule matching.

Rules are data (``data/algorithms.yaml``); this module only loads, validates and matches
them. Changing a recommendation therefore means editing YAML, not code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from ..models import (
    AlgorithmObservation,
    Category,
    Classification,
    CryptoFunction,
    ProfileStatus,
    QuantumStatus,
    SecurityStatus,
)

WILDCARD = "*"
PROFILE_IDS = ("cnsa1", "cnsa2")
PQ_FUNCTIONS = {CryptoFunction.KEY_EXCHANGE, CryptoFunction.SIGNATURE, CryptoFunction.PUBLIC_KEY}


class DatabaseError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    function: CryptoFunction
    families: tuple[str, ...]
    match: dict[str, Any]
    quantum: QuantumStatus
    security: SecurityStatus
    profiles: dict[str, ProfileStatus]
    sources: tuple[str, ...]
    label: str
    notes: str = ""
    interpretation: bool = False
    order: int = 0

    @property
    def specificity(self) -> float:
        return sum(0.5 if cond == WILDCARD else 1.0 for cond in self.match.values())

    def applies(self, obs: AlgorithmObservation) -> bool:
        if obs.function != self.function or obs.family not in self.families:
            return False
        return all(_condition_holds(cond, obs.params.get(key)) for key, cond in self.match.items())


def _condition_holds(cond: Any, value: Any) -> bool:
    if value is None:
        return False
    if cond == WILDCARD:
        return True
    if isinstance(cond, dict):
        try:
            num = float(value)
        except (TypeError, ValueError):
            return False
        if "min" in cond and num < cond["min"]:
            return False
        if "max" in cond and num > cond["max"]:
            return False
        return True
    if isinstance(cond, list):
        return any(_equal(c, value) for c in cond)
    return _equal(cond, value)


def _equal(a: Any, b: Any) -> bool:
    return str(a).lower() == str(b).lower()


@dataclass
class ClassificationDatabase:
    version: str
    schema_version: int
    profiles: dict[str, dict]
    sources: dict[str, dict]
    rules: list[Rule]
    path: str = ""
    _by_family: dict[tuple, list[Rule]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for rule in self.rules:
            for fam in rule.families:
                self._by_family.setdefault((rule.function, fam), []).append(rule)

    # -- matching -------------------------------------------------------------------------
    def find_rule(self, obs: AlgorithmObservation) -> Rule | None:
        candidates = [r for r in self._by_family.get((obs.function, obs.family), []) if r.applies(obs)]
        if not candidates:
            return None
        return max(candidates, key=lambda r: (r.specificity, -r.order))

    def classify(self, obs: AlgorithmObservation) -> Classification:
        rule = self.find_rule(obs) if obs.family else None
        if rule is None:
            return Classification(
                rule_id="unclassified",
                quantum=QuantumStatus.UNKNOWN,
                security=SecurityStatus.UNKNOWN,
                profiles={p: ProfileStatus.UNCLASSIFIED for p in PROFILE_IDS},
                category=Category.UNCLASSIFIED,
                notes=("Algorithm identifier could not be parsed." if not obs.family
                       else "No classification rule matches this algorithm family/parameters."),
                label=obs.raw,
            )
        return Classification(
            rule_id=rule.id,
            quantum=rule.quantum,
            security=rule.security,
            profiles=dict(rule.profiles),
            category=derive_category(rule.function, rule.quantum, rule.security, rule.profiles),
            sources=list(rule.sources),
            notes=rule.notes,
            label=rule.label,
        )

    def classify_all(self, observations: list[AlgorithmObservation]) -> None:
        for obs in observations:
            obs.classification = self.classify(obs)

    def rule(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    def describe(self) -> dict:
        return {
            "database_version": self.version,
            "schema_version": self.schema_version,
            "profiles": self.profiles,
            "sources": self.sources,
            "rule_count": len(self.rules),
            "interpretation_rules": [r.id for r in self.rules if r.interpretation],
        }


def derive_category(function: CryptoFunction, quantum: QuantumStatus, security: SecurityStatus,
                    profiles: dict[str, ProfileStatus]) -> Category:
    """Headline category. Precedence is documented in docs/METHODOLOGY.md."""
    if function in (CryptoFunction.COMPRESSION, CryptoFunction.SIGNALLING):
        return Category.NOT_COVERED
    if security in (SecurityStatus.BROKEN, SecurityStatus.DEPRECATED, SecurityStatus.LEGACY):
        return Category.LEGACY
    if profiles.get("cnsa2") == ProfileStatus.APPROVED:
        return Category.APPROVED
    if function in PQ_FUNCTIONS and quantum in (QuantumStatus.HYBRID, QuantumStatus.RESISTANT):
        return Category.POST_QUANTUM
    if quantum == QuantumStatus.VULNERABLE:
        # quantum exposure is certain even if parameters (curve, size) are unknown;
        # the missing parameters remain visible in the profile/security dimensions
        return Category.CLASSICAL
    if security == SecurityStatus.UNKNOWN or ProfileStatus.INSUFFICIENT_INFORMATION in profiles.values():
        return Category.INSUFFICIENT_INFORMATION
    if all(s == ProfileStatus.NOT_COVERED for s in profiles.values()):
        return Category.NOT_COVERED
    return Category.OUTSIDE_PROFILE


# -- loading ---------------------------------------------------------------------------------

def _load_yaml(path: Path | None, default_name: str) -> dict:
    if path is None:
        text = resources.files("pqc_readiness.classification").joinpath("data", default_name).read_text("utf-8")
    else:
        text = Path(path).read_text("utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise DatabaseError(f"{default_name}: expected a mapping at top level")
    return data


def load_database(rules_path: str | Path | None = None, sources_path: str | Path | None = None
                  ) -> ClassificationDatabase:
    data = _load_yaml(Path(rules_path) if rules_path else None, "algorithms.yaml")
    sources = _load_yaml(Path(sources_path) if sources_path else
                         (Path(rules_path).with_name("sources.yaml") if rules_path else None), "sources.yaml")

    if data.get("schema_version") != 1:
        raise DatabaseError(f"Unsupported schema_version {data.get('schema_version')!r}")
    profiles = data.get("profiles") or {}
    for pid in PROFILE_IDS:
        if pid not in profiles:
            raise DatabaseError(f"Profile '{pid}' missing from database")

    rules: list[Rule] = []
    seen: set[str] = set()
    for order, raw in enumerate(data.get("rules") or []):
        rid = raw.get("id")
        try:
            if not rid or rid in seen:
                raise DatabaseError("missing or duplicate id")
            seen.add(rid)
            fams = raw["family"]
            families = tuple(str(f) for f in (fams if isinstance(fams, list) else [fams]))
            srcs = tuple(raw.get("sources") or [])
            unknown = [s for s in srcs if s not in sources]
            if unknown:
                raise DatabaseError(f"unknown source ids {unknown}")
            if not srcs:
                raise DatabaseError("every rule must cite at least one source")
            rules.append(Rule(
                id=rid,
                function=CryptoFunction(raw["function"]),
                families=families,
                match=dict(raw.get("match") or {}),
                quantum=QuantumStatus(raw["quantum"]),
                security=SecurityStatus(raw["security"]),
                profiles={pid: ProfileStatus(raw[pid]) for pid in PROFILE_IDS},
                sources=srcs,
                label=raw.get("label", rid),
                notes=raw.get("notes", ""),
                interpretation=bool(raw.get("interpretation", False)),
                order=order,
            ))
        except (KeyError, ValueError) as exc:
            raise DatabaseError(f"Invalid rule {rid or f'#{order}'}: {exc}") from exc

    return ClassificationDatabase(
        version=str(data.get("database_version", "unknown")),
        schema_version=1,
        profiles=profiles,
        sources=sources,
        rules=rules,
        path=str(rules_path or "bundled"),
    )
