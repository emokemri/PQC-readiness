"""Core data model shared by discovery, extraction, classification, assessment and reporting.

The model deliberately records *how* each piece of cryptographic information was
observed (``Evidence``). Passive Shodan data never proves operational usage, so every
downstream consumer must be able to tell "the server listed this" apart from
"Shodan's scanner negotiated this in one handshake".
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class CryptoFunction(StrEnum):
    PROTOCOL = "protocol_version"
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"          # digital signatures / peer authentication
    PUBLIC_KEY = "public_key"        # certificate / host key material
    SYMMETRIC = "symmetric_encryption"
    MAC = "mac"                      # message authentication / integrity
    HASH = "hash"
    COMPRESSION = "compression"
    SIGNALLING = "signalling"        # protocol pseudo-algorithms (ext-info-s, kex-strict, ...)


class Evidence(StrEnum):
    """How an algorithm was observed. Ordered from strongest to weakest."""

    NEGOTIATED_BY_SCANNER = "negotiated_by_scanner"  # selected in Shodan's own handshake
    PRESENTED = "presented"                          # certificate / host key sent by the server
    ACCEPTED = "accepted"                            # server accepted it when the crawler probed for it
    ADVERTISED = "advertised"                        # listed by the server (e.g. SSH KEXINIT)
    INFERRED = "inferred"                            # derived from another field (e.g. TLS 1.2 suite -> kex)


class HostStatus(StrEnum):
    DATA = "data"
    NO_DATA = "no_data"    # Shodan has no information for this IP
    ERROR = "error"        # lookup failed (network, auth, quota, ...)
    SKIPPED = "skipped"    # outside scope limits


# --- Classification dimensions --------------------------------------------------------

class QuantumStatus(StrEnum):
    VULNERABLE = "vulnerable"                # broken by a CRQC (Shor): RSA, DH, ECC
    HYBRID = "hybrid_pq"                     # classical + PQ combination
    RESISTANT = "resistant"                  # PQ / hash-based / large symmetric
    REDUCED_MARGIN = "reduced_margin"        # Grover reduces margin (e.g. AES-128)
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class SecurityStatus(StrEnum):
    """General (classical) cryptographic security, independent of CNSA or quantum."""

    RECOMMENDED = "recommended"
    ACCEPTABLE = "acceptable"
    LEGACY = "legacy"          # still works, below current best practice, plan replacement
    DEPRECATED = "deprecated"  # formally deprecated / disallowed by mainstream guidance
    BROKEN = "broken"          # practical attacks exist
    UNKNOWN = "unknown"


class ProfileStatus(StrEnum):
    """Status of an algorithm relative to a CNSA profile."""

    APPROVED = "approved"
    OUTSIDE_PARAMETERS = "outside_parameters"        # family is in profile, parameters are not
    NOT_IN_PROFILE = "not_in_profile"                # not listed; NOT the same as prohibited
    EXPLICITLY_EXCLUDED = "explicitly_excluded"      # guidance explicitly says not to use it
    INSUFFICIENT_INFORMATION = "insufficient_information"
    NOT_COVERED = "not_covered"                      # guidance does not address this function
    UNCLASSIFIED = "unclassified"                    # no rule in the database matched


class Category(StrEnum):
    """Headline category shown in reports (derived; the dimensions above remain authoritative)."""

    APPROVED = "approved"                    # CNSA 2.0 approved
    CLASSICAL = "classical"                  # sound today, not post-quantum
    POST_QUANTUM = "post_quantum"            # PQ or hybrid PQ, not CNSA 2.0 approved as-is
    OUTSIDE_PROFILE = "outside_profile"      # sound but outside CNSA profiles
    LEGACY = "legacy_or_deprecated"
    INSUFFICIENT_INFORMATION = "insufficient_information"
    NOT_COVERED = "not_covered"
    UNCLASSIFIED = "unclassified"
    NOT_OBSERVED = "not_observed"            # used at service level for missing functions


@dataclass
class Classification:
    rule_id: str
    quantum: QuantumStatus
    security: SecurityStatus
    profiles: dict[str, ProfileStatus]       # profile id -> status
    category: Category
    sources: list[str] = field(default_factory=list)
    notes: str = ""
    label: str = ""


@dataclass
class AlgorithmObservation:
    raw: str                                  # exactly as reported by the source
    function: CryptoFunction
    family: str | None                        # normalised family, None if not parseable
    params: dict[str, Any]
    evidence: Evidence
    context: str                              # human readable context ("TLSv1.2 accepted suites")
    source_field: str                         # JSON path in the source record
    position: int | None = None               # index in the advertised/accepted order
    preferred: bool = False                   # first advertised entry where ordering is meaningful
    derived_from: str | None = None           # raw identifier this was decomposed from
    classification: Classification | None = None

    @property
    def key(self) -> tuple:
        return (self.function, self.family, tuple(sorted((k, str(v)) for k, v in self.params.items())))


@dataclass
class InformationGap:
    """Explicit record of something we could not determine."""

    function: CryptoFunction | None
    description: str
    source_field: str | None = None


@dataclass
class ServiceRecord:
    ip: str
    port: int
    transport: str
    module: str | None
    product: str | None
    version: str | None
    hostnames: list[str]
    timestamp: str | None
    crypto_protocols: list[str] = field(default_factory=list)   # e.g. ["tls"], ["ssh"]
    observations: list[AlgorithmObservation] = field(default_factory=list)
    gaps: list[InformationGap] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)       # protocol specific facts

    @property
    def service_id(self) -> str:
        return f"{self.ip}:{self.port}/{self.transport}"


@dataclass
class HostRecord:
    ip: str
    status: HostStatus
    last_update: str | None = None
    services: list[ServiceRecord] = field(default_factory=list)
    error: str | None = None
    org: str | None = None
    asn: str | None = None


def to_jsonable(obj: Any) -> Any:
    """Convert dataclasses / enums into JSON-serialisable structures."""
    if hasattr(obj, "__dataclass_fields__"):
        return {k: to_jsonable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, StrEnum):
        return obj.value
    if isinstance(obj, dict):
        return {str(to_jsonable(k)): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    return obj
