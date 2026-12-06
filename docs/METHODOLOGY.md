# Assessment methodology

This document explains the decisions behind the assessment, so results can be challenged
and the rules adjusted. Sources referenced by id are listed in
`src/pqc_readiness/classification/data/sources.yaml` (all reviewed 2026-12-06).

## 1. What Shodan data can and cannot tell us

| Shodan field | Meaning (Datapedia) | Evidence level in this tool |
|---|---|---|
| `ssl.cipher` | suite used in **Shodan's** connection | `negotiated_by_scanner` |
| `ssl.ciphers[]` | suites the server accepts, per version, in the server's selection order | `accepted`; first per version = preferred |
| `ssl.versions[]` | each version tested; `-TLSv1` = not supported | `accepted` |
| `ssl.kex_groups[]` | **PQ** groups accepted for TLS 1.3; `[]` = tested, none | `accepted` |
| `ssl.cert`, `ssl.chain` | presented certificate (summary + PEM) | `presented` |
| `ssl.dhparams.bits` | DH group size for DHE suites | attached to DHE observations |
| `ssl.unstable[]` | properties that could not be gathered reliably | information gap |
| `ssh.kex.*_algorithms` | server KEXINIT lists | `advertised`; first = preferred advertised |
| `ssh.cipher`, `ssh.mac` | negotiated in Shodan's session | `negotiated_by_scanner` |
| `ssh.key`, `ssh.type` | host key presented (blob decoded for size/curve) | `presented` |

Key limitations, and how they are handled:

- **Advertised is not operational.** A server accepting TLS 1.0 says nothing about whether
  any client uses it. Reports say "accepted/advertised" and never "uses".
- **Negotiated is Shodan's negotiation.** It reflects Shodan's client offer, so it is a
  useful signal of server preference, not of what real clients get.
- **SSH preference.** In SSH the *client's* list order decides (RFC 4253 §7.1). The server's
  first algorithm is recorded as "preferred advertised" as requested, with that caveat.
- **TLS preference.** `ssl.ciphers` is in server selection order, so the first suite per
  version is the server's preferred suite. For PQ groups, Shodan reports acceptance only,
  not preference; TLS services can be `pq_supported` but never `pq_preferred`.
- **Missing TLS parameters.** Shodan does not report the ECDHE curve (TLS 1.2) or the
  classical TLS 1.3 group. Those key exchanges are certainly quantum-vulnerable, but CNSA 1.0
  status is `insufficient_information`. TLS 1.3 classical (EC)DHE is recorded as *inferred*.
- **TLS 1.3 without `kex_groups`.** PQ posture is `unknown` (undetermined), not "classical".
- **Coverage and freshness.** Shodan crawls a subset of ports at varying times. IPs with no
  data are reported as such (not as "nothing exposed"); banners older than
  `stale_after_days` are flagged.
- **Other protocols.** Only TLS (any port, including STARTTLS where Shodan captured it) and
  SSH are decomposed. Other services are listed as "not assessed".

## 2. Classification dimensions

Each observation is classified independently on:

| Dimension | Values | Question answered |
|---|---|---|
| Quantum | vulnerable, hybrid_pq, resistant, reduced_margin, not_applicable, unknown | Would a CRQC break it? (Shor vs Grover) |
| Security | recommended, acceptable, legacy, deprecated, broken, unknown | Is it sound classically today? |
| CNSA 1.0 / CNSA 2.0 | approved, outside_parameters, not_in_profile, explicitly_excluded, insufficient_information, not_covered | Where does it stand in the profile? |

`not_in_profile` (the profile just doesn't list it, e.g. ChaCha20) is deliberately distinct
from `explicitly_excluded` (a cited source says not to use it, e.g. TLS < 1.2 in RFC 9151,
SLH-DSA in the CNSA 2.0 FAQ). `outside_parameters` means the family is in the profile but
not with these parameters (AES-128, P-256, RSA-2048).

### Headline category (derived)

Applied in order, first match wins:

1. compression/signalling → **not covered**
2. security legacy/deprecated/broken → **legacy/deprecated**
3. CNSA 2.0 approved → **approved**
4. PQ or hybrid key exchange / signature → **post-quantum** (not CNSA 2.0 as-is)
5. quantum-vulnerable → **classical** (even when parameters are unknown; the gap remains
   visible in the CNSA and security dimensions and in findings)
6. unknown security or insufficient information → **insufficient information**
7. otherwise → **outside profile** (e.g. AES-128, ChaCha20, SHA-256)

"Not observed" is a service-level state for a function without any observation.

### Rule matching

Rules match on function + family + parameter conditions (equality, one-of, numeric range,
`*` = present). The most specific applicable rule wins. Each family has a fallback rule with
no conditions, which typically yields `insufficient_information`. Every rule cites at least
one source; rules involving judgement carry `interpretation: true` and are listed in reports.

### Notable interpretation decisions

| Decision | Reasoning |
|---|---|
| Hybrid ECDH + ML-KEM-1024 = CNSA 2.0 approved | Component is ML-KEM-1024; NSA allows hybrids for interoperability (CNSA 2.0 FAQ). The NSA-authored TLS/SSH drafts name pure ML-KEM-1024 only. Flagged as interpretation. |
| sntrup761 / Kyber-draft hybrids = CNSA 2.0 explicitly excluded | FAQ: non-standardised hybrid/QR solutions should not be used on NSS mission systems. Still counted as PQ protection for HNDL. |
| TLS 1.2 = CNSA 2.0 explicitly excluded | draft-becker-cnsa2-tls-profile: TLS 1.2 connections cannot be CNSA 2.0 compliant. Draft source. |
| AES-256 non-GCM = outside parameters | AES-256 is approved, but CNSA TLS/SSH profiles require GCM. |
| CBC modes = legacy | Padding-oracle history in TLS/SSH; AEAD preferred. |
| RSA key transport = legacy | No forward secrecy; removed in TLS 1.3; worsens HNDL exposure. |
| HMAC-SHA1 = legacy, UMAC-64 = acceptable | Not broken; SHA-1 constructions should be phased out. UMAC-64 is the OpenSSH default; noted for its small tag. |
| SHA-512 = CNSA 1.0 not in profile | CNSA 1.0 names SHA-384 (RFC 9212 still uses SHA-512 inside DH methods; noted). |
| EC key "384 bits" without curve = insufficient | Could be brainpoolP384r1. The PEM chain is parsed when `cryptography` is installed to get the real curve. |

## 3. Service-level assessment

Per IP:port the tool reports, for each function: the preferred advertised algorithm(s), the
scanner-negotiated algorithm(s), and all offered/presented algorithms with classifications.

**PQ key-exchange status:** `pq_preferred` (PQ listed first, SSH), `pq_supported`,
`classical_only` (key exchange observed and none is PQ; for TLS requires `kex_groups` tested
or no TLS 1.3), `unknown`, `not_assessed`.

**CNSA alignment** per profile:
- *capable*: every core function (protocol, key exchange, public key, symmetric) offers at
  least one approved option. `indeterminate` when the only candidates have insufficient info.
- *exclusive*: every observed algorithm is approved.
Neither is a compliance statement.

**Findings** are named rules (`F-LEGACY-PROTOCOL`, `F-BROKEN-ALGORITHM`,
`F-DEPRECATED-ALGORITHM`, `F-LEGACY-ALGORITHM`, `F-WEAK-PREFERRED`, `F-NO-PQ-KEX`, `F-PQ-KEX`,
`F-PQ-NOT-CNSA2`, `F-PQ-NOT-PREFERRED`, `F-NO-FORWARD-SECRECY`, `F-NO-TLS13`,
`F-CLASSICAL-AUTH`, `F-CERT-EXPIRED`, `F-UNCLASSIFIED`, `F-INSUFFICIENT-INFO`,
`F-STALE-DATA`), each with the evidence lines and rule ids that triggered it.

## 4. Prioritisation (no numeric score)

A weighted score would imply a precision that passive data does not have, and hides why a
service ranks where it does. Instead each service goes into the first matching tier:

| Tier | Rule | Why this order |
|---|---|---|
| 1 Remediate classical weaknesses | any of F-LEGACY-PROTOCOL, F-BROKEN-ALGORITHM, F-DEPRECATED-ALGORITHM, F-WEAK-PREFERRED | Exploitable today; also a prerequisite for clean PQC changes |
| 2 Harvest-now-decrypt-later exposure | PQ status `classical_only` | The only PQC risk that accrues *before* a CRQC exists |
| 3 Investigate | PQ status `unknown` | The gap itself is the finding |
| 4 Continue migration | PQ/hybrid key exchange observed | Remaining: authentication migration, CNSA 2.0 parameters |

Within a tier, services are ordered by explicit, displayed factors: legacy algorithm
preferred/negotiated, number of broken algorithms, legacy protocol versions, no forward
secrecy, no TLS 1.3, information gaps. Organisational context (data sensitivity, asset
criticality) is not visible externally and should be layered on by the reader; a future
version could accept an asset-context file.

## 5. Infrastructure level

Aggregates: coverage (IPs with/without data, errors, skipped inputs), services and ports,
protocols, PQ posture distribution, category distribution per function, distinct algorithm
inventory with counts (offered / preferred / negotiated), CNSA status per function, key
types, and plain-language answers to the six key questions.

## 6. Recommendations

Generated from findings, in a suggested sequence (R1 remove broken/deprecated → R2 TLS 1.3 →
R3 hybrid PQ key exchange → R4 remove RSA key transport → R5 prefer PQ / CNSA 2.0
parameters → R6 certificate and host-key migration planning → R7 close information gaps with
authorised testing → R8 extend inventory beyond the perimeter). Each lists the affected
services and supporting sources.

## 7. Report colours

Category colours (blue approved, aqua PQ, violet outside profile, yellow classical, neutral
grey insufficient information, red legacy) follow a fixed order; adjacent pairs were checked
with a colour-vision-deficiency validator in light and dark mode. Colour is never the only
carrier of meaning: every chart has a legend, hover tooltips and a table view.
