# Architecture

## Goals that shaped the design

1. **Evidence before conclusions.** Every algorithm is stored with *how* it was observed
   (negotiated by Shodan's crawler, accepted, advertised, presented, inferred) and *where*
   (source field). Nothing downstream can lose that distinction.
2. **Rules are data.** CNSA and general-security judgements live in a versioned YAML database
   with source citations. Changing guidance means editing YAML, not code.
3. **Independent dimensions.** Quantum vulnerability, classical security and CNSA 1.0 / 2.0
   profile status are separate fields. The headline "category" is derived and documented.
4. **Unknown stays unknown.** Missing parameters produce `insufficient_information` and an
   explicit `InformationGap`, never a guess.
5. **Lightweight.** Python ≥ 3.11, two runtime dependencies (PyYAML, Jinja2), stdlib HTTP.
   `cryptography` is optional, for exact certificate details.

## Pipeline

```
targets.py          discovery/              extractors/              classification/        assessment/                 reporting/
IP/CIDR  ──────▶  ShodanHostSource  ──▶  TLSExtractor  ─┐                                service.py   (per IP:port)   JSON
validation         DirectorySource        SSHExtractor  ─┼─▶ AlgorithmObservation ─▶ rule DB ─▶ prioritization.py  ─▶   CSV
scope limits       (raw cache)            (registry)    ─┘    + InformationGap        (YAML)    infrastructure.py      HTML (Jinja2,
                                                                                                 recommendations.py      self-contained)
```

| Layer | Module | Responsibility | Does **not** |
|---|---|---|---|
| Input | `targets.py`, `config.py` | Parse/validate IPs & CIDRs, enforce `max_hosts` / prefix limits, load TOML + env | call the network |
| Discovery | `discovery/` | Fetch raw Shodan host documents; rate limit, retry/backoff, 404 = no data, 401/403 fatal; cache raw JSON | interpret data |
| Extraction | `extractors/` | Translate one banner into `AlgorithmObservation`s + `InformationGap`s + protocol metadata | judge or classify |
| Classification | `classification/` | Load & validate the rule DB; match observation → rule (most specific wins) | know about services |
| Assessment | `assessment/` | Service findings, PQ posture, CNSA alignment, tiers, aggregation, recommendations | render |
| Reporting | `reporting/` | JSON, CSV (one row per observation), HTML dashboard | compute findings |

`pipeline.py` wires the layers; `cli.py` is a thin argparse front end.

## Core data model (`models.py`)

- `AlgorithmObservation`: `raw`, `function`, `family`, `params`, `evidence`, `context`,
  `source_field`, `position`, `preferred`, `derived_from`, `classification`.
  A TLS cipher suite is decomposed into several observations (key exchange, cipher, MAC,
  PRF hash), each with `derived_from` set to the suite name.
- `Classification`: `rule_id`, `quantum`, `security`, `profiles{cnsa1,cnsa2}`, `category`,
  `sources`, `notes`.
- `ServiceRecord` / `HostRecord`: discovery + extraction results.
- `ServiceAssessment`: per-function summaries (preferred / negotiated / offered), findings,
  CNSA alignment, PQ key-exchange status, priority.

## Extending

**A new protocol** (e.g. IKE when reliable data exists): write a class with
`protocol`, `applies(banner)` and `extract(banner, service)`, append it to
`extractors.EXTRACTORS`, and add its core functions to `assessment.service.CORE_FUNCTIONS`.
Normalise names to existing families (`ECDH`, `DH`, `AES`, `ML-KEM`, `HYBRID-KEM`, ...) so
the rule DB applies unchanged.

**A new or changed rule:** edit `classification/data/algorithms.yaml` (and `sources.yaml` for
a new source), bump `database_version`, run `pqc-assess rules --validate` and the tests.
Alternatively keep an organisation-specific copy and pass `--rules path/algorithms.yaml`.

**A new data source** (e.g. Shodan search `net:` queries, Censys, an active scanner):
implement `lookup(ip) -> dict | None` returning Shodan-shaped documents, or add an
extractor for the new shape. Active scanners should set evidence to `negotiated` style
values that distinguish them from Shodan's passive data.

**A new report section:** results are plain JSON; add to `report.html.j2` or write a new
writer in `reporting/writers.py`.

## Why not ...

- *A plugin framework / entry points*: two protocols do not justify it; the registry list is
  enough and easy to grow.
- *An ORM / database*: one run is a few thousand observations; JSON is portable and diffable.
- *The `shodan` Python library*: the Host API is one GET endpoint; stdlib keeps the dependency
  surface small and lets us control retries and rate limiting precisely.
- *A numeric risk score*: see METHODOLOGY.md, prioritisation.
