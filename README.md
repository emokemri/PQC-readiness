# pqc-readiness

Passive external cryptographic inventory and post-quantum readiness assessment.

Give it public IP addresses or CIDR ranges. It retrieves what Shodan has observed about
them (Host API), extracts TLS and SSH cryptography, classifies each algorithm against CNSA 1.0,
CNSA 2.0 and general security guidance, and produces a prioritised assessment as an
interactive, self-contained HTML report plus JSON and CSV.

> **Passive data only.** Results show what servers accepted or advertised to Shodan's
> crawlers, not what clients use in operation, and CNSA results are observations against the
> profiles, not compliance determinations. See [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[x509]"        # x509 extra: exact certificate curves/issuer keys (recommended)
pip install -e ".[dev]"         # + pytest
```

Requires Python ≥ 3.11.

## Quick start (offline, no API key)

```bash
pqc-assess scan --offline tests/fixtures/shodan --allow-private --organization "Demo" -o demo
open demo/report.html
```

The fixtures use documentation addresses (198.51.100.0/24), which is why `--allow-private`
is needed.

## Real assessment

```bash
export SHODAN_API_KEY=...                 # never put the key on the command line in shared shells
pqc-assess scan --targets targets.txt --config config.toml -o output/acme
pqc-assess scan --target 203.0.113.0/28 --target 198.51.100.7 -o output/acme
```

Outputs in the output directory:

| File | Content |
|---|---|
| `report.html` | interactive dashboard (single file, no external assets; host anywhere) |
| `assessment.json` | full structured result (inventory, services, findings, priorities, recommendations, rule DB version) |
| `observations.csv` | one row per observed algorithm with evidence and classification |
| `raw/<ip>.json` | raw Shodan responses, for reproducibility |

Re-assess cached data with new rules without spending API requests:

```bash
pqc-assess scan --offline output/acme/raw --rules my_rules/algorithms.yaml -o output/acme-v2
pqc-assess report -i output/acme/assessment.json        # re-render HTML only
pqc-assess rules                                        # list rules; --validate to check a DB
```

### API usage and limits

- One Host API request per IP (`GET /shodan/host/{ip}`). A /24 is 254 requests, roughly
  5 minutes at the default 1.1 s delay. Check your Shodan plan's request limits before
  large runs.
- Retries with exponential backoff on HTTP 429/5xx and network errors (honours
  `Retry-After`); 404 = "no data"; 401/403 stops the run.
- Scope guards: `max_hosts` (default 1024), maximum range size (/16 IPv4, /120 IPv6), and
  non-public ranges skipped unless `allow_private`.

See [config.example.toml](config.example.toml) for all settings.

## Project layout

```
src/pqc_readiness/
  cli.py, pipeline.py, config.py, targets.py, models.py
  discovery/        Shodan client (rate limit, retry), directory source
  extractors/       tls.py, tls_names.py, ssh.py: banner → observations + gaps
  classification/   database.py + data/algorithms.yaml, data/sources.yaml (versioned rules)
  assessment/       service.py, prioritization.py, infrastructure.py, recommendations.py
  reporting/        writers.py + templates/report.html.j2
tests/              64 tests, offline fixtures in tests/fixtures/shodan
scripts/make_fixtures.py   regenerates fixtures (real certs and SSH keys)
docs/ARCHITECTURE.md, docs/METHODOLOGY.md
```

## Testing

```bash
pytest
```

## Updating the classification database

Rules live in `src/pqc_readiness/classification/data/algorithms.yaml`, each citing sources from
`sources.yaml`. Edit, bump `database_version`, then run `pqc-assess rules --validate` and
`pytest`. Every report records the database version and which rules required interpretation.
