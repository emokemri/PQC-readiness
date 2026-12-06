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

Requires Python ≥ 3.11. Run these from the project folder (the one containing `pyproject.toml`).

**macOS / Linux**

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[x509]"        # x509 extra: exact certificate curves/issuer keys (recommended)
pip install -e ".[dev]"         # + pytest
```

**Windows (PowerShell)**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[x509]"
pip install -e ".[dev]"
```

If activation fails with "running scripts is disabled on this system", allow local scripts
for your user once, then activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

In Command Prompt (cmd.exe) use `.venv\Scripts\activate.bat` instead.

Activate the virtual environment in every new terminal before running the tool; your
prompt shows `(.venv)` when it is active.

**On Windows, run the tool as `python -m pqc_readiness`** (as in the examples below) rather
than `pqc-assess`. pip creates `pqc-assess` as an unsigned `.exe` launcher, which Windows
security (Smart App Control, Defender or company policy) often blocks. `python -m
pqc_readiness` takes exactly the same arguments and only runs `python.exe`, which is signed.

### Troubleshooting

- **`pqc-assess` is not recognized / command not found:** the virtual environment is not
  active, or the package was not installed into it. Activate it (see above) and run
  `pip install -e ".[x509]"` again.
- **Windows shows a security popup or blocks `pqc-assess.exe`:** use
  `python -m pqc_readiness ...` instead; it needs no `.exe` launcher.
- **`No module named pqc_readiness`:** the virtual environment is not active or the
  install step was skipped. Activate it and run `pip install -e ".[x509]"`.
- **`py` is not recognized (Windows):** install Python from python.org with
  "Add python.exe to PATH" checked, or use `python` instead of `py`.

## Quick start (offline, no API key)

**macOS / Linux**

```bash
pqc-assess scan --offline tests/fixtures/shodan --allow-private --organization "Demo" -o demo
open demo/report.html            # Linux: xdg-open demo/report.html
```

**Windows (PowerShell)**

```powershell
python -m pqc_readiness scan --offline tests\fixtures\shodan --allow-private --organization "Demo" -o demo
start demo\report.html
```

The fixtures use documentation addresses (198.51.100.0/24), which is why `--allow-private`
is needed.

## Real assessment

Copy `targets.example.txt` to `targets.txt` and `config.example.toml` to `config.toml`, then
edit them. Both are in `.gitignore`, so they are never committed.

**macOS / Linux**

```bash
export SHODAN_API_KEY=...                 # never put the key on the command line in shared shells
pqc-assess scan --targets targets.txt --config config.toml -o output/acme
pqc-assess scan --target 203.0.113.0/28 --target 198.51.100.7 -o output/acme
```

**Windows (PowerShell)**

```powershell
$env:SHODAN_API_KEY = "..."               # applies to this PowerShell window only
python -m pqc_readiness scan --targets targets.txt --config config.toml -o output\acme
python -m pqc_readiness scan --target 203.0.113.0/28 --target 198.51.100.7 -o output\acme
start output\acme\report.html
```

In Command Prompt, use `set SHODAN_API_KEY=...` instead. To keep the key across sessions,
`setx SHODAN_API_KEY "..."` stores it for your user (open a new terminal afterwards).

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

On Windows, replace `pqc-assess` with `python -m pqc_readiness`, for example
`python -m pqc_readiness report -i output\acme\assessment.json`. Both `\` and `/` work in paths.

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
tests/              65 tests, offline fixtures in tests/fixtures/shodan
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
