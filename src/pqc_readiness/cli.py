"""Command line interface.

    pqc-assess scan   --targets targets.txt [--target 203.0.113.0/28 ...] [--config config.toml]
    pqc-assess scan   --offline tests/fixtures/shodan --allow-private      (no API key needed)
    pqc-assess report --input output/assessment.json                     (re-render HTML)
    pqc-assess rules  [--validate]                                       (inspect the rule database)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from . import __version__
from .classification import DatabaseError, load_database
from .config import ConfigError, load_settings
from .discovery import DirectorySource, ShodanHostSource, SourceError
from .pipeline import run_assessment
from .reporting import write_csv, write_html, write_json
from .targets import TargetError, expand_targets, read_target_file

log = logging.getLogger("pqc_readiness")


def _progress(idx: int, total: int, ip: str) -> None:
    if sys.stderr.isatty():
        print(f"\r[{idx}/{total}] {ip:<40}", end="" if idx < total else "\n", file=sys.stderr, flush=True)
    else:
        log.info("[%d/%d] %s", idx, total, ip)


def cmd_scan(args) -> int:
    settings = load_settings(args.config)
    if args.api_key:
        settings.shodan.api_key = args.api_key
    if args.delay is not None:
        settings.shodan.request_delay = args.delay
    if args.max_hosts is not None:
        settings.scope.max_hosts = args.max_hosts
    if args.allow_private:
        settings.scope.allow_private = True
    if args.organization:
        settings.organization = args.organization
    if args.output:
        settings.output.directory = args.output

    entries = list(args.target or [])
    if args.targets:
        entries += read_target_file(args.targets)
    if args.offline and not entries:
        source = DirectorySource(args.offline)
        entries = source.available_ips()
    if not entries:
        raise TargetError("No targets given (use --target and/or --targets)")
    targets = expand_targets(entries, settings.scope)
    if not targets.ips:
        raise TargetError("No IP addresses left in scope after validation")

    db = load_database(args.rules or settings.assessment.rules_path)
    source = DirectorySource(args.offline) if args.offline else ShodanHostSource(settings.shodan)
    out_dir = Path(settings.output.directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = out_dir / "raw" if settings.output.save_raw and not args.offline else None

    log.info("Assessing %d IP addresses via %s (rules %s)", len(targets.ips), source.name, db.version)
    result = run_assessment(source, targets, settings, db, raw_dir=raw_dir, progress=_progress)
    _write_outputs(result, out_dir, settings.output)
    return 0


def _write_outputs(result: dict, out_dir: Path, output) -> None:
    written = []
    if output.json:
        written.append(write_json(result, out_dir / "assessment.json"))
    if output.csv:
        written.append(write_csv(result, out_dir / "observations.csv"))
    if output.html:
        written.append(write_html(result, out_dir / "report.html"))
    for p in written:
        print(f"wrote {p}")
    tiers = result["infrastructure"]["priority_tiers"]
    pq = result["infrastructure"]["pq_kex_status"]
    print(f"services: {result['infrastructure']['inventory']['services']} "
          f"(crypto metadata: {result['infrastructure']['inventory']['services_with_crypto_metadata']}) | "
          f"tiers: {dict(sorted(tiers.items()))} | key exchange: {pq}")


def cmd_report(args) -> int:
    result = json.loads(Path(args.input).read_text(encoding="utf-8"))
    out = Path(args.output or Path(args.input).with_name("report.html"))
    write_html(result, out)
    print(f"wrote {out}")
    return 0


def cmd_rules(args) -> int:
    db = load_database(args.rules)
    info = db.describe()
    print(f"database {info['database_version']} (schema {info['schema_version']}), {info['rule_count']} rules, "
          f"{len(info['sources'])} sources")
    if args.validate:
        print("OK: database loaded and validated")
        return 0
    for r in db.rules:
        flag = " *interpretation" if r.interpretation else ""
        print(f"{r.id:28} {r.function.value:22} {'/'.join(r.families):22} q={r.quantum.value:15} "
              f"sec={r.security.value:12} cnsa1={r.profiles['cnsa1'].value:25} cnsa2={r.profiles['cnsa2'].value}{flag}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-assess", description="Passive external cryptographic inventory and PQC readiness assessment")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="collect Shodan data and produce the assessment")
    s.add_argument("--target", action="append", help="IP or CIDR (repeatable)")
    s.add_argument("--targets", help="file with one IP/CIDR per line (# comments allowed)")
    s.add_argument("--config", help="TOML config file")
    s.add_argument("--api-key", help="Shodan API key (prefer the SHODAN_API_KEY environment variable)")
    s.add_argument("--offline", metavar="DIR", help="read host documents from DIR/<ip>.json instead of the API")
    s.add_argument("--rules", help="alternative classification database (algorithms.yaml)")
    s.add_argument("--output", "-o", help="output directory")
    s.add_argument("--organization", help="organisation name for the report")
    s.add_argument("--delay", type=float, help="seconds between API requests")
    s.add_argument("--max-hosts", type=int, help="maximum number of IPs after CIDR expansion")
    s.add_argument("--allow-private", action="store_true", help="allow non-public ranges (e.g. documentation ranges in fixtures)")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="re-render the HTML report from assessment.json")
    r.add_argument("--input", "-i", required=True)
    r.add_argument("--output", "-o")
    r.set_defaults(func=cmd_report)

    ru = sub.add_parser("rules", help="list or validate the classification database")
    ru.add_argument("--rules")
    ru.add_argument("--validate", action="store_true")
    ru.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = logging.WARNING - 10 * min(args.verbose, 2)
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return args.func(args)
    except (ConfigError, TargetError, DatabaseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except SourceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
