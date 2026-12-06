"""Configuration management.

Precedence (highest first): CLI flags > environment variables > TOML config file > defaults.
The Shodan API key is only read from the environment or an explicit CLI flag/config value,
and is never written to output files or logs.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


class ConfigError(ValueError):
    pass


@dataclass
class ShodanSettings:
    api_key: str | None = None
    base_url: str = "https://api.shodan.io"
    request_delay: float = 1.1        # seconds between requests (Shodan allows ~1 req/s)
    timeout: float = 30.0
    max_retries: int = 4
    backoff_base: float = 2.0         # exponential backoff base (seconds)
    backoff_max: float = 60.0
    history: bool = False             # include historical banners (larger responses)


@dataclass
class ScopeSettings:
    max_hosts: int = 1024             # hard cap on IPs expanded from all targets
    max_prefix_v4: int = 16           # reject IPv4 ranges larger than /16
    max_prefix_v6: int = 120          # reject IPv6 ranges larger than /120
    allow_private: bool = False       # private/reserved ranges have no Shodan data


@dataclass
class AssessmentSettings:
    rules_path: str | None = None     # override the bundled classification database
    stale_after_days: int = 90        # flag Shodan banners older than this


@dataclass
class OutputSettings:
    directory: str = "output"
    html: bool = True
    json: bool = True
    csv: bool = True
    save_raw: bool = True             # cache raw Shodan responses for reproducibility


@dataclass
class Settings:
    shodan: ShodanSettings = field(default_factory=ShodanSettings)
    scope: ScopeSettings = field(default_factory=ScopeSettings)
    assessment: AssessmentSettings = field(default_factory=AssessmentSettings)
    output: OutputSettings = field(default_factory=OutputSettings)
    organization: str = "Organization"


def _apply(section_obj, values: dict, section_name: str) -> None:
    known = {f.name: f for f in fields(section_obj)}
    for key, value in values.items():
        if key not in known:
            raise ConfigError(f"Unknown setting '{section_name}.{key}'")
        expected = type(getattr(section_obj, key))
        if getattr(section_obj, key) is not None and expected is float and isinstance(value, int):
            value = float(value)
        if getattr(section_obj, key) is not None and not isinstance(value, expected):
            raise ConfigError(f"Setting '{section_name}.{key}' must be of type {expected.__name__}")
        setattr(section_obj, key, value)


def load_settings(path: str | Path | None = None) -> Settings:
    settings = Settings()
    if path:
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        with p.open("rb") as fh:
            try:
                data = tomllib.load(fh)
            except tomllib.TOMLDecodeError as exc:
                raise ConfigError(f"Invalid TOML in {p}: {exc}") from exc
        for name, value in data.items():
            if name == "organization":
                settings.organization = str(value)
                continue
            section = getattr(settings, name, None)
            if section is None or not isinstance(value, dict):
                raise ConfigError(f"Unknown config section '{name}'")
            _apply(section, value, name)

    env_key = os.environ.get("SHODAN_API_KEY")
    if env_key:
        settings.shodan.api_key = env_key.strip()
    validate(settings)
    return settings


def validate(settings: Settings) -> None:
    s = settings.shodan
    if s.request_delay < 0 or s.timeout <= 0 or s.max_retries < 0:
        raise ConfigError("shodan.request_delay/timeout/max_retries must be non-negative")
    sc = settings.scope
    if sc.max_hosts < 1:
        raise ConfigError("scope.max_hosts must be >= 1")
    if not 0 <= sc.max_prefix_v4 <= 32 or not 0 <= sc.max_prefix_v6 <= 128:
        raise ConfigError("scope.max_prefix_v4/v6 out of range")
