"""Offline source: reads Shodan host documents from a directory (``<ip>.json``).

Used for tests, demos, and for re-assessing a previous run from its cached raw data
(``output/raw``) without spending API requests.
"""

from __future__ import annotations

import json
from pathlib import Path

from .base import SourceError


class DirectorySource:
    name = "directory"

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise SourceError(f"Fixture directory not found: {self.directory}", fatal=True)

    def available_ips(self) -> list[str]:
        ips = []
        for p in sorted(self.directory.glob("*.json")):
            ips.append(p.stem.replace("_", ":"))
        return ips

    def lookup(self, ip: str) -> dict | None:
        path = self.directory / f"{ip.replace(':', '_')}.json"
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SourceError(f"Invalid JSON in {path}: {exc}") from exc
