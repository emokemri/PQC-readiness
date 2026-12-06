from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Callable, Iterator, Protocol

log = logging.getLogger(__name__)


class SourceError(RuntimeError):
    """A lookup failed. ``fatal`` errors (bad API key, no credits) abort the whole run."""

    def __init__(self, message: str, fatal: bool = False):
        super().__init__(message)
        self.fatal = fatal


class HostSource(Protocol):
    name: str

    def lookup(self, ip: str) -> dict | None:
        """Return the raw host document, or None when the source has no data for the IP."""


def collect_hosts(
    source: HostSource,
    ips: list[str],
    raw_dir: Path | None = None,
    progress: Callable[[int, int, str], None] | None = None,
) -> Iterator[tuple[str, dict | None, str | None]]:
    """Yield ``(ip, document_or_None, error_or_None)`` for each IP, optionally caching raw data."""
    total = len(ips)
    for idx, ip in enumerate(ips, start=1):
        if progress:
            progress(idx, total, ip)
        try:
            doc = source.lookup(ip)
        except SourceError as exc:
            if exc.fatal:
                raise
            log.error("Lookup failed for %s: %s", ip, exc)
            yield ip, None, str(exc)
            continue
        if doc is not None and raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / f"{ip.replace(':', '_')}.json").write_text(
                json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
        yield ip, doc, None
