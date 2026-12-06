"""Target parsing, validation and scope enforcement (IPv4/IPv6 addresses and CIDR ranges)."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass, field
from pathlib import Path

from .config import ScopeSettings

log = logging.getLogger(__name__)


class TargetError(ValueError):
    pass


@dataclass
class TargetSet:
    ips: list[str]
    inputs: list[str]
    skipped: list[tuple[str, str]] = field(default_factory=list)   # (input, reason)


def read_target_file(path: str | Path) -> list[str]:
    entries = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.extend(part for part in line.replace(",", " ").split() if part)
    return entries


def expand_targets(entries: list[str], scope: ScopeSettings) -> TargetSet:
    """Validate and expand targets into a de-duplicated, ordered list of IP strings."""
    seen: set[str] = set()
    ips: list[str] = []
    skipped: list[tuple[str, str]] = []

    for raw in entries:
        entry = raw.strip()
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise TargetError(f"Invalid IP address or CIDR range: '{entry}'") from exc

        if network.version == 4 and network.prefixlen < scope.max_prefix_v4:
            raise TargetError(
                f"Range {entry} exceeds the configured limit (/{scope.max_prefix_v4} for IPv4)")
        if network.version == 6 and network.prefixlen < scope.max_prefix_v6:
            raise TargetError(
                f"Range {entry} exceeds the configured limit (/{scope.max_prefix_v6} for IPv6)")
        if not scope.allow_private and not network.is_global:
            # Shodan only indexes publicly routable addresses; documentation ranges are
            # allowed when allow_private is set (used by the offline fixtures).
            skipped.append((entry, "non-public address range (set scope.allow_private to include)"))
            continue

        hosts = [network.network_address] if network.num_addresses == 1 else network.hosts()
        for addr in hosts:
            ip = str(addr)
            if ip in seen:
                continue
            if len(ips) >= scope.max_hosts:
                raise TargetError(
                    f"Target list expands to more than scope.max_hosts={scope.max_hosts} addresses")
            seen.add(ip)
            ips.append(ip)

    for entry, reason in skipped:
        log.warning("Skipping %s: %s", entry, reason)
    return TargetSet(ips=ips, inputs=list(entries), skipped=skipped)
