"""Passive discovery sources. Every source returns raw Shodan-style host documents."""

from .base import HostSource, SourceError, collect_hosts
from .fixture_source import DirectorySource
from .shodan_client import ShodanHostSource

__all__ = ["HostSource", "SourceError", "collect_hosts", "DirectorySource", "ShodanHostSource"]
