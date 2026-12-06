"""Protocol-specific extraction of cryptographic observations from Shodan banners.

To add a protocol: implement an ``Extractor`` (``applies`` + ``extract``) and add it to
``EXTRACTORS``. Extractors only translate source data into ``AlgorithmObservation``s and
``InformationGap``s; they never classify or judge.
"""

from __future__ import annotations

from .base import Extractor, build_service
from .ssh import SSHExtractor
from .tls import TLSExtractor

EXTRACTORS: list[Extractor] = [TLSExtractor(), SSHExtractor()]

__all__ = ["EXTRACTORS", "Extractor", "build_service"]
