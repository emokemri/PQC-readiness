from __future__ import annotations

import logging
from typing import Protocol

from ..models import ServiceRecord

log = logging.getLogger(__name__)


class Extractor(Protocol):
    protocol: str

    def applies(self, banner: dict) -> bool: ...

    def extract(self, banner: dict, service: ServiceRecord) -> None:
        """Append observations, gaps and metadata to ``service``."""


def build_service(ip: str, banner: dict, extractors: list[Extractor]) -> ServiceRecord:
    shodan_meta = banner.get("_shodan") or {}
    service = ServiceRecord(
        ip=ip,
        port=int(banner.get("port", 0)),
        transport=str(banner.get("transport") or "tcp"),
        module=shodan_meta.get("module"),
        product=banner.get("product"),
        version=banner.get("version"),
        hostnames=list(banner.get("hostnames") or []),
        timestamp=banner.get("timestamp"),
    )
    for ex in extractors:
        if not ex.applies(banner):
            continue
        try:
            ex.extract(banner, service)
            service.crypto_protocols.append(ex.protocol)
        except Exception as exc:  # noqa: BLE001 - one malformed banner must not stop the run
            log.exception("%s extractor failed for %s", ex.protocol, service.service_id)
            service.metadata.setdefault("extraction_errors", []).append(f"{ex.protocol}: {exc}")
    return service
