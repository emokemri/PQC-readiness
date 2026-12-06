"""Shodan Host API client (``GET /shodan/host/{ip}``) using only the standard library.

* Authentication: API key as the ``key`` query parameter (never logged).
* Rate limiting: a minimum delay between requests (Shodan allows roughly 1 request/second).
* Retries: exponential backoff with jitter on 429, 5xx and network errors; honours Retry-After.
* 404 means "No information available for that IP" and is returned as ``None``.
* 401/403 are fatal (invalid key / plan does not permit the call).
"""

from __future__ import annotations

import json
import logging
import random
import time
import urllib.error
import urllib.parse
import urllib.request

from ..config import ShodanSettings
from .base import SourceError

log = logging.getLogger(__name__)

USER_AGENT = "pqc-readiness/0.1 (passive-assessment)"


class ShodanHostSource:
    name = "shodan"

    def __init__(self, settings: ShodanSettings, opener=None, sleep=time.sleep, clock=time.monotonic):
        if not settings.api_key:
            raise SourceError(
                "No Shodan API key configured. Set SHODAN_API_KEY or use --api-key.", fatal=True)
        self.settings = settings
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep
        self._clock = clock
        self._last_request: float | None = None

    # -- internals -----------------------------------------------------------------------
    def _throttle(self) -> None:
        if self._last_request is None:
            return
        wait = self.settings.request_delay - (self._clock() - self._last_request)
        if wait > 0:
            self._sleep(wait)

    def _backoff(self, attempt: int, retry_after: str | None) -> float:
        if retry_after:
            try:
                return min(float(retry_after), self.settings.backoff_max)
            except ValueError:
                pass
        delay = self.settings.backoff_base * (2 ** attempt)
        return min(delay, self.settings.backoff_max) * (0.8 + random.random() * 0.4)

    def _url(self, ip: str) -> str:
        params = {"key": self.settings.api_key}
        if self.settings.history:
            params["history"] = "true"
        return f"{self.settings.base_url}/shodan/host/{urllib.parse.quote(ip)}?" + urllib.parse.urlencode(params)

    # -- public --------------------------------------------------------------------------
    def lookup(self, ip: str) -> dict | None:
        url = self._url(ip)
        last_error = "unknown error"
        for attempt in range(self.settings.max_retries + 1):
            self._throttle()
            self._last_request = self._clock()
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            try:
                with self._open(req, timeout=self.settings.timeout) as resp:
                    body = resp.read().decode("utf-8")
                return json.loads(body)
            except urllib.error.HTTPError as exc:
                detail = _error_detail(exc)
                if exc.code == 404:
                    log.info("No Shodan data for %s", ip)
                    return None
                if exc.code in (401, 403):
                    raise SourceError(f"Shodan rejected the request (HTTP {exc.code}): {detail}", fatal=True) from exc
                if exc.code == 429 or exc.code >= 500:
                    last_error = f"HTTP {exc.code}: {detail}"
                    delay = self._backoff(attempt, exc.headers.get("Retry-After") if exc.headers else None)
                    log.warning("Shodan %s for %s, retry %d/%d in %.1fs",
                                exc.code, ip, attempt + 1, self.settings.max_retries, delay)
                    self._sleep(delay)
                    continue
                raise SourceError(f"Shodan error for {ip} (HTTP {exc.code}): {detail}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
                last_error = f"network error: {getattr(exc, 'reason', exc)}"
                delay = self._backoff(attempt, None)
                log.warning("Network error for %s, retry %d/%d in %.1fs",
                            ip, attempt + 1, self.settings.max_retries, delay)
                self._sleep(delay)
            except json.JSONDecodeError as exc:
                raise SourceError(f"Invalid JSON from Shodan for {ip}: {exc}") from exc
        raise SourceError(f"Giving up on {ip} after {self.settings.max_retries + 1} attempts ({last_error})")


def _error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        payload = json.loads(exc.read().decode("utf-8"))
        return str(payload.get("error", payload))[:200]
    except Exception:  # noqa: BLE001 - best effort only
        return exc.reason if isinstance(exc.reason, str) else "no detail"
