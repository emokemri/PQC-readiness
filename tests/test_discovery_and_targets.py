import io
import json
import urllib.error

import pytest

from pqc_readiness.config import ConfigError, ScopeSettings, ShodanSettings, load_settings
from pqc_readiness.discovery import ShodanHostSource, SourceError
from pqc_readiness.targets import TargetError, expand_targets


def test_targets_expand_and_dedupe():
    scope = ScopeSettings(allow_private=True)
    t = expand_targets(["198.51.100.0/30", "198.51.100.1", "2001:db8::1"], scope)
    assert t.ips == ["198.51.100.1", "198.51.100.2", "2001:db8::1"]


def test_targets_limits_and_validation():
    with pytest.raises(TargetError):
        expand_targets(["not-an-ip"], ScopeSettings())
    with pytest.raises(TargetError):
        expand_targets(["8.0.0.0/8"], ScopeSettings())
    with pytest.raises(TargetError):
        expand_targets(["8.8.8.0/24"], ScopeSettings(max_hosts=10))
    t = expand_targets(["10.0.0.1", "8.8.8.8"], ScopeSettings())
    assert t.ips == ["8.8.8.8"] and t.skipped[0][0] == "10.0.0.1"


def test_config_file(tmp_path, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "envkey")
    p = tmp_path / "c.toml"
    p.write_text('organization = "ACME"\n[shodan]\nrequest_delay = 2\n[scope]\nmax_hosts = 5\n')
    s = load_settings(p)
    assert s.organization == "ACME" and s.shodan.request_delay == 2.0 and s.scope.max_hosts == 5
    assert s.shodan.api_key == "envkey"
    p.write_text("[shodan]\nbogus = 1\n")
    with pytest.raises(ConfigError):
        load_settings(p)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _http_error(code, headers=None):
    return urllib.error.HTTPError("https://api.shodan.io/x", code, "err", headers or {},
                                  io.BytesIO(json.dumps({"error": "e"}).encode()))


def make_source(responses, **kw):
    calls, sleeps = [], []

    def opener(req, timeout):
        calls.append(req.full_url)
        r = responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return FakeResponse(json.dumps(r).encode())

    settings = ShodanSettings(api_key="k", request_delay=0, backoff_base=0.01, **kw)
    return ShodanHostSource(settings, opener=opener, sleep=sleeps.append), calls, sleeps


def test_shodan_success_and_404():
    src, calls, _ = make_source([{"ip_str": "8.8.8.8", "data": []}, _http_error(404)])
    assert src.lookup("8.8.8.8")["ip_str"] == "8.8.8.8"
    assert src.lookup("8.8.4.4") is None
    assert "/shodan/host/8.8.8.8?key=k" in calls[0]


def test_shodan_retries_on_429_then_succeeds():
    src, calls, sleeps = make_source([_http_error(429, {"Retry-After": "3"}), _http_error(503), {"data": []}])
    assert src.lookup("8.8.8.8") == {"data": []}
    assert len(calls) == 3 and sleeps[0] == 3.0


def test_shodan_gives_up_and_fatal_auth():
    src, _, _ = make_source([_http_error(500)] * 3, max_retries=2)
    with pytest.raises(SourceError) as exc:
        src.lookup("8.8.8.8")
    assert not exc.value.fatal
    src, _, _ = make_source([_http_error(401)])
    with pytest.raises(SourceError) as exc:
        src.lookup("8.8.8.8")
    assert exc.value.fatal


def test_missing_api_key_is_fatal():
    with pytest.raises(SourceError):
        ShodanHostSource(ShodanSettings(api_key=None))


def test_rate_limit_delay():
    clock = iter([0.0, 0.2, 0.2]).__next__   # set after 1st request, checked + set on 2nd
    sleeps = []
    settings = ShodanSettings(api_key="k", request_delay=1.0)
    src = ShodanHostSource(settings, opener=lambda req, timeout: FakeResponse(b"{}"), sleep=sleeps.append, clock=clock)
    src.lookup("8.8.8.8")
    src.lookup("8.8.4.4")
    assert sleeps and abs(sleeps[0] - 0.8) < 1e-9
