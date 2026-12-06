from datetime import datetime, timezone
from pathlib import Path

import pytest

from pqc_readiness.classification import load_database
from pqc_readiness.config import Settings
from pqc_readiness.discovery import DirectorySource
from pqc_readiness.pipeline import run_assessment
from pqc_readiness.targets import expand_targets

FIXTURES = Path(__file__).parent / "fixtures" / "shodan"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


@pytest.fixture(scope="session")
def db():
    return load_database()


@pytest.fixture(scope="session")
def result(db):
    settings = Settings()
    settings.scope.allow_private = True
    targets = expand_targets(["198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13",
                              "198.51.100.20"], settings.scope)
    return run_assessment(DirectorySource(FIXTURES), targets, settings, db, now=NOW)


@pytest.fixture(scope="session")
def services(result):
    return {s["service_id"]: s for s in result["services"]}
