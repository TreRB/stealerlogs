"""Shared test fixtures.

Every synthetic fixture here uses **fabricated data** (fake hostnames,
fake credentials, fake IPs). No real victim data of any kind is included.
"""
from __future__ import annotations

from pathlib import Path

import pytest


FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "synthetic"


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return FIXTURE_ROOT


@pytest.fixture(scope="session")
def all_fixture_families() -> dict[str, Path]:
    return {
        d.name: d for d in FIXTURE_ROOT.iterdir() if d.is_dir()
    }
