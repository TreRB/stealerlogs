"""Family detection must identify every bundled synthetic fixture."""
from __future__ import annotations

import pytest

from stealerlogs import SUPPORTED_FAMILIES, detect_family


@pytest.mark.parametrize("family", SUPPORTED_FAMILIES)
def test_detect_family_identifies_synthetic_fixture(fixtures_dir, family):
    fixture = fixtures_dir / family
    assert fixture.is_dir(), f"missing synthetic fixture: {fixture}"
    detected = detect_family(fixture)
    assert detected == family, f"expected {family}, got {detected}"


def test_detect_returns_none_for_empty_folder(tmp_path):
    # An empty folder cannot be identified as any family.
    assert detect_family(tmp_path) is None


def test_detect_returns_none_for_missing_path(tmp_path):
    assert detect_family(tmp_path / "does_not_exist") is None
