"""Search queries hit credentials by email / domain / victim / URL."""
from __future__ import annotations

import pytest

from stealerlogs import parse, to_sqlite
from stealerlogs.search import Searcher


@pytest.fixture()
def populated_db(fixtures_dir, tmp_path):
    db = tmp_path / "corpus.db"
    entries = [
        parse(fixtures_dir / "redline"),
        parse(fixtures_dir / "vidar"),
        parse(fixtures_dir / "lummac2"),
        parse(fixtures_dir / "stealc"),
        parse(fixtures_dir / "raccoon"),
        parse(fixtures_dir / "rhadamanthys"),
        parse(fixtures_dir / "acrstealer"),
        parse(fixtures_dir / "metastealer"),
    ]
    to_sqlite(entries, db)
    return db


def test_search_by_email_redline(populated_db):
    with Searcher(populated_db) as s:
        hits = s.by_email("synth-user1@example.test")
    assert hits, "expected a hit for the planted email"
    assert any(h.password == "NotARealPassword123!" for h in hits)
    assert all(h.family == "redline" for h in hits)


def test_search_by_email_across_families(populated_db):
    with Searcher(populated_db) as s:
        # admin@synth.test was planted in multiple families.
        hits = s.by_email("admin@synth.test")
    families_hit = {h.family for h in hits}
    assert {"lummac2", "stealc", "acrstealer", "metastealer"}.issubset(families_hit)


def test_search_by_domain(populated_db):
    with Searcher(populated_db) as s:
        hits = s.by_domain("vidar-target.test")
    assert hits, "expected hits against vidar-target.test"
    # We should get at least one credential plus the planted cookie.
    kinds = {(h.extra or {}).get("kind") for h in hits}
    assert "credential" in kinds
    assert "cookie" in kinds


def test_search_by_victim_id(populated_db):
    with Searcher(populated_db) as s:
        entries = s.by_victim_id("RHAD-SYNTH-01")
    assert len(entries) == 1
    entry = entries[0]
    assert entry.family == "rhadamanthys"
    assert entry.ip == "198.51.100.3"
    assert len(entry.credentials) >= 2


def test_search_by_url(populated_db):
    with Searcher(populated_db) as s:
        hits = s.by_url("https://acr-target.test/login")
    assert hits
    assert all(h.family == "acrstealer" for h in hits)


def test_stats_report_totals(populated_db):
    with Searcher(populated_db) as s:
        stats = s.stats()
    assert stats["entries"] == 8
    assert stats["credentials"] >= 16
    assert stats["cookies"] >= 8
    assert sum(stats["families"].values()) == stats["entries"]
