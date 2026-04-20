"""Round-trip entries through SQLite and JSONL."""
from __future__ import annotations

import json
import sqlite3

import pytest

from stealerlogs import SUPPORTED_FAMILIES, parse, to_jsonl, to_sqlite
from stealerlogs.search import Searcher


def test_sqlite_roundtrip_all_families(fixtures_dir, tmp_path):
    db = tmp_path / "corpus.db"
    entries = [parse(fixtures_dir / fam) for fam in SUPPORTED_FAMILIES]
    written = to_sqlite(entries, db)
    assert written == len(entries)
    assert db.exists() and db.stat().st_size > 0

    with Searcher(db) as s:
        stats = s.stats()
    assert stats["entries"] == len(entries)
    assert stats["credentials"] >= sum(1 for _ in entries) * 2
    assert set(stats["families"]) == set(SUPPORTED_FAMILIES)


def test_sqlite_reingest_is_idempotent(fixtures_dir, tmp_path):
    db = tmp_path / "corpus.db"
    entries = [parse(fixtures_dir / "redline")]
    to_sqlite(entries, db)
    first = Searcher(db).stats()["credentials"]
    to_sqlite(entries, db)  # re-ingest should not duplicate
    second = Searcher(db).stats()["credentials"]
    assert first == second, "re-ingesting the same log must not duplicate rows"


def test_sqlite_credentials_are_indexed(fixtures_dir, tmp_path):
    db = tmp_path / "corpus.db"
    to_sqlite([parse(fixtures_dir / "redline")], db)
    with sqlite3.connect(db) as conn:
        idx = {
            row[1]
            for row in conn.execute("SELECT * FROM sqlite_master WHERE type='index'")
        }
    # Fast-path indexes referenced in the README.
    for name in ("idx_credentials_url", "idx_credentials_email", "idx_credentials_domain"):
        assert name in idx, f"missing index: {name}"


def test_jsonl_roundtrip(fixtures_dir, tmp_path):
    path = tmp_path / "logs.jsonl"
    entries = [parse(fixtures_dir / fam) for fam in SUPPORTED_FAMILIES]
    count = to_jsonl(entries, path)
    assert count == len(entries)

    with open(path, encoding="utf-8") as fh:
        lines = [json.loads(line) for line in fh if line.strip()]
    assert len(lines) == len(entries)
    assert {line["family"] for line in lines} == set(SUPPORTED_FAMILIES)
    # Each record must round-trip through the documented schema.
    for record in lines:
        for key in ("family", "log_id", "credentials", "cookies", "system_info"):
            assert key in record
