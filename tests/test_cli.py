"""End-to-end CLI smoke tests via Click's test runner."""
from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from stealerlogs.cli import main


@pytest.fixture()
def runner() -> CliRunner:
    # Click 8.2 dropped the mix_stderr kwarg; use the default constructor.
    return CliRunner()


def test_cli_help(runner):
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0, result.output
    assert "valtik-stealerlogs" in result.output
    for cmd in ("detect", "parse", "ingest", "search", "export", "stats"):
        assert cmd in result.output


def test_cli_detect(runner, fixtures_dir):
    result = runner.invoke(main, ["detect", str(fixtures_dir / "redline")])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == "redline"


def test_cli_parse_emits_json(runner, fixtures_dir):
    result = runner.invoke(
        main, ["parse", str(fixtures_dir / "vidar"), "--family", "vidar"]
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["family"] == "vidar"
    assert payload["ip"] == "203.0.113.45"
    assert any(c["password"] == "FakeVidarPass99!" for c in payload["credentials"])


def test_cli_ingest_and_stats(runner, fixtures_dir, tmp_path):
    db = tmp_path / "out.db"
    result = runner.invoke(
        main, ["ingest", str(fixtures_dir / "redline"), str(db)]
    )
    assert result.exit_code == 0, result.output
    assert db.exists()

    # Stats must report a positive entry count.
    result = runner.invoke(main, ["stats", str(db)])
    assert result.exit_code == 0, result.output
    assert "entries" in result.output
    assert "redline" in result.output


def test_cli_ingest_whole_tree(runner, fixtures_dir, tmp_path):
    db = tmp_path / "big.db"
    result = runner.invoke(main, ["ingest", str(fixtures_dir), str(db)])
    assert result.exit_code == 0, result.output
    result = runner.invoke(main, ["stats", str(db)])
    assert result.exit_code == 0, result.output
    # Every family should be counted.
    for fam in (
        "redline",
        "vidar",
        "lummac2",
        "stealc",
        "raccoon",
        "acrstealer",
        "rhadamanthys",
        "metastealer",
    ):
        assert fam in result.output


def test_cli_search_by_email(runner, fixtures_dir, tmp_path):
    db = tmp_path / "search.db"
    runner.invoke(main, ["ingest", str(fixtures_dir), str(db)])
    result = runner.invoke(
        main,
        ["search", str(db), "--email", "synth-user1@example.test", "--format", "json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload, "expected at least one hit"
    assert any(h["password"] == "NotARealPassword123!" for h in payload)


def test_cli_export_csv(runner, fixtures_dir, tmp_path):
    db = tmp_path / "exp.db"
    runner.invoke(main, ["ingest", str(fixtures_dir), str(db)])
    out = tmp_path / "creds.csv"
    result = runner.invoke(
        main, ["export", str(db), "--format", "csv", "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    text = out.read_text(encoding="utf-8")
    assert "family,log_id,victim_id,url,username,password,browser" in text
    assert "synth-user1@example.test" in text


def test_cli_export_jsonl_stdout(runner, fixtures_dir, tmp_path):
    db = tmp_path / "exp.db"
    runner.invoke(main, ["ingest", str(fixtures_dir / "redline"), str(db)])
    result = runner.invoke(main, ["export", str(db), "--format", "jsonl"])
    assert result.exit_code == 0, result.output
    for line in result.output.strip().splitlines():
        payload = json.loads(line)
        assert payload["family"] == "redline"
