"""Command-line interface for ``valtik-stealerlogs``."""
from __future__ import annotations

import csv
import json
import sqlite3
import sys
from pathlib import Path
from typing import Iterable

import click
from rich.console import Console
from rich.table import Table

from . import (
    SUPPORTED_FAMILIES,
    StealerLogEntry,
    detect_family,
    parse,
    parse_batch,
    to_jsonl,
    to_sqlite,
)
from .search import Searcher

console = Console()
err_console = Console(stderr=True)


@click.group(
    help=(
        "valtik-stealerlogs: unified parser for infostealer log dumps. "
        "For legitimate security analysis only."
    ),
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(package_name="valtik-stealerlogs")
def main() -> None:
    """Top-level CLI entry point."""


@main.command("detect")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
def detect_cmd(path: Path) -> None:
    """Identify the stealer family from folder structure."""
    family = detect_family(path)
    if family is None:
        err_console.print(f"[red]could not identify stealer family for {path}[/red]")
        sys.exit(2)
    console.print(family)


@main.command("parse")
@click.argument("path", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--family",
    type=click.Choice(list(SUPPORTED_FAMILIES), case_sensitive=False),
    default=None,
    help="Force a specific family (skip auto-detect).",
)
@click.option(
    "--pretty/--no-pretty",
    default=False,
    help="Pretty-print JSON output.",
)
def parse_cmd(path: Path, family: str | None, pretty: bool) -> None:
    """Parse a single log folder and emit JSON to stdout."""
    entry = parse(path, family=family)
    indent = 2 if pretty else None
    click.echo(json.dumps(entry.to_dict(), ensure_ascii=False, indent=indent))


@main.command("ingest")
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.argument("db", type=click.Path(path_type=Path))
@click.option(
    "--family",
    type=click.Choice(list(SUPPORTED_FAMILIES), case_sensitive=False),
    default=None,
    help="Force a specific family for all entries.",
)
def ingest_cmd(path: Path, db: Path, family: str | None) -> None:
    """Parse every log at PATH and store them into SQLite DB."""
    count = 0
    entries: list[StealerLogEntry] = []
    if path.is_dir() or (path.is_file() and path.suffix.lower() == ".zip"):
        for entry in parse_batch(path, family=family):
            entries.append(entry)
            count += 1
    else:
        err_console.print(f"[red]path must be a directory or .zip: {path}[/red]")
        sys.exit(2)
    if not entries:
        err_console.print(f"[yellow]no parseable logs found under {path}[/yellow]")
    to_sqlite(entries, db)
    console.print(
        f"[green]ingested[/green] {count} log(s) into [bold]{db}[/bold]"
    )


@main.command("search")
@click.argument("db", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--email", help="Find credentials for this email / username.")
@click.option("--domain", help="Find credentials and cookies for a domain.")
@click.option("--victim", "victim_id", help="Look up entries by victim/host id.")
@click.option("--url", help="Find credentials for a specific URL.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(("table", "json", "jsonl")),
    default="table",
)
def search_cmd(
    db: Path,
    email: str | None,
    domain: str | None,
    victim_id: str | None,
    url: str | None,
    fmt: str,
) -> None:
    """Query a previously ingested SQLite DB."""
    if not any((email, domain, victim_id, url)):
        err_console.print(
            "[red]provide at least one of --email / --domain / --victim / --url[/red]"
        )
        sys.exit(2)
    with Searcher(db) as s:
        if victim_id:
            entries = s.by_victim_id(victim_id)
            _emit_entries(entries, fmt)
            return
        hits = []
        if email:
            hits += s.by_email(email)
        if domain:
            hits += s.by_domain(domain)
        if url:
            hits += s.by_url(url)
        _emit_hits(hits, fmt)


@main.command("export")
@click.argument("db", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(("jsonl", "csv")),
    default="jsonl",
    help="Export format.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Output file (default: stdout).",
)
def export_cmd(db: Path, fmt: str, output: Path | None) -> None:
    """Dump every entry in the DB to jsonl or credentials-csv."""
    with Searcher(db) as s:
        log_ids = [
            row["log_id"]
            for row in s._conn.execute("SELECT log_id FROM entries ORDER BY log_id")
        ]
        entries = [s.get(lid) for lid in log_ids]
    if fmt == "jsonl":
        if output is None:
            for e in entries:
                click.echo(json.dumps(e.to_dict(), ensure_ascii=False))
        else:
            to_jsonl(entries, output)
            console.print(f"[green]wrote[/green] {len(entries)} entries to {output}")
        return
    # CSV export focuses on credentials (the #1 use case).
    writer: csv.DictWriter[str] | None = None
    fh = None
    try:
        if output is None:
            fh = sys.stdout
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            fh = open(output, "w", newline="", encoding="utf-8")
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "family",
                "log_id",
                "victim_id",
                "url",
                "username",
                "password",
                "browser",
            ],
        )
        writer.writeheader()
        for e in entries:
            for c in e.credentials:
                writer.writerow(
                    {
                        "family": e.family,
                        "log_id": e.log_id,
                        "victim_id": e.victim_id or "",
                        "url": c.url,
                        "username": c.username,
                        "password": c.password,
                        "browser": c.browser,
                    }
                )
    finally:
        if output is not None and fh is not None:
            fh.close()


@main.command("stats")
@click.argument("db", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def stats_cmd(db: Path) -> None:
    """Print corpus stats: families, counts, freshness."""
    with Searcher(db) as s:
        stats = s.stats()
    table = Table(title=f"stealerlogs corpus: {db}")
    table.add_column("metric", style="cyan")
    table.add_column("value", style="magenta", justify="right")
    table.add_row("entries", str(stats["entries"]))
    table.add_row("credentials", str(stats["credentials"]))
    table.add_row("cookies", str(stats["cookies"]))
    table.add_row("autofills", str(stats["autofills"]))
    table.add_row("wallets", str(stats["wallets"]))
    table.add_row("files", str(stats["files"]))
    table.add_row("telegram_sessions", str(stats["telegram_sessions"]))
    table.add_row("discord_tokens", str(stats["discord_tokens"]))
    table.add_row("earliest_capture", str(stats["earliest_capture"]))
    table.add_row("latest_capture", str(stats["latest_capture"]))
    console.print(table)

    if stats["families"]:
        fam_table = Table(title="families")
        fam_table.add_column("family", style="cyan")
        fam_table.add_column("entries", style="magenta", justify="right")
        for fam, count in sorted(
            stats["families"].items(), key=lambda kv: (-kv[1], kv[0])
        ):
            fam_table.add_row(fam, str(count))
        console.print(fam_table)


def _emit_hits(hits: Iterable, fmt: str) -> None:
    hits = list(hits)
    if fmt == "json":
        click.echo(json.dumps([h.to_dict() for h in hits], ensure_ascii=False, indent=2))
        return
    if fmt == "jsonl":
        for h in hits:
            click.echo(json.dumps(h.to_dict(), ensure_ascii=False))
        return
    if not hits:
        console.print("[yellow]no matches[/yellow]")
        return
    table = Table(title=f"{len(hits)} hit(s)")
    for col in ("family", "victim_id", "url/domain", "username", "password", "browser"):
        table.add_column(col)
    for h in hits:
        table.add_row(
            h.family,
            h.victim_id or "",
            h.url or h.domain or "",
            h.username or "",
            h.password or "",
            h.browser or "",
        )
    console.print(table)


def _emit_entries(entries: Iterable[StealerLogEntry], fmt: str) -> None:
    entries = list(entries)
    if fmt in ("json", "jsonl"):
        if fmt == "json":
            click.echo(
                json.dumps(
                    [e.to_dict() for e in entries], ensure_ascii=False, indent=2
                )
            )
        else:
            for e in entries:
                click.echo(json.dumps(e.to_dict(), ensure_ascii=False))
        return
    if not entries:
        console.print("[yellow]no matches[/yellow]")
        return
    table = Table(title=f"{len(entries)} entry(ies)")
    for col in (
        "log_id",
        "family",
        "victim_id",
        "os",
        "country",
        "credentials",
        "cookies",
    ):
        table.add_column(col)
    for e in entries:
        table.add_row(
            e.log_id,
            e.family,
            e.victim_id or "",
            e.os or "",
            e.country or "",
            str(len(e.credentials)),
            str(len(e.cookies)),
        )
    console.print(table)


if __name__ == "__main__":  # pragma: no cover
    main()
