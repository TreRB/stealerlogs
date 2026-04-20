"""SQLite schema + JSONL serialization for normalized stealer log entries."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator
from urllib.parse import urlparse

from .schema import StealerLogEntry


SCHEMA_SQL: str = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS entries (
    log_id TEXT PRIMARY KEY,
    family TEXT NOT NULL,
    captured_at TEXT,
    victim_id TEXT,
    os TEXT,
    country TEXT,
    ip TEXT,
    source_path TEXT,
    system_info TEXT,
    parse_errors TEXT
);

CREATE INDEX IF NOT EXISTS idx_entries_family ON entries(family);
CREATE INDEX IF NOT EXISTS idx_entries_victim ON entries(victim_id);
CREATE INDEX IF NOT EXISTS idx_entries_country ON entries(country);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    url TEXT,
    domain TEXT,
    username TEXT,
    email TEXT,
    password TEXT,
    browser TEXT,
    source_file TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_credentials_url ON credentials(url);
CREATE INDEX IF NOT EXISTS idx_credentials_email ON credentials(email);
CREATE INDEX IF NOT EXISTS idx_credentials_domain ON credentials(domain);
CREATE INDEX IF NOT EXISTS idx_credentials_log ON credentials(log_id);

CREATE TABLE IF NOT EXISTS cookies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    domain TEXT,
    name TEXT,
    value TEXT,
    expires TEXT,
    secure INTEGER,
    http_only INTEGER,
    browser TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_cookies_domain ON cookies(domain);
CREATE INDEX IF NOT EXISTS idx_cookies_log ON cookies(log_id);

CREATE TABLE IF NOT EXISTS autofills (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    name TEXT,
    value TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_autofills_log ON autofills(log_id);

CREATE TABLE IF NOT EXISTS wallets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    wallet_type TEXT,
    file_path TEXT,
    seed_phrase TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_wallets_log ON wallets(log_id);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    path TEXT,
    size INTEGER,
    kind TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_files_log ON files(log_id);
CREATE INDEX IF NOT EXISTS idx_files_kind ON files(kind);

CREATE TABLE IF NOT EXISTS telegram_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    path TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS discord_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL,
    token TEXT,
    FOREIGN KEY (log_id) REFERENCES entries(log_id) ON DELETE CASCADE
);
"""


def _derive_domain(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = parsed.hostname or ""
    except ValueError:
        return ""
    return host.lower().lstrip(".")


def _email_like(username: str) -> str:
    if username and "@" in username and "." in username.split("@", 1)[1]:
        return username.lower()
    return ""


@contextmanager
def _connect(db_path: str | os.PathLike[str]) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(SCHEMA_SQL)
        yield conn
        conn.commit()
    finally:
        conn.close()


def to_sqlite(
    entries: Iterable[StealerLogEntry],
    db_path: str | os.PathLike[str],
) -> int:
    """Persist ``entries`` to a SQLite database.

    Returns the number of entries written.
    """
    count = 0
    with _connect(db_path) as conn:
        cur = conn.cursor()
        for entry in entries:
            _insert_entry(cur, entry)
            count += 1
    return count


def _insert_entry(cur: sqlite3.Cursor, entry: StealerLogEntry) -> None:
    # Upsert the entry itself.
    cur.execute(
        """
        INSERT OR REPLACE INTO entries
            (log_id, family, captured_at, victim_id, os, country, ip,
             source_path, system_info, parse_errors)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry.log_id,
            entry.family,
            entry.captured_at.isoformat() if entry.captured_at else None,
            entry.victim_id,
            entry.os,
            entry.country,
            entry.ip,
            entry.source_path,
            json.dumps(entry.system_info, ensure_ascii=False),
            json.dumps(entry.parse_errors, ensure_ascii=False),
        ),
    )

    # Clear old children for idempotent re-ingest.
    for table in (
        "credentials",
        "cookies",
        "autofills",
        "wallets",
        "files",
        "telegram_sessions",
        "discord_tokens",
    ):
        cur.execute(f"DELETE FROM {table} WHERE log_id = ?", (entry.log_id,))

    for c in entry.credentials:
        cur.execute(
            """
            INSERT INTO credentials
                (log_id, url, domain, username, email, password, browser, source_file)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.log_id,
                c.url,
                _derive_domain(c.url),
                c.username,
                _email_like(c.username),
                c.password,
                c.browser,
                c.source_file,
            ),
        )

    for ck in entry.cookies:
        cur.execute(
            """
            INSERT INTO cookies
                (log_id, domain, name, value, expires, secure, http_only, browser)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.log_id,
                ck.domain,
                ck.name,
                ck.value,
                ck.expires.isoformat() if ck.expires else None,
                1 if ck.secure else 0,
                1 if ck.http_only else 0,
                ck.browser,
            ),
        )

    for a in entry.autofills:
        cur.execute(
            "INSERT INTO autofills (log_id, name, value) VALUES (?, ?, ?)",
            (entry.log_id, a.name, a.value),
        )

    for w in entry.wallets:
        cur.execute(
            """
            INSERT INTO wallets (log_id, wallet_type, file_path, seed_phrase)
            VALUES (?, ?, ?, ?)
            """,
            (entry.log_id, w.wallet_type, w.file_path, w.seed_phrase),
        )

    for f in entry.files:
        cur.execute(
            "INSERT INTO files (log_id, path, size, kind) VALUES (?, ?, ?, ?)",
            (entry.log_id, f.path, f.size, f.kind),
        )

    for s in entry.telegram_sessions:
        cur.execute(
            "INSERT INTO telegram_sessions (log_id, path) VALUES (?, ?)",
            (entry.log_id, s),
        )

    for t in entry.discord_tokens:
        cur.execute(
            "INSERT INTO discord_tokens (log_id, token) VALUES (?, ?)",
            (entry.log_id, t),
        )


def to_jsonl(
    entries: Iterable[StealerLogEntry],
    path: str | os.PathLike[str],
) -> int:
    """Write each entry as one JSON line. Returns the count written."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8") as fh:
        for entry in entries:
            fh.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
            count += 1
    return count
