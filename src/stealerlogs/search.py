"""SQLite-backed search API for normalized stealer logs."""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from .schema import (
    Autofill,
    Cookie,
    Credential,
    File as FileRec,
    StealerLogEntry,
    Wallet,
)


def _parse_domain(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        return (parsed.hostname or "").lower().lstrip(".")
    except ValueError:
        return ""


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None


@dataclass
class SearchHit:
    """Lightweight result row for a search query."""

    log_id: str
    family: str
    victim_id: str | None
    url: str | None = None
    domain: str | None = None
    username: str | None = None
    password: str | None = None
    browser: str | None = None
    extra: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "family": self.family,
            "victim_id": self.victim_id,
            "url": self.url,
            "domain": self.domain,
            "username": self.username,
            "password": self.password,
            "browser": self.browser,
            "extra": self.extra or {},
        }


class Searcher:
    """Read-only convenience wrapper around a stealerlogs SQLite database."""

    def __init__(self, db_path: str | os.PathLike[str]) -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "Searcher":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # direct field searches

    def by_email(self, email: str) -> list[SearchHit]:
        needle = email.lower().strip()
        cur = self._conn.execute(
            """
            SELECT c.url, c.domain, c.username, c.password, c.browser,
                   e.log_id, e.family, e.victim_id
            FROM credentials c
            JOIN entries e ON e.log_id = c.log_id
            WHERE LOWER(c.email) = ? OR LOWER(c.username) = ?
            """,
            (needle, needle),
        )
        return [
            SearchHit(
                log_id=r["log_id"],
                family=r["family"],
                victim_id=r["victim_id"],
                url=r["url"],
                domain=r["domain"],
                username=r["username"],
                password=r["password"],
                browser=r["browser"],
            )
            for r in cur.fetchall()
        ]

    def by_domain(self, domain: str) -> list[SearchHit]:
        needle = domain.lower().strip().lstrip(".")
        cur = self._conn.execute(
            """
            SELECT c.url, c.domain, c.username, c.password, c.browser,
                   e.log_id, e.family, e.victim_id, 'credential' AS kind
            FROM credentials c
            JOIN entries e ON e.log_id = c.log_id
            WHERE c.domain = ? OR c.domain LIKE ?
            UNION ALL
            SELECT ck.domain AS url, ck.domain, ck.name AS username,
                   ck.value AS password, ck.browser,
                   e.log_id, e.family, e.victim_id, 'cookie' AS kind
            FROM cookies ck
            JOIN entries e ON e.log_id = ck.log_id
            WHERE ck.domain = ? OR ck.domain LIKE ?
            """,
            (needle, f"%.{needle}", needle, f"%.{needle}"),
        )
        return [
            SearchHit(
                log_id=r["log_id"],
                family=r["family"],
                victim_id=r["victim_id"],
                url=r["url"],
                domain=r["domain"],
                username=r["username"],
                password=r["password"],
                browser=r["browser"],
                extra={"kind": r["kind"]},
            )
            for r in cur.fetchall()
        ]

    def by_victim_id(self, victim_id: str) -> list[StealerLogEntry]:
        cur = self._conn.execute(
            "SELECT log_id FROM entries WHERE LOWER(victim_id) = LOWER(?)",
            (victim_id,),
        )
        return [self.get(r["log_id"]) for r in cur.fetchall()]

    def by_url(self, url: str) -> list[SearchHit]:
        domain = _parse_domain(url)
        cur = self._conn.execute(
            """
            SELECT c.url, c.domain, c.username, c.password, c.browser,
                   e.log_id, e.family, e.victim_id
            FROM credentials c
            JOIN entries e ON e.log_id = c.log_id
            WHERE c.url = ? OR c.domain = ?
            """,
            (url, domain),
        )
        return [
            SearchHit(
                log_id=r["log_id"],
                family=r["family"],
                victim_id=r["victim_id"],
                url=r["url"],
                domain=r["domain"],
                username=r["username"],
                password=r["password"],
                browser=r["browser"],
            )
            for r in cur.fetchall()
        ]

    # ------------------------------------------------------------------
    # full entry retrieval

    def get(self, log_id: str) -> StealerLogEntry:
        row = self._conn.execute(
            "SELECT * FROM entries WHERE log_id = ?", (log_id,)
        ).fetchone()
        if row is None:
            raise KeyError(log_id)

        entry = StealerLogEntry(
            family=row["family"],
            log_id=row["log_id"],
            captured_at=_parse_dt(row["captured_at"]),
            victim_id=row["victim_id"],
            os=row["os"],
            country=row["country"],
            ip=row["ip"],
            source_path=row["source_path"] or "",
            system_info=json.loads(row["system_info"] or "{}"),
            parse_errors=json.loads(row["parse_errors"] or "[]"),
        )

        for r in self._conn.execute(
            "SELECT * FROM credentials WHERE log_id = ?", (log_id,)
        ):
            entry.credentials.append(
                Credential(
                    url=r["url"] or "",
                    username=r["username"] or "",
                    password=r["password"] or "",
                    browser=r["browser"] or "",
                    source_file=r["source_file"] or "",
                )
            )
        for r in self._conn.execute(
            "SELECT * FROM cookies WHERE log_id = ?", (log_id,)
        ):
            entry.cookies.append(
                Cookie(
                    domain=r["domain"] or "",
                    name=r["name"] or "",
                    value=r["value"] or "",
                    expires=_parse_dt(r["expires"]),
                    secure=bool(r["secure"]),
                    http_only=bool(r["http_only"]),
                    browser=r["browser"] or "",
                )
            )
        for r in self._conn.execute(
            "SELECT * FROM autofills WHERE log_id = ?", (log_id,)
        ):
            entry.autofills.append(
                Autofill(name=r["name"] or "", value=r["value"] or "")
            )
        for r in self._conn.execute(
            "SELECT * FROM wallets WHERE log_id = ?", (log_id,)
        ):
            entry.wallets.append(
                Wallet(
                    wallet_type=r["wallet_type"] or "",
                    file_path=r["file_path"] or "",
                    seed_phrase=r["seed_phrase"],
                )
            )
        for r in self._conn.execute(
            "SELECT * FROM files WHERE log_id = ?", (log_id,)
        ):
            entry.files.append(
                FileRec(
                    path=r["path"] or "",
                    size=int(r["size"] or 0),
                    kind=r["kind"] or "",
                )
            )
        for r in self._conn.execute(
            "SELECT path FROM telegram_sessions WHERE log_id = ?", (log_id,)
        ):
            entry.telegram_sessions.append(r["path"])
        for r in self._conn.execute(
            "SELECT token FROM discord_tokens WHERE log_id = ?", (log_id,)
        ):
            entry.discord_tokens.append(r["token"])
        return entry

    # ------------------------------------------------------------------
    # corpus stats

    def stats(self) -> dict[str, Any]:
        def _scalar(sql: str, params: tuple[Any, ...] = ()) -> int:
            row = self._conn.execute(sql, params).fetchone()
            return int(row[0]) if row and row[0] is not None else 0

        families: dict[str, int] = {}
        for row in self._conn.execute(
            "SELECT family, COUNT(*) AS n FROM entries GROUP BY family"
        ):
            families[row["family"]] = int(row["n"])
        earliest = self._conn.execute(
            "SELECT MIN(captured_at) FROM entries WHERE captured_at IS NOT NULL"
        ).fetchone()
        latest = self._conn.execute(
            "SELECT MAX(captured_at) FROM entries WHERE captured_at IS NOT NULL"
        ).fetchone()
        return {
            "entries": _scalar("SELECT COUNT(*) FROM entries"),
            "credentials": _scalar("SELECT COUNT(*) FROM credentials"),
            "cookies": _scalar("SELECT COUNT(*) FROM cookies"),
            "autofills": _scalar("SELECT COUNT(*) FROM autofills"),
            "wallets": _scalar("SELECT COUNT(*) FROM wallets"),
            "files": _scalar("SELECT COUNT(*) FROM files"),
            "telegram_sessions": _scalar("SELECT COUNT(*) FROM telegram_sessions"),
            "discord_tokens": _scalar("SELECT COUNT(*) FROM discord_tokens"),
            "families": families,
            "earliest_capture": earliest[0] if earliest else None,
            "latest_capture": latest[0] if latest else None,
        }
