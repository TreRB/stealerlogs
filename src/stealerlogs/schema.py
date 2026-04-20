"""Unified schema for normalized stealer log entries.

All parsers in this library return instances of :class:`StealerLogEntry`.
The dataclasses here intentionally avoid any third-party dependencies so
they can be serialized cheaply to dict / JSON / SQLite rows.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any


@dataclass
class Credential:
    url: str = ""
    username: str = ""
    password: str = ""
    browser: str = ""
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Cookie:
    domain: str = ""
    name: str = ""
    value: str = ""
    expires: datetime | None = None
    secure: bool = False
    http_only: bool = False
    browser: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.expires is not None:
            d["expires"] = self.expires.isoformat()
        return d


@dataclass
class Autofill:
    name: str = ""
    value: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Wallet:
    wallet_type: str = ""
    file_path: str = ""
    seed_phrase: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class File:
    path: str = ""
    size: int = 0
    kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StealerLogEntry:
    family: str
    log_id: str
    captured_at: datetime | None = None
    victim_id: str | None = None
    os: str | None = None
    country: str | None = None
    ip: str | None = None
    credentials: list[Credential] = field(default_factory=list)
    cookies: list[Cookie] = field(default_factory=list)
    autofills: list[Autofill] = field(default_factory=list)
    wallets: list[Wallet] = field(default_factory=list)
    files: list[File] = field(default_factory=list)
    telegram_sessions: list[str] = field(default_factory=list)
    discord_tokens: list[str] = field(default_factory=list)
    system_info: dict[str, Any] = field(default_factory=dict)
    source_path: str = ""
    parse_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "log_id": self.log_id,
            "captured_at": self.captured_at.isoformat() if self.captured_at else None,
            "victim_id": self.victim_id,
            "os": self.os,
            "country": self.country,
            "ip": self.ip,
            "credentials": [c.to_dict() for c in self.credentials],
            "cookies": [c.to_dict() for c in self.cookies],
            "autofills": [a.to_dict() for a in self.autofills],
            "wallets": [w.to_dict() for w in self.wallets],
            "files": [f.to_dict() for f in self.files],
            "telegram_sessions": list(self.telegram_sessions),
            "discord_tokens": list(self.discord_tokens),
            "system_info": dict(self.system_info),
            "source_path": self.source_path,
            "parse_errors": list(self.parse_errors),
        }
