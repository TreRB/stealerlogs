"""Parser for StealC logs.

StealC typically emits a flat layout at the top level of the folder::

    <root>/
        passwords.txt
        cookies.txt
        system_info.txt
        autofill.txt
        cards.txt              (sometimes)
        wallets/               (sometimes)
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "stealc"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    for name in ("system_info.txt", "System_info.txt", "System.txt"):
        hits = _c.find_files(root, {name})
        if hits:
            try:
                sys_text = _c.read_text(hits[0])
                sysinfo = _c.parse_system_info(sys_text)
                entry.system_info = sysinfo
                fields = _c.extract_victim_fields(sysinfo)
                entry.os = fields["os"]
                entry.ip = fields["ip"]
                entry.country = fields["country"]
                entry.victim_id = fields["victim_id"]
                entry.captured_at = _c.parse_datetime(fields["captured_raw"])
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"system: {exc!r}")
            break

    for name in ("passwords.txt", "Passwords.txt"):
        for f in _c.find_files(root, {name}):
            try:
                text = _c.read_text(f)
                # StealC uses soft blocks for passwords most of the time.
                creds = _c.parse_credentials_soft_block(
                    text,
                    source_file=str(f),
                    browser_hint=_c.detect_browser(str(f)),
                )
                if not creds:
                    creds = _c.parse_credentials_colon_lines(
                        text,
                        source_file=str(f),
                        browser_hint=_c.detect_browser(str(f)),
                    )
                entry.credentials.extend(creds)
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"passwords:{f}: {exc!r}")

    for name in ("cookies.txt", "Cookies.txt"):
        for f in _c.find_files(root, {name}):
            try:
                entry.cookies.extend(
                    _c.parse_netscape_cookies(
                        _c.read_text(f),
                        browser_hint=_c.detect_browser(str(f)),
                    )
                )
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"cookies:{f}: {exc!r}")

    for name in ("autofill.txt", "autofills.txt", "Autofills.txt"):
        for f in _c.find_files(root, {name}):
            try:
                entry.autofills.extend(_c.parse_autofills_block(_c.read_text(f)))
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"autofills:{f}: {exc!r}")

    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    return entry
