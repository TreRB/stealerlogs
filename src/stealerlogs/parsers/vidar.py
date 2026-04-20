"""Parser for Vidar Stealer logs.

Vidar output closely resembles Redline but uses lower-cased filenames:
``information.txt`` (not System.txt), ``passwords.txt`` (lowercase), and
usually a ``CC.txt`` for cards.
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "vidar"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    info_hits = _c.find_files(root, {"information.txt", "Information.txt"})
    if info_hits:
        try:
            sys_text = _c.read_text(info_hits[0])
            sysinfo = _c.parse_system_info(sys_text)
            entry.system_info = sysinfo
            fields = _c.extract_victim_fields(sysinfo)
            entry.os = fields["os"]
            entry.ip = fields["ip"]
            entry.country = fields["country"]
            entry.victim_id = fields["victim_id"]
            entry.captured_at = _c.parse_datetime(fields["captured_raw"])
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"information: {exc!r}")

    for pw in _c.find_files(root, {"passwords.txt", "Passwords.txt"}):
        try:
            browser_hint = _c.detect_browser(str(pw))
            creds = _c.parse_credentials_soft_block(
                _c.read_text(pw),
                source_file=str(pw),
                browser_hint=browser_hint,
            )
            entry.credentials.extend(creds)
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"passwords:{pw}: {exc!r}")

    for cf in _c.find_files_glob(root, "*.txt"):
        low = str(cf).lower()
        if "cookie" not in low:
            continue
        try:
            entry.cookies.extend(
                _c.parse_netscape_cookies(
                    _c.read_text(cf),
                    browser_hint=_c.detect_browser(str(cf)),
                )
            )
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"cookies:{cf}: {exc!r}")

    for af in _c.find_files_glob(root, "*.txt"):
        low = str(af).lower()
        if "autofill" not in low:
            continue
        try:
            entry.autofills.extend(_c.parse_autofills_block(_c.read_text(af)))
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"autofills:{af}: {exc!r}")

    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    return entry
