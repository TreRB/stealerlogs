"""Parser for ACRStealer logs.

ACRStealer's layout is Redline-ish with a recognisable banner in
``System.txt`` or ``Readme.txt`` such as ``ACRStealer`` / ``ACR Stealer``.
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "acrstealer"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    for name in ("System.txt", "system.txt", "Readme.txt", "readme.txt"):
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

    for f in _c.find_files_glob(root, "*.txt"):
        low = str(f).lower()
        name = f.name.lower()
        if "password" in name or name == "passwords.txt":
            try:
                text = _c.read_text(f)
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
        elif "cookie" in name:
            try:
                entry.cookies.extend(
                    _c.parse_netscape_cookies(
                        _c.read_text(f),
                        browser_hint=_c.detect_browser(str(f)),
                    )
                )
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"cookies:{f}: {exc!r}")
        elif "autofill" in name:
            try:
                entry.autofills.extend(_c.parse_autofills_block(_c.read_text(f)))
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"autofills:{f}: {exc!r}")

    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    return entry
