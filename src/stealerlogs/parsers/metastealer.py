"""Parser for MetaStealer logs.

MetaStealer uses a flat top-level layout similar to Redline but without a
``Browsers/`` subtree::

    <root>/
        Passwords.txt
        CC.txt
        Autofills.txt
        System.txt
        Cookies/           (sometimes)
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "metastealer"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    for name in ("System.txt", "system.txt", "Information.txt"):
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

    for name in ("Passwords.txt", "passwords.txt"):
        for f in _c.find_files(root, {name}):
            try:
                entry.credentials.extend(
                    _c.parse_credentials_soft_block(
                        _c.read_text(f),
                        source_file=str(f),
                        browser_hint=_c.detect_browser(str(f)),
                    )
                )
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"passwords:{f}: {exc!r}")

    for f in _c.find_files_glob(root, "*.txt"):
        low = str(f).lower()
        if "cookie" not in low:
            continue
        try:
            entry.cookies.extend(
                _c.parse_netscape_cookies(
                    _c.read_text(f),
                    browser_hint=_c.detect_browser(str(f)),
                )
            )
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"cookies:{f}: {exc!r}")

    for name in ("Autofills.txt", "autofills.txt", "Autofill.txt"):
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
