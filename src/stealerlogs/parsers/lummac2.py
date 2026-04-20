"""Parser for LummaC2 Stealer logs.

Lumma uses dedicated folders for each data class. A typical layout::

    <root>/
        Passwords/
            <Browser>_Passwords.txt
        Cookies/
            <Browser>_Cookies.txt
        Autofills/
            <Browser>_Autofill.txt
        System.txt                (banner: "Lumma Stealer Report")
        System info/
            <Browser>.txt
        Wallets/
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "lummac2"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    for name in ("System.txt", "system.txt", "Summary.txt", "Report.txt"):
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

    pw_root = root / "Passwords"
    if pw_root.is_dir():
        for f in _c.iter_files(pw_root):
            try:
                browser_hint = _c.detect_browser(str(f))
                entry.credentials.extend(
                    _c.parse_credentials_soft_block(
                        _c.read_text(f),
                        source_file=str(f),
                        browser_hint=browser_hint,
                    )
                )
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"passwords:{f}: {exc!r}")

    cookies_root = root / "Cookies"
    if cookies_root.is_dir():
        for f in _c.iter_files(cookies_root):
            try:
                entry.cookies.extend(
                    _c.parse_netscape_cookies(
                        _c.read_text(f),
                        browser_hint=_c.detect_browser(str(f)),
                    )
                )
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"cookies:{f}: {exc!r}")

    af_root = root / "Autofills"
    if af_root.is_dir():
        for f in _c.iter_files(af_root):
            try:
                entry.autofills.extend(_c.parse_autofills_block(_c.read_text(f)))
            except Exception as exc:  # pragma: no cover
                entry.parse_errors.append(f"autofills:{f}: {exc!r}")

    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    return entry
