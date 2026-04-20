"""Parser for Redline Stealer logs.

Typical layout::

    <root>/
        Browsers/
            <Browser>/
                Passwords.txt
                Cookies/*.txt
                Autofills/*.txt
        System.txt
        UserInformation.txt          (sometimes)
        Wallets/
        FileGrabber/
        DomainDetects.txt           (sometimes)
"""
from __future__ import annotations

from pathlib import Path

from ..schema import StealerLogEntry
from . import _common as _c


FAMILY = "redline"


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    # --- System info ---------------------------------------------------
    system_file = None
    for candidate in ("UserInformation.txt", "System.txt", "system.txt"):
        hit = _c.find_files(root, {candidate})
        if hit:
            system_file = hit[0]
            break
    if system_file is not None:
        try:
            sys_text = _c.read_text(system_file)
            sysinfo = _c.parse_system_info(sys_text)
            entry.system_info = sysinfo
            fields = _c.extract_victim_fields(sysinfo)
            entry.os = fields["os"]
            entry.ip = fields["ip"]
            entry.country = fields["country"]
            entry.victim_id = fields["victim_id"]
            entry.captured_at = _c.parse_datetime(fields["captured_raw"])
        except Exception as exc:  # pragma: no cover - defensive
            entry.parse_errors.append(f"system: {exc!r}")

    # --- Credentials: Browsers/<browser>/Passwords.txt ----------------
    for pw_file in _c.find_files(root, {"Passwords.txt", "passwords.txt", "All Passwords.txt"}):
        try:
            browser_hint = _c.detect_browser(str(pw_file))
            creds = _c.parse_credentials_soft_block(
                _c.read_text(pw_file),
                source_file=str(pw_file),
                browser_hint=browser_hint,
            )
            entry.credentials.extend(creds)
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"passwords:{pw_file}: {exc!r}")

    # --- Cookies -------------------------------------------------------
    for cookie_file in _c.find_files_glob(root, "*.txt"):
        low = str(cookie_file).lower()
        if "cookie" not in low:
            continue
        try:
            browser_hint = _c.detect_browser(str(cookie_file))
            text = _c.read_text(cookie_file)
            cookies = _c.parse_netscape_cookies(text, browser_hint=browser_hint)
            entry.cookies.extend(cookies)
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"cookies:{cookie_file}: {exc!r}")

    # --- Autofills -----------------------------------------------------
    for af_file in _c.find_files_glob(root, "*.txt"):
        low = str(af_file).lower()
        if "autofill" not in low:
            continue
        try:
            entry.autofills.extend(_c.parse_autofills_block(_c.read_text(af_file)))
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"autofills:{af_file}: {exc!r}")

    # --- Wallets / FileGrabber / Telegram / Discord -------------------
    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    return entry
