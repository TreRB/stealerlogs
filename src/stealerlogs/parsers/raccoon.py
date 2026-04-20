"""Parser for Raccoon Stealer logs (older family).

Raccoon dumps are flatter and older:

    <root>/
        pws.txt                   # "url:user:pass" or "--- Chrome ---" blocks
        cookies/*.txt             # sometimes one per browser
        machineinfo.txt
        info.txt

Cookie files often use ``--- BrowserCookies ---`` delimiters.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..schema import Cookie, StealerLogEntry
from . import _common as _c


FAMILY = "raccoon"

_BROWSER_HEADER_RE = re.compile(r"^---\s*([A-Za-z0-9 _-]+?)\s*(?:Cookies|Passwords)?\s*---\s*$", re.IGNORECASE)


def _split_by_browser_header(text: str) -> list[tuple[str, str]]:
    """Return ``[(browser, subtext), ...]`` from a Raccoon-style block file."""
    current = ""
    buf: list[str] = []
    chunks: list[tuple[str, str]] = []
    for line in text.splitlines():
        m = _BROWSER_HEADER_RE.match(line.strip())
        if m:
            if buf:
                chunks.append((current, "\n".join(buf)))
                buf = []
            current = m.group(1).strip()
            continue
        buf.append(line)
    if buf:
        chunks.append((current, "\n".join(buf)))
    return chunks


def parse(root: str | Path) -> StealerLogEntry:
    root = Path(root)
    entry = StealerLogEntry(
        family=FAMILY,
        log_id=_c.stable_log_id(root),
        source_path=str(root),
    )

    for name in ("machineinfo.txt", "info.txt", "MachineInfo.txt", "system.txt"):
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
                entry.parse_errors.append(f"machineinfo: {exc!r}")
            break

    pws_hits = _c.find_files(root, {"pws.txt", "passwords.txt"})
    for pw in pws_hits:
        try:
            text = _c.read_text(pw)
            chunks = _split_by_browser_header(text)
            if len(chunks) > 1:
                for browser, sub in chunks:
                    entry.credentials.extend(
                        _c.parse_credentials_soft_block(
                            sub,
                            source_file=str(pw),
                            browser_hint=browser,
                        )
                    )
            else:
                # Try soft blocks first, then colon lines.
                creds = _c.parse_credentials_soft_block(
                    text, source_file=str(pw), browser_hint=""
                )
                if not creds:
                    creds = _c.parse_credentials_colon_lines(
                        text, source_file=str(pw), browser_hint=""
                    )
                entry.credentials.extend(creds)
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"passwords:{pw}: {exc!r}")

    for f in _c.find_files_glob(root, "*.txt"):
        low = str(f).lower()
        if "cookie" not in low:
            continue
        try:
            text = _c.read_text(f)
            chunks = _split_by_browser_header(text)
            if len(chunks) > 1:
                for browser, sub in chunks:
                    entry.cookies.extend(
                        _c.parse_netscape_cookies(sub, browser_hint=browser)
                    )
            else:
                entry.cookies.extend(
                    _c.parse_netscape_cookies(
                        text,
                        browser_hint=_c.detect_browser(str(f)),
                    )
                )
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"cookies:{f}: {exc!r}")

    for f in _c.find_files_glob(root, "*.txt"):
        low = str(f).lower()
        if "autofill" not in low:
            continue
        try:
            entry.autofills.extend(_c.parse_autofills_block(_c.read_text(f)))
        except Exception as exc:  # pragma: no cover
            entry.parse_errors.append(f"autofills:{f}: {exc!r}")

    entry.wallets = _c.scan_wallets(root)
    entry.files = _c.scan_file_grabber(root)
    entry.telegram_sessions = _c.scan_telegram(root)
    entry.discord_tokens = _c.scan_discord_tokens(root)
    # Deduplicate cookies appearing in multiple files.
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Cookie] = []
    for c in entry.cookies:
        key = (c.domain, c.name, c.value, c.browser)
        if key in seen:
            continue
        seen.add(key)
        unique.append(c)
    entry.cookies = unique
    return entry
