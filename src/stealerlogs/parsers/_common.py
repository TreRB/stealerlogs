"""Shared helpers used by all family parsers.

The infostealer ecosystem is famously sloppy: files are emitted in various
encodings (UTF-8 with BOM, UTF-16-LE, latin-1 fallback), line endings vary,
some fields are missing, and entries are separated by arbitrary runs of
dashes/equals signs. The helpers below are deliberately forgiving.
"""
from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from ..schema import Autofill, Cookie, Credential, File as FileRec, Wallet


# ---------------------------------------------------------------------------
# low-level IO helpers


def stable_log_id(path: str | os.PathLike[str]) -> str:
    """Stable hash of the source folder path."""
    return hashlib.sha256(str(Path(path).resolve()).encode()).hexdigest()[:16]


def read_text(path: Path | str, max_bytes: int = 20 * 1024 * 1024) -> str:
    """Read a text file with aggressive encoding fallback.

    Returns an empty string on any error.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes)
    except OSError:
        return ""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16", errors="ignore")
        except Exception:
            pass
    for enc in ("utf-8-sig", "utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(enc, errors="ignore")
        except Exception:
            continue
    return data.decode("utf-8", errors="ignore")


def iter_files(root: Path) -> Iterator[Path]:
    try:
        for current, _dirs, files in os.walk(root):
            for f in files:
                yield Path(current) / f
    except OSError:
        return


def find_files(root: Path, basenames: set[str] | frozenset[str]) -> list[Path]:
    lowered = {b.lower() for b in basenames}
    hits: list[Path] = []
    for p in iter_files(root):
        if p.name.lower() in lowered:
            hits.append(p)
    return hits


def find_files_glob(root: Path, pattern: str) -> list[Path]:
    try:
        return list(root.rglob(pattern))
    except OSError:
        return []


# ---------------------------------------------------------------------------
# browser / path helpers


_BROWSER_KEYS = {
    "chrome": "chrome",
    "google chrome": "chrome",
    "chromium": "chromium",
    "edge": "edge",
    "microsoft edge": "edge",
    "msedge": "edge",
    "firefox": "firefox",
    "mozilla firefox": "firefox",
    "opera": "opera",
    "operagx": "opera_gx",
    "opera gx": "opera_gx",
    "brave": "brave",
    "brave-browser": "brave",
    "yandex": "yandex",
    "vivaldi": "vivaldi",
}


def detect_browser(hint: str) -> str:
    """Return a normalized browser name from a folder path or file hint."""
    if not hint:
        return ""
    h = hint.lower()
    for key, value in _BROWSER_KEYS.items():
        if key in h:
            return value
    return ""


# ---------------------------------------------------------------------------
# parsers for the ubiquitous "soft" block format

# A block is a handful of Key: Value lines separated from the next block by a
# divider or a blank line. All stealers use a minor variation of this.

_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9 _\-]{1,40})\s*[:=]\s*(.*?)\s*$")
_DIVIDER_RE = re.compile(r"^\s*[-=_]{3,}\s*$")


def iter_blocks(text: str) -> Iterator[dict[str, str]]:
    block: dict[str, str] = {}
    for raw in text.splitlines():
        if not raw.strip() or _DIVIDER_RE.match(raw):
            if block:
                yield block
                block = {}
            continue
        m = _KV_RE.match(raw)
        if not m:
            # Track free text under a reserved key so parsers can opt in.
            if "_freetext" in block:
                block["_freetext"] += "\n" + raw.strip()
            else:
                block["_freetext"] = raw.strip()
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        # Some stealers emit duplicate keys inside one block (e.g. two URLs).
        # In that case, treat it as a boundary if a known credential key
        # reappears.
        if key in ("url", "host", "hostname") and key in block:
            yield block
            block = {key: val}
            continue
        block[key] = val
    if block:
        yield block


# ---------------------------------------------------------------------------
# credential extraction from blocks


_URL_KEYS = ("url", "host", "hostname", "website", "soft", "website:")
_USER_KEYS = ("username", "login", "user", "email", "usr", "user name")
_PASS_KEYS = ("password", "pass", "pwd", "passwd")


def credential_from_block(
    block: dict[str, str],
    *,
    browser_hint: str = "",
    source_file: str = "",
) -> Credential | None:
    url = ""
    user = ""
    pw = ""
    browser = browser_hint or block.get("browser", "") or block.get("application", "")
    for k in _URL_KEYS:
        if k in block and block[k]:
            url = block[k]
            break
    for k in _USER_KEYS:
        if k in block and block[k]:
            user = block[k]
            break
    for k in _PASS_KEYS:
        if k in block and block[k]:
            pw = block[k]
            break
    if not url and not user and not pw:
        return None
    return Credential(
        url=url,
        username=user,
        password=pw,
        browser=detect_browser(browser) or browser.lower(),
        source_file=source_file,
    )


# ---------------------------------------------------------------------------
# cookie parsing (Netscape / tab-separated style)


def parse_netscape_cookies(text: str, *, browser_hint: str = "") -> list[Cookie]:
    """Parse Netscape-format cookie files (tab-separated).

    Columns: domain, httpOnly?, path, secure, expires, name, value.
    Many stealers emit a slight variation of this layout.
    """
    cookies: list[Cookie] = []
    for raw in text.splitlines():
        if not raw or raw.startswith("#"):
            continue
        parts = raw.split("\t")
        if len(parts) < 6:
            continue
        try:
            if len(parts) >= 7:
                domain, flag1, _path, secure, expires, name, value = parts[:7]
                http_only_hint = flag1
            else:
                domain, _path, secure, expires, name, value = parts[:6]
                http_only_hint = "FALSE"
            expires_dt: datetime | None = None
            try:
                expires_int = int(expires)
                if expires_int > 0:
                    expires_dt = datetime.fromtimestamp(expires_int, tz=timezone.utc)
            except (TypeError, ValueError):
                expires_dt = None
            http_only = (
                http_only_hint.strip().upper() == "TRUE"
                or domain.startswith("#HttpOnly")
            )
            domain_clean = domain.lstrip("#HttpOnly_").lstrip(".")
            cookies.append(
                Cookie(
                    domain=domain_clean,
                    name=name,
                    value=value,
                    expires=expires_dt,
                    secure=secure.strip().upper() == "TRUE",
                    http_only=http_only,
                    browser=detect_browser(browser_hint) or browser_hint.lower(),
                )
            )
        except Exception:
            continue
    return cookies


# ---------------------------------------------------------------------------
# autofill parsing


def parse_autofills_block(text: str) -> list[Autofill]:
    items: list[Autofill] = []
    for block in iter_blocks(text):
        name = (
            block.get("name")
            or block.get("field")
            or block.get("key")
            or block.get("label")
            or ""
        )
        value = block.get("value") or block.get("val") or block.get("content") or ""
        if name or value:
            items.append(Autofill(name=name, value=value))
    # Also support two-column "Name\tValue" layout.
    if not items:
        for raw in text.splitlines():
            if "\t" in raw:
                parts = raw.split("\t", 1)
                if len(parts) == 2 and parts[0] and parts[1]:
                    items.append(Autofill(name=parts[0].strip(), value=parts[1].strip()))
    return items


# ---------------------------------------------------------------------------
# wallet / file grabber helpers


_WALLET_MARKERS = {
    "metamask": "Metamask",
    "exodus": "Exodus",
    "atomic": "Atomic",
    "electrum": "Electrum",
    "coinomi": "Coinomi",
    "guarda": "Guarda",
    "jaxx": "Jaxx",
    "binance": "Binance",
    "wasabi": "Wasabi",
    "trustwallet": "TrustWallet",
    "trust wallet": "TrustWallet",
    "ledger": "Ledger",
    "trezor": "Trezor",
    "bitcoin": "Bitcoin",
    "ethereum": "Ethereum",
}


def detect_wallet_type(path: str) -> str | None:
    low = path.lower()
    for marker, name in _WALLET_MARKERS.items():
        if marker in low:
            return name
    return None


def scan_wallets(root: Path) -> list[Wallet]:
    wallets: list[Wallet] = []
    wallets_roots = [p for p in root.rglob("Wallets") if p.is_dir()]
    wallets_roots += [p for p in root.rglob("wallets") if p.is_dir()]
    for wroot in wallets_roots:
        for f in iter_files(wroot):
            wt = detect_wallet_type(str(f)) or f.parent.name
            wallets.append(Wallet(wallet_type=wt, file_path=str(f)))
    # Also pick up loose well-known wallet directories anywhere.
    for marker in ("metamask", "exodus", "atomic"):
        for match in root.rglob(marker):
            if not match.is_dir():
                continue
            for f in iter_files(match):
                wallets.append(
                    Wallet(wallet_type=_WALLET_MARKERS[marker], file_path=str(f))
                )
    # Deduplicate by file_path.
    seen: set[str] = set()
    dedup: list[Wallet] = []
    for w in wallets:
        if w.file_path in seen:
            continue
        seen.add(w.file_path)
        dedup.append(w)
    return dedup


_SSH_RE = re.compile(r"(?:id_rsa|id_ed25519|id_ecdsa|\.ppk)$", re.IGNORECASE)
_PASSWORD_DOC_RE = re.compile(r"(?i)(password|pwd|passw|secret)s?\.(txt|doc|docx|xls|xlsx|pdf)$")


def classify_file_kind(path: Path) -> str:
    name = path.name
    if _SSH_RE.search(name):
        return "ssh_key"
    if _PASSWORD_DOC_RE.search(name):
        return "password_doc"
    if name.lower().endswith((".kdbx", ".kdb")):
        return "keepass_db"
    if name.lower() in ("wallet.dat", "keystore.json"):
        return "wallet"
    if name.lower().endswith((".session",)):
        return "telegram_session"
    return "file"


def scan_file_grabber(root: Path) -> list[FileRec]:
    files: list[FileRec] = []
    candidates: list[Path] = []
    for sub in ("FileGrabber", "Files", "Grabber", "ImportantAutofills"):
        candidates += list(root.rglob(sub))
    for cand in candidates:
        if not cand.is_dir():
            continue
        for f in iter_files(cand):
            try:
                size = f.stat().st_size
            except OSError:
                size = 0
            files.append(
                FileRec(
                    path=str(f),
                    size=size,
                    kind=classify_file_kind(f),
                )
            )
    return files


# ---------------------------------------------------------------------------
# telegram / discord helpers


def scan_telegram(root: Path) -> list[str]:
    sessions: list[str] = []
    for name in ("Telegram", "telegram", "TDATA", "tdata"):
        for d in root.rglob(name):
            if d.is_dir():
                sessions.append(str(d))
    for f in iter_files(root):
        if f.suffix.lower() == ".session":
            sessions.append(str(f))
    # Deduplicate preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for s in sessions:
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
    return out


_DISCORD_TOKEN_RE = re.compile(
    r"[A-Za-z0-9_\-]{24}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}"
)


def scan_discord_tokens(root: Path) -> list[str]:
    tokens: list[str] = []
    # Look for files that look discord-ish.
    for f in iter_files(root):
        low = f.name.lower()
        if "discord" in low or "tokens" in low:
            text = read_text(f, max_bytes=512 * 1024)
            for m in _DISCORD_TOKEN_RE.finditer(text):
                tokens.append(m.group(0))
    # Deduplicate.
    return sorted(set(tokens))


# ---------------------------------------------------------------------------
# system_info parsing


_SYSINFO_KEYS_OS = ("os", "operating system", "windows", "os version")
_SYSINFO_KEYS_IP = ("ip", "ip address", "ipv4")
_SYSINFO_KEYS_COUNTRY = ("country",)
_SYSINFO_KEYS_HOST = ("hwid", "machineid", "machine id", "machine name",
                       "computer name", "computername", "pc name", "hostname",
                       "host", "username", "user", "user name")
_SYSINFO_KEYS_DATE = ("log date", "build date", "date", "captured", "install date")


def _match(keys: tuple[str, ...], block: dict[str, str]) -> str | None:
    for k in keys:
        if k in block and block[k]:
            return block[k]
    return None


def parse_system_info(text: str) -> dict[str, str]:
    """Flatten a system info file into a dict."""
    flat: dict[str, str] = {}
    for block in iter_blocks(text):
        for k, v in block.items():
            if k.startswith("_"):
                continue
            # Preserve first occurrence.
            flat.setdefault(k, v)
    return flat


def extract_victim_fields(sysinfo: dict[str, str]) -> dict[str, str | None]:
    return {
        "os": _match(_SYSINFO_KEYS_OS, sysinfo),
        "ip": _match(_SYSINFO_KEYS_IP, sysinfo),
        "country": _match(_SYSINFO_KEYS_COUNTRY, sysinfo),
        "victim_id": _match(_SYSINFO_KEYS_HOST, sysinfo),
        "captured_raw": _match(_SYSINFO_KEYS_DATE, sysinfo),
    }


_DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d.%m.%Y %H:%M:%S",
    "%Y-%m-%d %H:%M",
)


def parse_datetime(raw: str | None) -> datetime | None:
    if not raw:
        return None
    raw = raw.strip()
    if not raw:
        return None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # ISO-8601 fallback.
    try:
        return datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# credentials parsing from the two dominant layouts


def parse_credentials_soft_block(text: str, *, source_file: str, browser_hint: str = "") -> list[Credential]:
    creds: list[Credential] = []
    for block in iter_blocks(text):
        c = credential_from_block(block, browser_hint=browser_hint, source_file=source_file)
        if c is not None:
            creds.append(c)
    return creds


def parse_credentials_colon_lines(text: str, *, source_file: str, browser_hint: str = "") -> list[Credential]:
    """Parse the ``url:user:pass`` one-per-line layout (raccoon, sometimes StealC)."""
    creds: list[Credential] = []
    for raw in text.splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        if raw.count(":") < 2:
            continue
        # Strip scheme before we split.
        scheme = ""
        rest = raw
        m = re.match(r"^(https?://)", raw)
        if m:
            scheme = m.group(1)
            rest = raw[len(scheme):]
        parts = rest.split(":", 2)
        if len(parts) != 3:
            continue
        host, user, pw = parts
        url = scheme + host if scheme else host
        creds.append(
            Credential(
                url=url,
                username=user,
                password=pw,
                browser=detect_browser(browser_hint) or browser_hint.lower(),
                source_file=source_file,
            )
        )
    return creds
