"""valtik-stealerlogs: unified parser for infostealer log dumps.

Public API:

    >>> from stealerlogs import parse, detect_family, to_sqlite, to_jsonl
    >>> entry = parse("/path/to/folder")          # auto-detect family
    >>> entry = parse("/path/to/folder", family="redline")
    >>> for e in parse_batch("/path/to/archive.zip"):
    ...     ...
"""
from __future__ import annotations

import logging
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Iterator

from .detect import detect_family
from .parsers import SUPPORTED_FAMILIES, get_parser
from .schema import (
    Autofill,
    Cookie,
    Credential,
    File,
    StealerLogEntry,
    Wallet,
)
from .storage import to_jsonl, to_sqlite

__all__ = [
    "Autofill",
    "Cookie",
    "Credential",
    "File",
    "StealerLogEntry",
    "Wallet",
    "SUPPORTED_FAMILIES",
    "detect_family",
    "parse",
    "parse_batch",
    "to_jsonl",
    "to_sqlite",
]

__version__ = "0.1.0"

log = logging.getLogger("stealerlogs")


def parse(path: str | os.PathLike[str], *, family: str | None = None) -> StealerLogEntry:
    """Parse a single log folder.

    If ``family`` is ``None`` the function auto-detects using folder heuristics.
    Raises :class:`ValueError` when no family can be determined.
    """
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"log path does not exist: {path}")
    if not root.is_dir():
        raise NotADirectoryError(f"log path is not a directory: {path}")
    fam = family.lower() if family else detect_family(root)
    if not fam:
        raise ValueError(
            f"could not auto-detect stealer family for {path!r}; "
            f"pass ``family=`` explicitly (supported: {', '.join(SUPPORTED_FAMILIES)})"
        )
    parser = get_parser(fam)
    return parser(str(root))


def _iter_candidate_roots(root: Path) -> Iterator[Path]:
    """Yield subdirectories that look like individual log folders.

    A directory is considered a candidate if any of its contents match common
    stealer indicators (Passwords.txt, System.txt, information.txt, ...). We
    first try ``root`` itself, then its immediate subdirectories.
    """
    indicators = {
        "passwords.txt",
        "system.txt",
        "information.txt",
        "system_info.txt",
        "machine.txt",
        "pws.txt",
        "userinformation.txt",
    }

    def has_indicator(d: Path) -> bool:
        try:
            for child in d.iterdir():
                if child.is_file() and child.name.lower() in indicators:
                    return True
                if child.is_dir() and child.name.lower() in {
                    "browsers",
                    "passwords",
                    "cookies",
                    "logins",
                }:
                    return True
        except OSError:
            return False
        return False

    if has_indicator(root):
        yield root
        return

    try:
        for child in root.iterdir():
            if not child.is_dir():
                continue
            if has_indicator(child):
                yield child
            else:
                # descend one more level for dump-archives laid out as
                # vendor/<victim>/...
                try:
                    for grandchild in child.iterdir():
                        if grandchild.is_dir() and has_indicator(grandchild):
                            yield grandchild
                except OSError:
                    continue
    except OSError:
        return


def parse_batch(
    path: str | os.PathLike[str],
    *,
    family: str | None = None,
) -> Iterator[StealerLogEntry]:
    """Yield every parseable log found under ``path``.

    ``path`` may be a directory tree **or** a ``.zip`` archive. ZIPs are
    extracted to a temporary directory which is cleaned up after iteration.
    """
    src = Path(path)
    if not src.exists():
        raise FileNotFoundError(f"batch path does not exist: {path}")

    if src.is_file() and src.suffix.lower() == ".zip":
        with tempfile.TemporaryDirectory(prefix="stealerlogs-") as tmp:
            try:
                with zipfile.ZipFile(src) as zf:
                    zf.extractall(tmp)
            except zipfile.BadZipFile as exc:
                raise ValueError(f"not a valid zip archive: {path}") from exc
            yield from _iter_parsed(Path(tmp), family=family)
        return

    if src.is_dir():
        yield from _iter_parsed(src, family=family)
        return

    raise ValueError(f"unsupported batch source: {path}")


def _iter_parsed(
    root: Path, *, family: str | None = None
) -> Iterator[StealerLogEntry]:
    for candidate in _iter_candidate_roots(root):
        try:
            yield parse(candidate, family=family)
        except Exception as exc:  # pragma: no cover - defensive
            log.warning("skipped %s: %r", candidate, exc)
            continue
