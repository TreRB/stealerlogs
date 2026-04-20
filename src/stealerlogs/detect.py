"""Heuristic identification of stealer log families from a folder tree."""
from __future__ import annotations

import os
from pathlib import Path

# Known families in a preferred ordering (most specific first).
FAMILIES: tuple[str, ...] = (
    "lummac2",
    "rhadamanthys",
    "acrstealer",
    "metastealer",
    "stealc",
    "vidar",
    "redline",
    "raccoon",
)


def _walk_names(root: Path, max_entries: int = 5000) -> tuple[set[str], set[str]]:
    """Return lowered (file_basenames, dir_basenames) under ``root``.

    Traversal is bounded to stay fast on huge dumps.
    """
    files: set[str] = set()
    dirs: set[str] = set()
    count = 0
    try:
        for current, subdirs, filenames in os.walk(root):
            for d in subdirs:
                dirs.add(d.lower())
            for f in filenames:
                files.add(f.lower())
                count += 1
                if count >= max_entries:
                    return files, dirs
    except OSError:
        pass
    return files, dirs


def _read_head(path: Path, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
        for enc in ("utf-8", "utf-16", "latin-1"):
            try:
                return data.decode(enc, errors="ignore")
            except Exception:
                continue
    except OSError:
        pass
    return ""


def _find_file(root: Path, basename: str) -> Path | None:
    lowered = basename.lower()
    try:
        for current, _dirs, filenames in os.walk(root):
            for f in filenames:
                if f.lower() == lowered:
                    return Path(current) / f
    except OSError:
        pass
    return None


def detect_family(path: str | os.PathLike[str]) -> str | None:
    """Return the stealer family name for ``path`` or ``None`` if unknown."""
    root = Path(path)
    if not root.exists() or not root.is_dir():
        return None

    files, dirs = _walk_names(root)

    # Banner-based detection first (very strong signal).
    banner_targets = [
        "information.txt",
        "system.txt",
        "system_info.txt",
        "machine.txt",
        "userinformation.txt",
        "readme.txt",
    ]
    banner_text = ""
    for name in banner_targets:
        hit = _find_file(root, name)
        if hit is not None:
            banner_text += "\n" + _read_head(hit)

    banner_lower = banner_text.lower()

    if "lumma" in banner_lower or "lumma stealer report" in banner_lower:
        return "lummac2"
    if "rhadamanthys" in banner_lower:
        return "rhadamanthys"
    if "acrstealer" in banner_lower or "acr stealer" in banner_lower:
        return "acrstealer"
    if "metastealer" in banner_lower or "meta stealer" in banner_lower:
        return "metastealer"
    if "stealc" in banner_lower:
        return "stealc"
    if "vidar" in banner_lower:
        return "vidar"
    if "redline" in banner_lower:
        return "redline"
    if "raccoon" in banner_lower:
        return "raccoon"

    # Structural heuristics (fall-through).
    # Rhadamanthys: \Logins\ and machine.txt
    if "logins" in dirs and "machine.txt" in files:
        return "rhadamanthys"

    # Raccoon: pws.txt and/or --- BrowserCookies --- block
    if "pws.txt" in files:
        return "raccoon"

    # MetaStealer: CC.txt is a strong indicator alongside Passwords.txt/Autofills.txt.
    if "cc.txt" in files and ("passwords.txt" in files or "autofills.txt" in files):
        return "metastealer"

    # LummaC2: dedicated folders
    lumma_dirs = {"passwords", "cookies", "autofills"}
    if lumma_dirs.issubset(dirs) or "system info" in dirs:
        return "lummac2"

    # StealC: flat layout with system_info.txt
    if "system_info.txt" in files and ("passwords.txt" in files or "cookies.txt" in files):
        return "stealc"

    # Vidar: information.txt + lowercase passwords.txt
    if "information.txt" in files:
        return "vidar"

    # Redline: Browsers dir + System.txt
    if "browsers" in dirs and ("system.txt" in files or "userinformation.txt" in files):
        return "redline"

    # Last-ditch guesses.
    if "passwords.txt" in files and "browsers" in dirs:
        return "redline"
    if "passwords.txt" in files:
        return "vidar"

    return None
