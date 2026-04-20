"""Family registry: map family name to its parser module."""
from __future__ import annotations

from importlib import import_module
from typing import Callable

from ..schema import StealerLogEntry


SUPPORTED_FAMILIES: tuple[str, ...] = (
    "redline",
    "vidar",
    "raccoon",
    "lummac2",
    "stealc",
    "acrstealer",
    "rhadamanthys",
    "metastealer",
)


def get_parser(family: str) -> Callable[[str], StealerLogEntry]:
    """Return the ``parse`` callable for a given family."""
    fam = family.lower().strip()
    if fam not in SUPPORTED_FAMILIES:
        raise ValueError(
            f"unknown stealer family: {family!r} (supported: {', '.join(SUPPORTED_FAMILIES)})"
        )
    module = import_module(f"stealerlogs.parsers.{fam}")
    return module.parse  # type: ignore[no-any-return]
