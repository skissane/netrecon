"""OUI vendor lookup from an ``ieee-oui.txt`` database (arp-scan's format).

Each non-comment line is ``<HEX_PREFIX>\\t<Vendor Name>``, covering IEEE MA-L
(6 hex digits / 24 bits), MA-M (7 hex digits / 28 bits) and MA-S (9 hex digits
/ 36 bits) allocations. Longest-prefix lookup ensures specific MA-S and MA-M
allocations override a generic 24-bit parent entry. Locally administered
(probably randomised) and non-unicast MACs never match a vendor.
"""

import dataclasses
import functools
import logging
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Self

from django.conf import settings

from netrecon.inventory.addresses import is_locally_administered, is_unicast_mac, normalize_mac

logger = logging.getLogger(__name__)

# Matches Interface.vendor's max_length.
MAX_VENDOR_LENGTH = 200

_HEX_PREFIX_RE = re.compile(r"[0-9a-f]{1,12}")


@dataclasses.dataclass(frozen=True)
class OuiDatabase:
    """In-memory prefix-to-vendor table supporting MA-L, MA-M and MA-S blocks."""

    _entries: Mapping[str, str]
    _prefix_lengths: tuple[int, ...]

    @classmethod
    def from_entries(cls, entries: Mapping[str, str]) -> Self:
        lengths = tuple(sorted({len(prefix) for prefix in entries}, reverse=True))
        return cls(_entries=dict(entries), _prefix_lengths=lengths)

    @classmethod
    def empty(cls) -> Self:
        return cls(_entries={}, _prefix_lengths=())

    def __len__(self) -> int:
        return len(self._entries)

    def lookup(self, mac: str) -> str:
        """The vendor for ``mac``, or ``""`` if unknown, non-unicast or locally administered."""
        normalized = normalize_mac(mac)
        if is_locally_administered(normalized) or not is_unicast_mac(normalized):
            return ""
        hex_mac = normalized.replace(":", "")
        for length in self._prefix_lengths:
            vendor = self._entries.get(hex_mac[:length])
            if vendor is not None:
                return vendor
        return ""


def parse(text: str) -> OuiDatabase:
    """Parse tab-separated ``ieee-oui.txt`` text into an ``OuiDatabase``."""
    entries: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        prefix_raw, sep, vendor_raw = line.partition("\t")
        if not sep:
            logger.warning("Skipping malformed OUI line %d: missing tab separator", line_number)
            continue
        prefix = prefix_raw.strip().lower()
        vendor = vendor_raw.strip()
        if not _HEX_PREFIX_RE.fullmatch(prefix) or not vendor:
            logger.warning("Skipping malformed OUI line %d: invalid prefix or empty vendor", line_number)
            continue
        if len(vendor) > MAX_VENDOR_LENGTH:
            vendor = vendor[:MAX_VENDOR_LENGTH]
        entries[prefix] = vendor
    return OuiDatabase.from_entries(entries)


def load(path: Path) -> OuiDatabase:
    """Read and parse ``path``, returning an empty database if it can't be read."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        logger.warning("Could not read OUI database %s: %s", path, e)
        return OuiDatabase.empty()
    return parse(text)


@functools.lru_cache(maxsize=4)
def load_cached(path: Path) -> OuiDatabase:
    """Cached ``load(path)``, keyed by path."""
    return load(path)


def default_database() -> OuiDatabase:
    """The OUI database configured by ``NETRECON_OUI_FILE``, or empty if unset."""
    path: Path | None = settings.NETRECON_OUI_FILE
    if path is None:
        return OuiDatabase.empty()
    return load_cached(path)
