"""Source: the kernel's neighbour table (ARP for IPv4, NDP for IPv6), read with
``ip -j neigh show dev <lan-if>``.

IPv6 entries are the main way IPv6 addresses get tied to MACs, since privacy
addresses rotate and nothing else links them to a device.

A STALE entry is not evidence that its neighbour is still there. The kernel
only garbage-collects entries once the table outgrows ``gc_thresh1`` (128), so
on a home LAN a STALE entry for a device that has left can stay for days. IPv4
entries go on to FAILED when a unicast probe goes unanswered, but nothing
sends to most IPv6 addresses, so theirs stay STALE. The neighbour table job
therefore leaves STALE entries out of its own sightings; other sources still
use them to look up the MAC for an address they have just heard from.
"""

import ipaddress
import json
import logging
from datetime import datetime
from typing import Any

from netrecon.collector.ingest import Observation
from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import is_unicast_mac

logger = logging.getLogger(__name__)

SOURCE = "neigh"

# States whose entries have no usable MAC (FAILED and INCOMPLETE have none at
# all; NOARP entries are for links without neighbour discovery).
_SKIP_STATES = frozenset({"FAILED", "INCOMPLETE", "NOARP"})

# The state of an entry not confirmed reachable since its last update.
_STALE = "STALE"


def run(interface: str, *, timeout: float = 10) -> str:
    """The neighbour table for ``interface``, as ``ip -j`` JSON."""
    return run_tool(["ip", "-j", "neigh", "show", "dev", interface], timeout=timeout)


def table(interface: str, *, timeout: float) -> list[dict[str, Any]]:
    """``run``'s entries, for sources that save them beside their own replies."""
    text = run(interface, timeout=timeout)
    entries: list[dict[str, Any]] = json.loads(text) if text.strip() else []
    return entries


def _skipped(entry: dict[str, Any], *, include_stale: bool) -> bool:
    """Whether ``entry``'s state leaves it out."""
    states = entry.get("state", [])
    if isinstance(states, str):
        states = [states]
    return bool(_SKIP_STATES.intersection(states)) or (not include_stale and _STALE in states)


def parse(text: str, seen: datetime, *, include_stale: bool = True) -> list[Observation]:
    """Observations for every neighbour entry with a unicast MAC. Entries in
    a skipped state, without a MAC, or with an unparseable value are left out,
    and so are STALE entries unless ``include_stale``."""
    if not text.strip():
        return []
    entries: list[dict[str, Any]] = json.loads(text)
    observations = []
    for entry in entries:
        if _skipped(entry, include_stale=include_stale):
            continue
        lladdr = entry.get("lladdr")
        dst = entry.get("dst")
        if not lladdr or not dst:
            continue
        try:
            observation = Observation(mac=lladdr, address=ipaddress.ip_address(dst), source=SOURCE, seen=seen)
        except ValueError:
            logger.warning("Skipping neighbour entry %r: not an IP address and a MAC", entry)
            continue
        if is_unicast_mac(observation.mac):
            observations.append(observation)
    return observations
