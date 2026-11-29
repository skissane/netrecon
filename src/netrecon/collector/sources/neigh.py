"""Source: the kernel's neighbour table (ARP for IPv4, NDP for IPv6), read with
``ip -j neigh show dev <lan-if>``.

IPv6 entries are the main way IPv6 addresses get tied to MACs, since privacy
addresses rotate and nothing else links them to a device.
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


def run(interface: str, *, timeout: float = 10) -> str:
    """The neighbour table for ``interface``, as ``ip -j`` JSON."""
    return run_tool(["ip", "-j", "neigh", "show", "dev", interface], timeout=timeout)


def parse(text: str, seen: datetime) -> list[Observation]:
    """Observations for every neighbour entry with a unicast MAC. Entries in
    a skipped state, without a MAC, or with an unparseable value are left out."""
    if not text.strip():
        return []
    entries: list[dict[str, Any]] = json.loads(text)
    observations = []
    for entry in entries:
        states = entry.get("state", [])
        if isinstance(states, str):
            states = [states]
        if _SKIP_STATES.intersection(states):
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
