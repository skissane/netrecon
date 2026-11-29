"""Source: ``arp-scan --localnet --interface <lan-if> --plain``, which sends an
ARP request to every IPv4 address in the interface's subnet and reports the
replies.

Unlike the neighbour table, this finds hosts the collector hasn't talked to.
It is IPv4 only. arp-scan's vendor column is ignored: the vendor database
(#20) is the source of truth for vendors.
"""

import ipaddress
import logging
from datetime import datetime

from netrecon.collector.ingest import Observation
from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import is_unicast_mac

logger = logging.getLogger(__name__)

SOURCE = "arp-scan"


def run(interface: str, *, timeout: float = 120) -> str:
    """arp-scan's replies on ``interface``'s IPv4 subnet, one per line."""
    return run_tool(["arp-scan", "--localnet", "--interface", interface, "--plain"], timeout=timeout)


def parse(text: str, seen: datetime) -> list[Observation]:
    """Observations for every reply with an IPv4 address and a unicast MAC.

    ``--plain`` output is one tab-separated line per reply: the address, the
    MAC, and the vendor (with " (DUP: n)" added to repeated replies). A host
    that replies more than once gives one observation; lines that don't parse
    are logged and left out."""
    observations = []
    found: set[tuple[str, str]] = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) < 2:
            logger.warning("Skipping arp-scan line %r: not an address and a MAC", line)
            continue
        try:
            observation = Observation(
                mac=fields[1].strip(), address=ipaddress.IPv4Address(fields[0].strip()), source=SOURCE, seen=seen
            )
        except ValueError:
            logger.warning("Skipping arp-scan line %r: not an address and a MAC", line)
            continue
        key = (observation.mac, str(observation.address))
        if key in found or not is_unicast_mac(observation.mac):
            continue
        found.add(key)
        observations.append(observation)
    return observations
