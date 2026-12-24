"""Tie what a source heard from an address to a device's MAC. Pure functions.

A source that probes or listens at the IP layer learns only addresses. The
neighbour table read in the same run, and recent sightings, supply the MACs.
"""

import logging
from collections.abc import Mapping, Sequence
from datetime import datetime

from netrecon.collector.ingest import Observation
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

type Facts = tuple[tuple[str, str], ...]


def macs_by_address(neighbours: Sequence[Observation], known: Mapping[IPAddress, str] | None) -> dict[IPAddress, str]:
    """``known``'s MACs, overridden by the neighbour table's."""
    macs = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            macs[neighbour.address] = neighbour.mac
    return macs


def _log_unmapped(unmapped: int, total: int, label: str) -> None:
    if unmapped:
        logger.info("%d of %d %s have no known MAC", unmapped, total, label)


def observe_each(
    replies: Sequence[tuple[IPAddress, Facts]], macs: Mapping[IPAddress, str], *, source: str, seen: datetime
) -> list[Observation]:
    """One observation per reply. Replies from addresses with no known MAC are dropped."""
    result = [
        Observation(mac=macs[address], source=source, seen=seen, address=address, facts=facts)
        for address, facts in replies
        if address in macs
    ]
    _log_unmapped(len(replies) - len(result), len(replies), f"{source} replies")
    return result


def observe_by_mac(
    replies: Sequence[tuple[Sequence[IPAddress], Facts]],
    macs: Mapping[IPAddress, str],
    *,
    source: str,
    seen: datetime,
    label: str,
) -> list[Observation]:
    """One observation per MAC and address, for sources where a device replies
    more than once or from several addresses.

    A MAC's facts are merged across its replies and go on its first
    observation. Replies with no address that has a known MAC are dropped.
    """
    addresses_by_mac: dict[str, list[IPAddress]] = {}
    facts_by_mac: dict[str, set[tuple[str, str]]] = {}
    unmapped = 0
    for addresses, facts in replies:
        mapped = [(macs[address], address) for address in addresses if address in macs]
        if not mapped:
            unmapped += 1
        for mac, address in mapped:
            mac_addresses = addresses_by_mac.setdefault(mac, [])
            if address not in mac_addresses:
                mac_addresses.append(address)
            facts_by_mac.setdefault(mac, set()).update(facts)
    _log_unmapped(unmapped, len(replies), label)

    return [
        Observation(
            mac=mac,
            source=source,
            seen=seen,
            address=address,
            facts=tuple(sorted(facts_by_mac[mac])) if index == 0 else (),
        )
        for mac, mac_addresses in addresses_by_mac.items()
        for index, address in enumerate(mac_addresses)
    ]
