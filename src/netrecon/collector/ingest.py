"""Ingest: the observations the sources' parsers produce, written into the
inventory (PLAN.md section 5).

Address sightings and facts are intervals. An observation extends the most
recent matching interval if it falls within ``gap`` of it, and otherwise
starts a new one, so a device that goes away and comes back gets a new row.
"""

import dataclasses
import ipaddress
from collections.abc import Callable, Collection, Iterable
from datetime import datetime, timedelta

from django.db import transaction

from netrecon.collector import oui
from netrecon.inventory.addresses import IPAddress, address_scope, is_locally_administered, normalize_mac
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface


@dataclasses.dataclass(frozen=True, kw_only=True)
class Observation:
    """One source seeing one MAC at one time, optionally with an address and
    facts (key, value) about it. ``mac`` is normalized on creation."""

    mac: str
    source: str
    seen: datetime
    address: IPAddress | None = None
    facts: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "mac", normalize_mac(self.mac))
        if self.seen.tzinfo is None:
            raise ValueError("Observation.seen must be timezone-aware")


@dataclasses.dataclass(frozen=True)
class IngestResult:
    observations: int
    new_interfaces: int
    interface_ids: frozenset[int] = frozenset()


def _within(seen: datetime, first: datetime, last: datetime, gap: timedelta) -> bool:
    return first - gap <= seen <= last + gap


def _extend(obj: AddressSighting | Fact, seen: datetime) -> list[str]:
    """Widen ``obj``'s interval to cover ``seen``; the fields that changed."""
    changed = []
    if seen < obj.first_seen:
        obj.first_seen = seen
        changed.append("first_seen")
    if seen > obj.last_seen:
        obj.last_seen = seen
        changed.append("last_seen")
    return changed


def _interface(
    observation: Observation, self_macs: Collection[str], vendor_lookup: Callable[[str], str]
) -> tuple[Interface, bool]:
    seen = observation.seen
    interface = Interface.objects.select_related("device").filter(mac=observation.mac).first()
    is_self = observation.mac in self_macs
    if interface is None:
        locally_administered = is_locally_administered(observation.mac)
        vendor = "" if locally_administered else vendor_lookup(observation.mac)
        device = Device.objects.create(first_seen=seen, last_seen=seen)
        interface = Interface.objects.create(
            mac=observation.mac,
            device=device,
            vendor=vendor,
            locally_administered=locally_administered,
            is_self=is_self,
            first_seen=seen,
            last_seen=seen,
        )
        if not is_self:
            label = "randomised MAC" if locally_administered else (vendor or "unknown vendor")
            Event.objects.create(
                kind=Event.Kind.NEW_INTERFACE,
                interface=interface,
                device=device,
                detail=f"New interface {interface.mac} ({label}), first seen by {observation.source}.",
                created=seen,
            )
        return interface, True

    changed = []
    if seen < interface.first_seen:
        interface.first_seen = seen
        changed.append("first_seen")
    if seen > interface.last_seen:
        interface.last_seen = seen
        changed.append("last_seen")
    if is_self and not interface.is_self:
        interface.is_self = True
        changed.append("is_self")
    if interface.locally_administered:
        if interface.vendor:
            interface.vendor = ""
            changed.append("vendor")
    else:
        vendor = vendor_lookup(observation.mac)
        if vendor and vendor != interface.vendor:
            interface.vendor = vendor
            changed.append("vendor")
    if changed:
        interface.save(update_fields=changed)

    device = interface.device
    device_changed = []
    if seen < device.first_seen:
        device.first_seen = seen
        device_changed.append("first_seen")
    if seen > device.last_seen:
        device.last_seen = seen
        device_changed.append("last_seen")
    if device_changed:
        device.save(update_fields=device_changed)
    return interface, False


def _address(interface: Interface, observation: Observation, address: IPAddress, gap: timedelta) -> None:
    seen = observation.seen
    sighting = AddressSighting.objects.filter(interface=interface, address=str(address)).order_by("-last_seen").first()
    if sighting is None or not _within(seen, sighting.first_seen, sighting.last_seen, gap):
        AddressSighting.objects.create(
            interface=interface,
            family=address.version,
            address=str(address),
            scope=address_scope(address),
            first_seen=seen,
            last_seen=seen,
            sources=[observation.source],
        )
        return
    changed = _extend(sighting, seen)
    if observation.source not in sighting.sources:
        sighting.sources = sorted([*sighting.sources, observation.source])
        changed.append("sources")
    if changed:
        sighting.save(update_fields=changed)


def _fact(interface: Interface, observation: Observation, key: str, value: str, gap: timedelta) -> None:
    seen = observation.seen
    fact = (
        Fact.objects.filter(interface=interface, source=observation.source, key=key, value=value)
        .order_by("-last_seen")
        .first()
    )
    if fact is None or not _within(seen, fact.first_seen, fact.last_seen, gap):
        Fact.objects.create(
            interface=interface,
            source=observation.source,
            key=key,
            value=value,
            first_seen=seen,
            last_seen=seen,
        )
        return
    changed = _extend(fact, seen)
    if changed:
        fact.save(update_fields=changed)


def recent_macs(since: datetime) -> dict[IPAddress, str]:
    """The MAC that last had each address seen at or after ``since``."""
    sightings = (
        AddressSighting.objects.filter(last_seen__gte=since)
        .order_by("last_seen", "pk")
        .values_list("address", "interface__mac")
    )
    return {ipaddress.ip_address(address): mac for address, mac in sightings}


def ingest(
    observations: Iterable[Observation],
    *,
    gap: timedelta,
    self_macs: Collection[str] = (),
) -> IngestResult:
    """Write ``observations`` to the inventory in one transaction. MACs in
    ``self_macs`` (normalized) are marked as the collector's or the host's own."""
    lookup = oui.default_database().lookup
    count = 0
    new_interfaces = 0
    seen_interfaces: set[int] = set()
    with transaction.atomic():
        for observation in observations:
            count += 1
            interface, created = _interface(observation, self_macs, lookup)
            new_interfaces += created
            seen_interfaces.add(interface.pk)
            if observation.address is not None:
                _address(interface, observation, observation.address, gap)
            for key, value in observation.facts:
                _fact(interface, observation, key, value, gap)
    return IngestResult(
        observations=count,
        new_interfaces=new_interfaces,
        interface_ids=frozenset(seen_interfaces),
    )
