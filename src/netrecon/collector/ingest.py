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

from django.conf import settings
from django.db import transaction
from django.db.models import Count, Max, Min, QuerySet
from django.utils import timezone

from netrecon.collector import oui
from netrecon.inventory.addresses import IPAddress, Scope, address_scope, is_locally_administered, normalize_mac
from netrecon.inventory.merge import auto_merge_hostkeys, is_hostkey_fingerprint
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, ScanRequest

# Source name recorded on AddressSightings seeded from NETRECON_HOST_IPS.
HOST_SOURCE = "host"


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
                detail=f"{interface.mac} ({label}) via {observation.source}",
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


def latest_address(sightings: QuerySet[AddressSighting]) -> IPAddress | None:
    """The latest IPv4 address in ``sightings``, else the latest global or unique local IPv6 address."""
    addresses = sightings.order_by("-last_seen", "-pk").values_list("address", flat=True)
    address = (
        addresses.filter(family=AddressSighting.Family.IPV4).first()
        or addresses.filter(
            family=AddressSighting.Family.IPV6,
            scope__in=(AddressSighting.AddressScope.GLOBAL, AddressSighting.AddressScope.ULA),
        ).first()
    )
    return ipaddress.ip_address(address) if address is not None else None


def recent_macs(since: datetime) -> dict[IPAddress, str]:
    """The MAC that last had each address seen at or after ``since``."""
    sightings = (
        AddressSighting.objects.filter(last_seen__gte=since)
        .order_by("last_seen", "pk")
        .values_list("address", "interface__mac")
    )
    return {ipaddress.ip_address(address): mac for address, mac in sightings}


def recent_ipv4(since: datetime, *, exclude_self: bool = False) -> list[ipaddress.IPv4Address]:
    """The IPv4 addresses seen at or after ``since``, for sources that query
    known hosts one by one. When ``exclude_self`` is true, ``is_self``
    interfaces and ``NETRECON_HOST_IPS`` are skipped."""
    if not exclude_self:
        return [address for address in recent_macs(since) if isinstance(address, ipaddress.IPv4Address)]
    sightings = (
        AddressSighting.objects.filter(last_seen__gte=since, interface__is_self=False)
        .order_by("last_seen", "pk")
        .values_list("address", flat=True)
    )
    host_ips = settings.NETRECON_HOST_IPS
    result: list[ipaddress.IPv4Address] = []
    seen: set[ipaddress.IPv4Address] = set()
    for raw in sightings:
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv4Address) and address not in host_ips and address not in seen:
            seen.add(address)
            result.append(address)
    return result


_IPV6_SCOPE_PRIORITY: dict[Scope, int] = {
    Scope.GLOBAL: 0,
    Scope.ULA: 1,
    Scope.LINK_LOCAL: 2,
}


def recent_targets(since: datetime) -> list[IPAddress]:
    """Recent addresses seen at or after ``since``, at most one IPv4 and one
    IPv6 per MAC, skipping ``is_self`` interfaces and ``NETRECON_HOST_IPS``.

    For IPv6, global addresses are preferred over ULA, and ULA over
    link-local, choosing the most recent sighting within the best scope.
    """
    sightings = (
        AddressSighting.objects.filter(last_seen__gte=since, interface__is_self=False)
        .order_by("-last_seen", "-pk")
        .values_list("address", "interface__mac")
    )
    host_ips = settings.NETRECON_HOST_IPS

    v4_by_mac: dict[str, ipaddress.IPv4Address] = {}
    v6_by_mac: dict[str, tuple[int, ipaddress.IPv6Address]] = {}
    for raw_address, mac in sightings:
        address = ipaddress.ip_address(raw_address)
        if address in host_ips:
            continue
        if isinstance(address, ipaddress.IPv4Address):
            v4_by_mac.setdefault(mac, address)
            continue
        priority = _IPV6_SCOPE_PRIORITY.get(address_scope(address))
        if priority is None:
            continue
        current = v6_by_mac.get(mac)
        if current is None or priority < current[0]:
            v6_by_mac[mac] = (priority, address)

    targets: list[IPAddress] = list(v4_by_mac.values())
    targets.extend(address for _priority, address in v6_by_mac.values())
    return list(dict.fromkeys(targets))


def _devices_with_hostkeys() -> set[int]:
    rows = (
        Fact.objects.filter(source="ssh", key__startswith="hostkey_")
        .values_list("interface__device_id", "value")
        .distinct()
    )
    return {device_id for device_id, value in rows if is_hostkey_fingerprint(value.strip())}


def _hostkeys(observation: Observation) -> set[str]:
    if observation.source != "ssh" or not settings.NETRECON_AUTO_MERGE_HOSTKEY:
        return set()
    return {
        value.strip()
        for key, value in observation.facts
        if key.startswith("hostkey_") and is_hostkey_fingerprint(value.strip())
    }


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
    first_keys: dict[int, set[str]] = {}
    keyed_devices: set[int] | None = None
    seen_interfaces: set[int] = set()
    with transaction.atomic():
        for observation in observations:
            count += 1
            interface, created = _interface(observation, self_macs, lookup)
            new_interfaces += created
            seen_interfaces.add(interface.pk)
            if observation.address is not None:
                _address(interface, observation, observation.address, gap)
            if fingerprints := _hostkeys(observation):
                # Snapshot before writing keys. Probing a second interface must respect a manual split.
                if keyed_devices is None:
                    keyed_devices = _devices_with_hostkeys()
                if interface.device_id not in keyed_devices:
                    first_keys.setdefault(interface.device_id, set()).update(fingerprints)
            for key, value in observation.facts:
                _fact(interface, observation, key, value, gap)
        if first_keys:
            auto_merge_hostkeys(first_keys)
    return IngestResult(
        observations=count,
        new_interfaces=new_interfaces,
        interface_ids=frozenset(seen_interfaces),
    )


def host_primary_mac(host_macs: Collection[str]) -> str | None:
    """The normalized primary MAC for the host device, or ``None`` if unset."""
    normalized = {normalize_mac(mac) for mac in host_macs}
    return min(normalized) if normalized else None


def sync_host(
    host_macs: Collection[str],
    host_ips: Collection[IPAddress] = (),
    *,
    extra_macs: Collection[str] = (),
    now: datetime | None = None,
    gap: timedelta | None = None,
) -> Device | None:
    """Create or update the host's Device and its configured interfaces and IPs.

    The interfaces for ``host_macs`` and ``extra_macs`` (the collector's own
    MAC) are marked ``is_self=True`` and kept on one Device, without raising
    ``new_interface`` events. An interface found on another Device is moved,
    with its events, and a Device left empty is deleted. Returns the host
    ``Device``, or ``None`` if ``host_macs`` is empty.
    """
    primary_mac = host_primary_mac(host_macs)
    if primary_mac is None:
        return None
    host = {normalize_mac(mac) for mac in host_macs}
    macs = sorted(host | {normalize_mac(mac) for mac in extra_macs})
    seen = now or timezone.now()
    if seen.tzinfo is None:
        raise ValueError("sync_host now must be timezone-aware")
    address_gap = gap if gap is not None else settings.NETRECON_ONLINE_WINDOW
    lookup = oui.default_database().lookup
    with transaction.atomic():
        existing = {
            interface.mac: interface for interface in Interface.objects.select_related("device").filter(mac__in=macs)
        }
        host_devices = [interface.device for mac, interface in existing.items() if mac in host]
        if host_devices:
            device = min(host_devices, key=lambda d: (d.first_seen, d.pk))
        else:
            device = Device.objects.create(first_seen=seen, last_seen=seen)

        interfaces: dict[str, Interface] = {}
        emptied: set[int] = set()
        for mac in macs:
            interface = existing.get(mac)
            if interface is None:
                locally_administered = is_locally_administered(mac)
                interface = Interface.objects.create(
                    mac=mac,
                    device=device,
                    vendor="" if locally_administered else lookup(mac),
                    locally_administered=locally_administered,
                    is_self=True,
                    first_seen=seen,
                    last_seen=seen,
                )
            else:
                changed = []
                if interface.device_id != device.pk:
                    emptied.add(interface.device_id)
                    Event.objects.filter(interface=interface).update(device=device)
                    ScanRequest.objects.filter(interface=interface).update(device=device)
                    interface.device = device
                    changed.append("device")
                if seen < interface.first_seen:
                    interface.first_seen = seen
                    changed.append("first_seen")
                if seen > interface.last_seen:
                    interface.last_seen = seen
                    changed.append("last_seen")
                if not interface.is_self:
                    interface.is_self = True
                    changed.append("is_self")
                vendor = "" if interface.locally_administered else lookup(mac) or interface.vendor
                if vendor != interface.vendor:
                    interface.vendor = vendor
                    changed.append("vendor")
                if changed:
                    interface.save(update_fields=changed)
            interfaces[mac] = interface

        for old in Device.objects.filter(pk__in=emptied).annotate(n=Count("interfaces")):
            if old.n == 0:
                Event.objects.filter(device=old).update(device=device)
                ScanRequest.objects.filter(device=old).update(device=device)
                old.delete()

        bounds = device.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        first, last = min(bounds["first"], device.first_seen), max(bounds["last"], device.last_seen)
        if (first, last) != (device.first_seen, device.last_seen):
            device.first_seen, device.last_seen = first, last
            device.save(update_fields=["first_seen", "last_seen"])

        if host_ips:
            primary = interfaces[primary_mac]
            observation = Observation(mac=primary.mac, source=HOST_SOURCE, seen=seen)
            for address in sorted(set(host_ips), key=lambda ip: (ip.version, ip.packed)):
                _address(primary, observation, address, address_gap)
    return device
