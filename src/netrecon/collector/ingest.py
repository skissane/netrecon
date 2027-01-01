"""Ingest: the observations the sources' parsers produce, written into the
inventory (PLAN.md section 5).

Address sightings and facts are intervals. An observation extends the most
recent matching interval if it falls within ``gap`` of it, and otherwise
starts a new one, so a device that goes away and comes back gets a new row.
"""

import dataclasses
import ipaddress
from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Count, Max, Min, QuerySet
from django.utils import timezone

from netrecon.collector import oui
from netrecon.inventory import shared
from netrecon.inventory.addresses import IPAddress, Scope, address_scope, is_locally_administered, normalize_mac
from netrecon.inventory.identity import is_hostkey_fingerprint
from netrecon.inventory.merge import auto_merge_hostkeys
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, ScanRequest, SharedMac

# Source name recorded on AddressSightings seeded from NETRECON_HOST_IPS.
HOST_SOURCE = "host"
# packets.DHCP_SOURCE, which can't be imported here: packets imports this module.
_DHCP_SOURCE = "dhcp"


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


def _extend(obj: AddressSighting | Fact | Interface | Device, seen: datetime) -> list[str]:
    """Widen ``obj``'s interval to cover ``seen``; the fields that changed."""
    changed = []
    if seen < obj.first_seen:
        obj.first_seen = seen
        changed.append("first_seen")
    if seen > obj.last_seen:
        obj.last_seen = seen
        changed.append("last_seen")
    return changed


def _create_interface(
    mac: str, device: Device, seen: datetime, vendor_lookup: Callable[[str], str], *, is_self: bool
) -> Interface:
    locally_administered = is_locally_administered(mac)
    return Interface.objects.create(
        mac=mac,
        device=device,
        vendor="" if locally_administered else vendor_lookup(mac),
        locally_administered=locally_administered,
        is_self=is_self,
        first_seen=seen,
        last_seen=seen,
    )


def _refresh_interface(
    interface: Interface, seen: datetime, vendor_lookup: Callable[[str], str], *, is_self: bool
) -> list[str]:
    """Bring a stored interface up to date; the fields that changed."""
    changed = _extend(interface, seen)
    if is_self and not interface.is_self:
        interface.is_self = True
        changed.append("is_self")
    # Keep the stored vendor if the current database doesn't have the MAC's.
    vendor = "" if interface.locally_administered else vendor_lookup(interface.mac) or interface.vendor
    if vendor != interface.vendor:
        interface.vendor = vendor
        changed.append("vendor")
    return changed


def _starts_session(observation: Observation) -> bool:
    """A DHCP request from no address: a client that has just been plugged in."""
    return observation.source == _DHCP_SOURCE and observation.address is None and bool(observation.facts)


def _shared_appearance(observation: Observation) -> Interface | None:
    shared_mac = SharedMac.objects.select_related("active").filter(mac=observation.mac).first()
    if shared_mac is None:
        return None
    return shared.session_appearance(
        shared_mac,
        seen=observation.seen,
        tokens=shared.observation_tokens(observation.source, observation.facts),
        starts_session=_starts_session(observation),
        gap=shared.session_gap(),
    )


def _interface(
    observation: Observation,
    self_macs: Collection[str],
    vendor_lookup: Callable[[str], str],
    shared_macs: Collection[str] = (),
) -> tuple[Interface, bool]:
    seen = observation.seen
    is_self = observation.mac in self_macs
    if observation.mac in shared_macs:
        interface = _shared_appearance(observation)
    else:
        interface = Interface.objects.select_related("device").filter(mac=observation.mac).first()
    if interface is None:
        device = Device.objects.create(first_seen=seen, last_seen=seen)
        interface = _create_interface(observation.mac, device, seen, vendor_lookup, is_self=is_self)
        if not is_self:
            label = "randomised MAC" if interface.locally_administered else (interface.vendor or "unknown vendor")
            Event.objects.create(
                kind=Event.Kind.NEW_INTERFACE,
                interface=interface,
                device=device,
                detail=f"{interface.mac} ({label}) via {observation.source}",
                created=seen,
            )
        return interface, True

    changed = _refresh_interface(interface, seen, vendor_lookup, is_self=is_self)
    if changed:
        interface.save(update_fields=changed)
    device_changed = _extend(interface.device, seen)
    if device_changed:
        interface.device.save(update_fields=device_changed)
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


def _hostkeys(observation: Observation, shared_macs: Collection[str]) -> set[str]:
    """Host keys that may auto-merge devices. A shared MAC's are attributed by session instead."""
    if observation.source != "ssh" or not settings.NETRECON_AUTO_MERGE_HOSTKEY or observation.mac in shared_macs:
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
    # A shared MAC's session can move mid-batch, so only its last appearance counts.
    shared_interfaces: dict[str, int] = {}
    with transaction.atomic():
        shared_macs = frozenset(SharedMac.objects.values_list("mac", flat=True))
        for observation in observations:
            count += 1
            interface, created = _interface(observation, self_macs, lookup, shared_macs)
            new_interfaces += created
            if observation.mac in shared_macs:
                shared_interfaces[observation.mac] = interface.pk
            else:
                seen_interfaces.add(interface.pk)
            if observation.address is not None:
                _address(interface, observation, observation.address, gap)
            if fingerprints := _hostkeys(observation, shared_macs):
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
        interface_ids=frozenset(seen_interfaces | set(shared_interfaces.values())),
    )


def host_primary_mac(host_macs: Collection[str]) -> str | None:
    """The normalized primary MAC for the host device, or ``None`` if unset."""
    normalized = {normalize_mac(mac) for mac in host_macs}
    return min(normalized) if normalized else None


def _sync_host_interfaces(
    device: Device, existing: Mapping[str, Interface], macs: Collection[str], seen: datetime
) -> None:
    """Put an ``is_self`` interface for each MAC on ``device``, deleting any Device this empties."""
    lookup = oui.default_database().lookup
    moved_from: set[int] = set()
    for mac in macs:
        interface = existing.get(mac)
        if interface is None:
            _create_interface(mac, device, seen, lookup, is_self=True)
            continue
        changed = _refresh_interface(interface, seen, lookup, is_self=True)
        if interface.device_id != device.pk:
            moved_from.add(interface.device_id)
            Event.objects.filter(interface=interface).update(device=device)
            ScanRequest.objects.filter(interface=interface).update(device=device)
            interface.device = device
            changed.append("device")
        if changed:
            interface.save(update_fields=changed)

    for old in Device.objects.filter(pk__in=moved_from).annotate(n=Count("interfaces")):
        if old.n == 0:
            Event.objects.filter(device=old).update(device=device)
            ScanRequest.objects.filter(device=old).update(device=device)
            old.delete()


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
    with transaction.atomic():
        existing = {
            interface.mac: interface for interface in Interface.objects.select_related("device").filter(mac__in=macs)
        }
        host_devices = [interface.device for mac, interface in existing.items() if mac in host]
        if host_devices:
            device = min(host_devices, key=lambda d: (d.first_seen, d.pk))
        else:
            device = Device.objects.create(first_seen=seen, last_seen=seen)
        _sync_host_interfaces(device, existing, macs, seen)

        bounds = device.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        changed = {*_extend(device, bounds["first"]), *_extend(device, bounds["last"])}
        if changed:
            device.save(update_fields=changed)

        if host_ips:
            primary = Interface.objects.get(mac=primary_mac)
            observation = Observation(mac=primary.mac, source=HOST_SOURCE, seen=seen)
            for address in sorted(set(host_ips), key=lambda ip: (ip.version, ip.packed)):
                _address(primary, observation, address, address_gap)
    return device
