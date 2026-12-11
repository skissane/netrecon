"""Builders for inventory rows. Documentation addresses and made-up MACs only
(see AGENTS.md)."""

import ipaddress
from datetime import UTC, datetime, timedelta

from netrecon.inventory.addresses import address_scope, is_locally_administered
from netrecon.inventory.models import Activity, AddressSighting, Device, Fact, Interface, Owner

# A fixed time, so tests don't depend on the clock unless they say so.
T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def make_owner(name: str = "Alice", *, kind: str = Owner.Kind.PERSON, notes: str = "") -> Owner:
    return Owner.objects.create(name=name, kind=kind, notes=notes)


def make_interface(
    mac: str = "02:00:5e:00:00:01",
    *,
    first_seen: datetime = T0,
    last_seen: datetime | None = None,
    device: Device | None = None,
    **fields: object,
) -> Interface:
    last_seen = last_seen or first_seen
    if device is None:
        device = Device.objects.create(first_seen=first_seen, last_seen=last_seen)
    fields.setdefault("locally_administered", is_locally_administered(mac))
    return Interface.objects.create(mac=mac, device=device, first_seen=first_seen, last_seen=last_seen, **fields)


def make_sighting(
    interface: Interface, address: str, *, first_seen: datetime = T0, duration: timedelta = timedelta(0)
) -> AddressSighting:
    ip = ipaddress.ip_address(address)
    return AddressSighting.objects.create(
        interface=interface,
        family=ip.version,
        address=address,
        scope=address_scope(ip),
        first_seen=first_seen,
        last_seen=first_seen + duration,
    )


def make_fact(interface: Interface, source: str, key: str, value: str, *, first_seen: datetime = T0) -> Fact:
    return Fact.objects.create(
        interface=interface, source=source, key=key, value=value, first_seen=first_seen, last_seen=first_seen
    )


def make_activity(
    device: Device,
    *,
    source: str = Activity.Source.CAST,
    subject: str = "YouTube",
    start: datetime = T0,
    end: datetime | None = None,
    data: dict[str, object] | None = None,
    source_key: str | None = None,
    attributed_to: Owner | None = None,
    attribution: str | None = None,
    attributed_by: str | None = None,
    attributed_at: datetime | None = None,
    attribution_note: dict[str, object] | None = None,
) -> Activity:
    return Activity.objects.create(
        device=device,
        source=source,
        subject=subject,
        start=start,
        end=end,
        data=dict(data) if data is not None else {},
        source_key=source_key,
        attributed_to=attributed_to,
        attribution=attribution,
        attributed_by=attributed_by,
        attributed_at=attributed_at,
        attribution_note=attribution_note,
    )
