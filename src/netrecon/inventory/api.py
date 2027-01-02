"""The REST API's inventory endpoints. Read-only."""

from datetime import datetime
from typing import Annotated

from django.db.models import Prefetch, QuerySet
from django.http import HttpRequest
from django.shortcuts import get_object_or_404
from django.utils import timezone
from ninja import Field, Query, Router, Schema

from netrecon.api.pagination import Page, PageParams
from netrecon.inventory import api_records
from netrecon.inventory.addresses import address_sort_key
from netrecon.inventory.models import (
    AddressSighting,
    Device,
    Interface,
    Owner,
    heartbeat_is_fresh,
    online_devices_q,
    online_since,
)
from netrecon.inventory.views import current_addresses

router = Router(tags=["inventory"])


class OwnerOut(Schema):
    """A person, room or household."""

    id: int
    name: str
    kind: str


class AddressOut(Schema):
    """An address an interface has now, and since when."""

    address: str
    family: int = Field(description="4 or 6.")
    scope: str
    first_seen: datetime
    last_seen: datetime
    sources: list[str] = Field(description="The discovery sources that saw it.")


class InterfaceOut(Schema):
    """A MAC address of a device."""

    id: int
    mac: str
    vendor: str
    locally_administered: bool = Field(description="The MAC is probably randomised.")
    is_self: bool = Field(description="It's the collector's own interface, or one of the host's.")
    shared: bool = Field(description="The MAC moves between devices, such as a USB-Ethernet dongle's.")
    first_seen: datetime
    last_seen: datetime
    addresses: list[AddressOut] = Field(description="Those seen within the online window.")


class DeviceOut(Schema):
    """A real-world thing on the network. Times are UTC."""

    id: int
    friendly_name: str = Field(description="Blank until someone names it.")
    owner: OwnerOut | None
    category: str
    notes: str
    ignored: bool
    first_seen: datetime
    last_seen: datetime
    online: bool
    is_host: bool = Field(description="It's the machine netrecon runs on.")
    addresses: list[str] = Field(description="Every interface's current addresses.")
    interfaces: list[InterfaceOut]


def _owner_out(owner: Owner) -> OwnerOut:
    return OwnerOut(id=owner.pk, name=owner.name, kind=owner.kind)


def _address_out(sighting: AddressSighting) -> AddressOut:
    return AddressOut(
        address=sighting.address,
        family=sighting.family,
        scope=sighting.scope,
        first_seen=sighting.first_seen,
        last_seen=sighting.last_seen,
        sources=sighting.sources,
    )


def _interface_out(interface: Interface) -> InterfaceOut:
    # Oldest first, so an address's newest sighting is the one kept.
    sightings: list[AddressSighting] = getattr(interface, "recent_sightings", [])
    newest = {sighting.address: sighting for sighting in sightings}
    return InterfaceOut(
        id=interface.pk,
        mac=interface.mac,
        vendor=interface.vendor,
        locally_administered=interface.locally_administered,
        is_self=interface.is_self,
        shared=interface.shared_mac_id is not None,
        first_seen=interface.first_seen,
        last_seen=interface.last_seen,
        addresses=[_address_out(newest[address]) for address in sorted(newest, key=address_sort_key)],
    )


def _device_out(device: Device, now: datetime, *, heartbeat_fresh: bool) -> DeviceOut:
    interfaces = list(device.interfaces.all())
    is_host = device.is_host()
    return DeviceOut(
        id=device.pk,
        friendly_name=device.friendly_name,
        owner=_owner_out(device.owner) if device.owner is not None else None,
        category=device.category,
        notes=device.notes,
        ignored=device.ignored,
        first_seen=device.first_seen,
        last_seen=device.last_seen,
        online=device.is_online(now, heartbeat_fresh=heartbeat_fresh),
        is_host=is_host,
        addresses=list(current_addresses(interfaces, is_host=is_host)),
        interfaces=[_interface_out(interface) for interface in interfaces],
    )


def _devices(now: datetime) -> QuerySet[Device]:
    """Devices, oldest first, with what ``_device_out`` reads prefetched."""
    recent = AddressSighting.objects.filter(last_seen__gte=online_since(now)).order_by("last_seen", "pk")
    interfaces = Interface.objects.order_by("mac").prefetch_related(
        Prefetch("address_sightings", queryset=recent, to_attr="recent_sightings")
    )
    return (
        Device.objects.select_related("owner")
        .prefetch_related(Prefetch("interfaces", queryset=interfaces))
        .order_by("pk")
    )


@router.get("/devices", response=Page[DeviceOut])
def list_devices(
    request: HttpRequest,
    page: Query[PageParams],
    online: bool | None = None,
    ignored: bool | None = None,
    seen_since: Annotated[
        api_records.Instant | None,
        Query(description="Only devices last seen at or after this time (with a time zone)."),
    ] = None,
) -> Page[DeviceOut]:
    """Every device, in order of ID, including offline and ignored ones unless filtered out."""
    now = timezone.now()
    heartbeat_fresh = heartbeat_is_fresh(now)
    devices = _devices(now)
    if online is not None:
        is_online = online_devices_q(now, heartbeat_fresh=heartbeat_fresh)
        devices = devices.filter(is_online if online else ~is_online)
    if ignored is not None:
        devices = devices.filter(ignored=ignored)
    if seen_since is not None:
        devices = devices.filter(last_seen__gte=seen_since)
    items = [
        _device_out(device, now, heartbeat_fresh=heartbeat_fresh)
        for device in devices[page.offset : page.offset + page.limit]
    ]
    return Page[DeviceOut](count=devices.count(), items=items)


@router.get("/devices/{device_id}", response=DeviceOut)
def get_device(request: HttpRequest, device_id: int) -> DeviceOut:
    """One device, by its ID."""
    now = timezone.now()
    device = get_object_or_404(_devices(now), pk=device_id)
    return _device_out(device, now, heartbeat_fresh=heartbeat_is_fresh(now))


router.add_router("/", api_records.router)
