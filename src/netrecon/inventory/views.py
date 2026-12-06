"""The admin's "Now" page: devices online now, grouped by owner or category (PLAN.md §7)."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from django.conf import settings
from django.contrib import admin
from django.db.models import Count, Prefetch
from django.http import HttpRequest, HttpResponse
from django.template.response import TemplateResponse
from django.utils import timezone

from netrecon.collector import health
from netrecon.inventory.addresses import address_sort_key
from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Device, Event, Fact, Interface, online_since

# Matches the neigh source's default 60s interval.
REFRESH_SECONDS = 60

GROUP_BY_OWNER = "owner"
GROUP_BY_CATEGORY = "category"

# Fact keys useful for identifying devices (especially unnamed ones), in display priority order.
HINT_FACT_KEYS: tuple[str, ...] = ("friendly_name", "hostname", "model")


@dataclass(frozen=True)
class DeviceRow:
    device_id: int
    name: str
    is_unnamed: bool
    owner: str
    category: str
    macs: tuple[str, ...]
    vendors: tuple[str, ...]
    has_randomised_mac: bool
    addresses: tuple[str, ...]
    hints: tuple[str, ...]
    last_seen: datetime
    last_seen_iso: str


@dataclass(frozen=True)
class DeviceGroup:
    heading: str
    devices: tuple[DeviceRow, ...]
    is_unnamed: bool = False


@dataclass(frozen=True)
class HeartbeatStatus:
    status: Literal["ok", "pending", "stale"]
    age: str
    last_alive: datetime | None
    last_alive_iso: str


@dataclass(frozen=True)
class EventsBanner:
    total: int
    by_kind: tuple[tuple[str, int], ...]


def format_utc_iso(value: datetime) -> str:
    """UTC timestamp formatted for ``core/static/core/local_times.js``."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_hints(interfaces: Iterable[Interface]) -> tuple[str, ...]:
    facts_by_key: dict[str, list[str]] = {key: [] for key in HINT_FACT_KEYS}
    for interface in interfaces:
        for fact in getattr(interface, "recent_facts", ()):
            value = fact.value.strip()
            if value and fact.key in facts_by_key:
                facts_by_key[fact.key].append(value)
    hints: list[str] = []
    seen: set[str] = set()
    for key in HINT_FACT_KEYS:
        for value in facts_by_key[key]:
            folded = value.casefold()
            if folded not in seen:
                seen.add(folded)
                hints.append(value)
    return tuple(hints)


def _device_row(device: Device) -> DeviceRow:
    interfaces = list(device.interfaces.all())
    name = device.friendly_name.strip()
    macs = tuple(interface.mac for interface in interfaces)
    vendors = tuple(
        sorted({interface.vendor.strip() for interface in interfaces if interface.vendor.strip()}, key=str.casefold)
    )
    has_randomised_mac = any(interface.locally_administered for interface in interfaces)
    found_addresses = {
        sighting.address for interface in interfaces for sighting in getattr(interface, "recent_sightings", ())
    }
    addresses = tuple(sorted(found_addresses, key=address_sort_key))
    hints = _extract_hints(interfaces)
    return DeviceRow(
        device_id=device.pk,
        name=name,
        is_unnamed=not name,
        owner=device.owner.strip(),
        category=device.category.strip(),
        macs=macs,
        vendors=vendors,
        has_randomised_mac=has_randomised_mac,
        addresses=addresses,
        hints=hints,
        last_seen=device.last_seen,
        last_seen_iso=format_utc_iso(device.last_seen),
    )


def online_device_rows(now: datetime) -> tuple[list[DeviceRow], int]:
    """Return ``(rows, ignored_online_count)`` for devices online at ``now``."""
    since = online_since(now)
    recent_sightings = AddressSighting.objects.filter(last_seen__gte=since).order_by()
    recent_facts = Fact.objects.filter(last_seen__gte=since, key__in=HINT_FACT_KEYS).order_by("-last_seen", "pk")
    interfaces = Interface.objects.order_by("mac").prefetch_related(
        Prefetch("address_sightings", queryset=recent_sightings, to_attr="recent_sightings"),
        Prefetch("facts", queryset=recent_facts, to_attr="recent_facts"),
    )
    devices = Device.objects.filter(last_seen__gte=since, ignored=False).prefetch_related(
        Prefetch("interfaces", queryset=interfaces)
    )
    rows = [_device_row(device) for device in devices]
    ignored_online_count = Device.objects.filter(last_seen__gte=since, ignored=True).count()
    return rows, ignored_online_count


def group_devices(rows: Iterable[DeviceRow], group_by: str) -> list[DeviceGroup]:
    """Group ``rows`` by owner or category, with unnamed devices first."""
    by_category = group_by == GROUP_BY_CATEGORY
    unnamed: list[DeviceRow] = []
    buckets: dict[str, list[DeviceRow]] = defaultdict(list)
    unassigned: list[DeviceRow] = []

    for row in rows:
        if row.is_unnamed:
            unnamed.append(row)
            continue
        key = row.category.strip() if by_category else row.owner.strip()
        if key:
            buckets[key].append(row)
        else:
            unassigned.append(row)

    groups: list[DeviceGroup] = []
    if unnamed:
        unnamed.sort(key=lambda row: (-row.last_seen.timestamp(), row.device_id))
        groups.append(DeviceGroup(heading="Unnamed", devices=tuple(unnamed), is_unnamed=True))

    for heading in sorted(buckets, key=lambda name: (name.casefold(), name)):
        bucket = sorted(buckets[heading], key=lambda row: (row.name.casefold(), row.device_id))
        groups.append(DeviceGroup(heading=heading, devices=tuple(bucket)))

    if unassigned:
        unassigned.sort(key=lambda row: (row.name.casefold(), row.device_id))
        fallback_heading = "Uncategorised" if by_category else "Unassigned"
        groups.append(DeviceGroup(heading=fallback_heading, devices=tuple(unassigned)))

    return groups


def get_events_banner() -> EventsBanner:
    """Count unacknowledged events, broken down by kind."""
    counts_by_kind = {
        row["kind"]: int(row["count"])
        for row in Event.objects.filter(acknowledged=False).values("kind").annotate(count=Count("pk"))
    }
    by_kind: list[tuple[str, int]] = []
    for kind in Event.Kind:
        count = counts_by_kind.pop(kind.value, 0)
        if count:
            by_kind.append((str(kind.label), count))
    for raw_kind, count in sorted(counts_by_kind.items()):
        if count:
            by_kind.append((raw_kind, count))
    return EventsBanner(total=sum(count for _, count in by_kind), by_kind=tuple(by_kind))


def get_heartbeat_status(heartbeat: CollectorHeartbeat | None, now: datetime) -> HeartbeatStatus:
    """Summarise the collector heartbeat for the Now page banner."""
    if heartbeat is None:
        return HeartbeatStatus(status="pending", age="", last_alive=None, last_alive_iso="")
    age = health.format_age(heartbeat.last_alive, now)
    last_alive_iso = format_utc_iso(heartbeat.last_alive)
    status: Literal["ok", "stale"] = "stale" if now - heartbeat.last_alive > health.HEARTBEAT_MAX_AGE else "ok"
    return HeartbeatStatus(status=status, age=age, last_alive=heartbeat.last_alive, last_alive_iso=last_alive_iso)


def now_page(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    group_by = GROUP_BY_CATEGORY if request.GET.get("group") == GROUP_BY_CATEGORY else GROUP_BY_OWNER
    rows, ignored_online_count = online_device_rows(now)
    groups = group_devices(rows, group_by)
    events_banner = get_events_banner()
    heartbeat = get_heartbeat_status(CollectorHeartbeat.objects.filter(pk=1).first(), now)
    online_window_minutes = max(1, round(settings.NETRECON_ONLINE_WINDOW.total_seconds() / 60))
    context = {
        **admin.site.each_context(request),
        "title": "Now",
        "groups": groups,
        "group_by": group_by,
        "device_count": len(rows),
        "ignored_online_count": ignored_online_count,
        "events_banner": events_banner,
        "heartbeat": heartbeat,
        "refresh_seconds": REFRESH_SECONDS,
        "online_window_minutes": online_window_minutes,
        "rendered_at": now,
        "rendered_at_iso": format_utc_iso(now),
    }
    return TemplateResponse(request, "admin/now.html", context)
