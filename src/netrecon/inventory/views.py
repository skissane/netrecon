"""The admin's custom inventory pages: "Now" and "Events" (PLAN.md §7)."""

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import admin, messages
from django.core.paginator import Paginator
from django.db.models import Count, Prefetch
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from netrecon.collector import health
from netrecon.inventory.addresses import address_sort_key
from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Device, Event, Fact, Interface, online_since

GROUP_BY_OWNER = "owner"
GROUP_BY_CATEGORY = "category"

EVENT_STATUS_UNACKNOWLEDGED = "unacknowledged"
EVENT_STATUS_ACKNOWLEDGED = "acknowledged"
EVENT_STATUS_ALL = "all"
EVENT_STATUSES = (EVENT_STATUS_UNACKNOWLEDGED, EVENT_STATUS_ACKNOWLEDGED, EVENT_STATUS_ALL)
EVENTS_PER_PAGE = 50
_VALID_EVENT_KINDS = frozenset(kind.value for kind in Event.Kind)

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


def now_page(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    group_by = GROUP_BY_CATEGORY if request.GET.get("group") == GROUP_BY_CATEGORY else GROUP_BY_OWNER
    rows, ignored_online_count = online_device_rows(now)
    groups = group_devices(rows, group_by)
    events_banner = get_events_banner()
    heartbeat = health.check_heartbeat(CollectorHeartbeat.objects.filter(pk=1).first(), now)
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
        # As often as the neighbour table, the most frequent source.
        "refresh_seconds": round(settings.NETRECON_NEIGH_INTERVAL.total_seconds()),
        "online_window_minutes": online_window_minutes,
        "rendered_at": now,
        "rendered_at_iso": format_utc_iso(now),
    }
    return TemplateResponse(request, "admin/now.html", context)


@dataclass(frozen=True)
class EventRow:
    event_id: int
    kind: str
    kind_label: str
    detail: str
    created: datetime
    created_iso: str
    acknowledged: bool
    device_id: int | None
    device_label: str
    interface_id: int | None
    interface_mac: str


def _event_row(event: Event) -> EventRow:
    device = event.device
    interface = event.interface
    device_label = ""
    if device is not None:
        device_label = device.friendly_name.strip() or f"Device {device.pk}"
    return EventRow(
        event_id=event.pk,
        kind=event.kind,
        kind_label=event.get_kind_display(),
        detail=event.detail,
        created=event.created,
        created_iso=format_utc_iso(event.created),
        acknowledged=event.acknowledged,
        device_id=device.pk if device is not None else None,
        device_label=device_label,
        interface_id=interface.pk if interface is not None else None,
        interface_mac=interface.mac if interface is not None else "",
    )


def _events_filter_params(data: Mapping[str, str]) -> tuple[str, str]:
    status = data.get("status", EVENT_STATUS_UNACKNOWLEDGED)
    if status not in EVENT_STATUSES:
        status = EVENT_STATUS_UNACKNOWLEDGED
    kind = data.get("kind", "")
    if kind not in _VALID_EVENT_KINDS:
        kind = ""
    return status, kind


def _events_query_string(status: str, kind: str) -> str:
    params: dict[str, str] = {}
    if status != EVENT_STATUS_UNACKNOWLEDGED:
        params["status"] = status
    if kind:
        params["kind"] = kind
    return urlencode(params)


def _events_redirect_url(status: str, kind: str) -> str:
    url = reverse("events")
    query = _events_query_string(status, kind)
    return f"{url}?{query}" if query else url


def events_page(request: HttpRequest) -> HttpResponse:
    status, kind = _events_filter_params(request.GET)
    queryset = Event.objects.select_related("interface", "device").order_by("-created", "-pk")
    if status == EVENT_STATUS_UNACKNOWLEDGED:
        queryset = queryset.filter(acknowledged=False)
    elif status == EVENT_STATUS_ACKNOWLEDGED:
        queryset = queryset.filter(acknowledged=True)
    if kind:
        queryset = queryset.filter(kind=kind)

    paginator = Paginator(queryset, EVENTS_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get("page"))
    rows = [_event_row(event) for event in page_obj.object_list]

    if status == EVENT_STATUS_UNACKNOWLEDGED:
        unacknowledged_count = paginator.count
    else:
        unack_qs = Event.objects.filter(acknowledged=False)
        if kind:
            unack_qs = unack_qs.filter(kind=kind)
        unacknowledged_count = unack_qs.count()

    context = {
        **admin.site.each_context(request),
        "title": "Events",
        "rows": rows,
        "page_obj": page_obj,
        "status_filter": status,
        "kind_filter": kind,
        "kind_choices": [(choice.value, str(choice.label)) for choice in Event.Kind],
        "unacknowledged_count": unacknowledged_count,
        "filter_query": _events_query_string(status, kind),
    }
    return TemplateResponse(request, "admin/events.html", context)


@require_POST
def acknowledge_event(request: HttpRequest, event_id: int) -> HttpResponse:
    event = get_object_or_404(Event, pk=event_id)
    if not event.acknowledged:
        event.acknowledged = True
        event.save(update_fields=["acknowledged"])
        messages.success(request, f"Acknowledged {event.get_kind_display().lower()} event.")
    status, kind = _events_filter_params(request.POST)
    return redirect(_events_redirect_url(status, kind))


@require_POST
def acknowledge_all_events(request: HttpRequest) -> HttpResponse:
    status, kind = _events_filter_params(request.POST)
    queryset = Event.objects.filter(acknowledged=False)
    if kind:
        queryset = queryset.filter(kind=kind)
    updated = queryset.update(acknowledged=True)
    if updated:
        noun = "event" if updated == 1 else "events"
        messages.success(request, f"Acknowledged {updated} {noun}.")
    else:
        messages.info(request, "No unacknowledged events to acknowledge.")
    return redirect(_events_redirect_url(status, kind))
