"""Custom admin views for the inventory: "Now", Device detail and Events (PLAN.md §7)."""

import contextlib
import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import admin, messages
from django.core.paginator import Paginator
from django.db.models import Count, F, Max, Prefetch, Window
from django.db.models.functions import RowNumber
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers, patch_vary_headers
from django.views.decorators.http import require_POST

from netrecon.collector import health, ingest
from netrecon.collector.sources import nmap
from netrecon.core.durations import format_duration
from netrecon.inventory.addresses import Scope, address_scope, address_sort_key
from netrecon.inventory.models import (
    Activity,
    AdbTarget,
    AddressSighting,
    AiUsageTarget,
    CastStatus,
    CollectorHeartbeat,
    Device,
    Event,
    Fact,
    Interface,
    ScanRequest,
    ScanRun,
    heartbeat_is_fresh,
    online_devices_q,
    online_since,
)
from netrecon.inventory.shared import can_unmark, is_home_appearance
from netrecon.inventory.shared_hints import shared_mac_hints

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

# Bounds for the Cast history and device detail pages.
CAST_HISTORY_PER_DEVICE = 10
ACTIVITY_LIMIT = 50
TIMELINE_LIMIT = 200
MIN_BAR_WIDTH_PCT = 1.0

_PLAYER_STATE_LABELS: dict[str, str] = {choice.value: str(choice.label) for choice in CastStatus.PlayerState}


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
    is_host: bool = False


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


def current_addresses(interfaces: Iterable[Interface], *, is_host: bool) -> tuple[str, ...]:
    """The addresses in the interfaces' prefetched ``recent_sightings``, or for the host
    its configured ones if there are none."""
    found = {sighting.address for interface in interfaces for sighting in getattr(interface, "recent_sightings", ())}
    if is_host and not found and settings.NETRECON_HOST_IPS:
        found = {str(ip) for ip in settings.NETRECON_HOST_IPS}
    return tuple(sorted(found, key=address_sort_key))


def _device_row(device: Device) -> DeviceRow:
    interfaces = list(device.interfaces.all())
    is_host = device.is_host()
    name = device.friendly_name.strip()
    is_unnamed = not name
    if is_host and not name:
        name = "This machine"
        is_unnamed = False
    macs = tuple(interface.mac for interface in interfaces)
    vendors = tuple(
        sorted({interface.vendor.strip() for interface in interfaces if interface.vendor.strip()}, key=str.casefold)
    )
    has_randomised_mac = any(interface.locally_administered for interface in interfaces)
    addresses = current_addresses(interfaces, is_host=is_host)
    hints = _extract_hints(interfaces)
    return DeviceRow(
        device_id=device.pk,
        name=name,
        is_unnamed=is_unnamed,
        owner=device.owner.name if device.owner is not None else "",
        category=device.category.strip(),
        macs=macs,
        vendors=vendors,
        has_randomised_mac=has_randomised_mac,
        addresses=addresses,
        hints=hints,
        last_seen=device.last_seen,
        last_seen_iso=format_utc_iso(device.last_seen),
        is_host=is_host,
    )


def online_device_rows(now: datetime, *, heartbeat_fresh: bool | None = None) -> tuple[list[DeviceRow], int]:
    """Return ``(rows, ignored_online_count)`` for devices online at ``now``."""
    since = online_since(now)
    online_q = online_devices_q(now, heartbeat_fresh=heartbeat_fresh)
    recent_sightings = AddressSighting.objects.filter(last_seen__gte=since).order_by()
    recent_facts = Fact.objects.filter(last_seen__gte=since, key__in=HINT_FACT_KEYS).order_by("-last_seen", "pk")
    interfaces = Interface.objects.order_by("mac").prefetch_related(
        Prefetch("address_sightings", queryset=recent_sightings, to_attr="recent_sightings"),
        Prefetch("facts", queryset=recent_facts, to_attr="recent_facts"),
    )
    devices = (
        Device.objects.filter(online_q, ignored=False)
        .select_related("owner")
        .prefetch_related(Prefetch("interfaces", queryset=interfaces))
    )
    rows = [_device_row(device) for device in devices]
    ignored_online_count = Device.objects.filter(online_q, ignored=True).count()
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


def _live_page(
    request: HttpRequest, name: str, *, title: str, interval: timedelta, context: dict[str, object]
) -> HttpResponse:
    """``admin/<name>.html``, or only its ``_<name>_body.html`` for the htmx polls it makes every ``interval``."""
    if request.headers.get("HX-Request") == "true":
        template = f"admin/_{name}_body.html"
    else:
        template = f"admin/{name}.html"
        context = {
            **admin.site.each_context(request),
            "title": title,
            "refresh_seconds": max(1, round(interval.total_seconds())),
            **context,
        }
    response = TemplateResponse(request, template, context)
    patch_vary_headers(response, ("HX-Request",))
    return response


def now_page(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    group_by = GROUP_BY_CATEGORY if request.GET.get("group") == GROUP_BY_CATEGORY else GROUP_BY_OWNER
    heartbeat_row = CollectorHeartbeat.objects.filter(pk=1).first()
    heartbeat_fresh = heartbeat_row is not None and heartbeat_row.is_fresh(now)
    rows, ignored_online_count = online_device_rows(now, heartbeat_fresh=heartbeat_fresh)
    groups = group_devices(rows, group_by)
    events_banner = get_events_banner()
    heartbeat = health.check_heartbeat(heartbeat_row, now)
    online_window_minutes = max(1, round(settings.NETRECON_ONLINE_WINDOW.total_seconds() / 60))
    context: dict[str, object] = {
        "groups": groups,
        "group_by": group_by,
        "device_count": len(rows),
        "ignored_online_count": ignored_online_count,
        "events_banner": events_banner,
        "heartbeat": heartbeat,
        "online_window_minutes": online_window_minutes,
        "rendered_at": now,
        "rendered_at_iso": format_utc_iso(now),
    }
    # As often as the neighbour table, the most frequent source.
    return _live_page(request, "now", title="Now", interval=settings.NETRECON_NEIGH_INTERVAL, context=context)


@dataclass(frozen=True)
class CastRow:
    device_id: int
    interface_mac: str
    name: str
    is_unnamed: bool
    reachable: bool
    is_active: bool
    is_quiet: bool
    app_name: str
    player_state: str
    player_state_label: str
    title: str
    subtitle: str
    polled_at: datetime
    polled_at_iso: str
    freshness_label: str
    last_reachable_at: datetime | None
    last_reachable_at_iso: str
    last_error: str


def _cast_display_name(status: CastStatus) -> tuple[str, bool]:
    device_name = status.interface.device.friendly_name.strip()
    if device_name:
        return device_name, False
    for fact in getattr(status.interface, "cast_friendly_names", ()):
        value = fact.value.strip()
        if value:
            return value, False
    return "", True


def cast_rows(now: datetime) -> tuple[list[CastRow], int]:
    """Return ``(rows, ignored_count)`` for tracked Cast devices at ``now``."""
    friendly_name_facts = Fact.objects.filter(key="friendly_name").order_by("-last_seen", "-pk")
    statuses = (
        CastStatus.objects.filter(interface__device__ignored=False)
        .select_related("interface", "interface__device")
        .prefetch_related(Prefetch("interface__facts", queryset=friendly_name_facts, to_attr="cast_friendly_names"))
    )
    rows: list[CastRow] = []
    for status in statuses:
        name, is_unnamed = _cast_display_name(status)
        quiet = not status.reachable or CastStatus.is_quiet(status.app_id, status.app_name, status.player_state)
        is_active = status.reachable and not quiet
        is_quiet = status.reachable and quiet
        state_label = "Unreachable" if not status.reachable else str(status.get_player_state_display())
        rows.append(
            CastRow(
                device_id=status.interface.device_id,
                interface_mac=status.interface.mac,
                name=name,
                is_unnamed=is_unnamed,
                reachable=status.reachable,
                is_active=is_active,
                is_quiet=is_quiet,
                app_name=status.app_name,
                player_state=status.player_state,
                player_state_label=state_label,
                title=status.title,
                subtitle=status.subtitle,
                polled_at=status.polled_at,
                polled_at_iso=format_utc_iso(status.polled_at),
                freshness_label=f"{format_duration(now - status.polled_at, whole_seconds=True)} ago",
                last_reachable_at=status.last_reachable_at,
                last_reachable_at_iso=format_utc_iso(status.last_reachable_at) if status.last_reachable_at else "",
                last_error=status.last_error,
            )
        )
    rows.sort(
        key=lambda row: (
            not row.is_active,
            not row.reachable,
            "\uffff" if row.is_unnamed else row.name.casefold(),
            row.device_id,
            row.interface_mac,
        )
    )
    ignored_count = CastStatus.objects.filter(interface__device__ignored=True).count()
    return rows, ignored_count


@dataclass(frozen=True)
class CastHistoryEntry:
    app_name: str
    title: str
    subtitle: str
    player_state: str
    player_state_label: str
    start: datetime
    start_iso: str
    end: datetime | None
    end_iso: str
    is_ongoing: bool
    duration_label: str


@dataclass(frozen=True)
class CastDeviceHistory:
    device_id: int
    name: str
    is_unnamed: bool
    entries: tuple[CastHistoryEntry, ...]


def _str_field(data: object, key: str) -> str:
    if not isinstance(data, Mapping):
        return ""
    value = data.get(key)
    return value.strip() if isinstance(value, str) else ""


def cast_history(rows: Sequence[CastRow], now: datetime) -> list[CastDeviceHistory]:
    """Return recent Cast play history grouped per device in the order of ``rows``."""
    devices_in_order: list[tuple[int, str, bool]] = []
    seen_devices: set[int] = set()
    for row in rows:
        if row.device_id not in seen_devices:
            seen_devices.add(row.device_id)
            devices_in_order.append((row.device_id, row.name, row.is_unnamed))
    if not devices_in_order:
        return []

    activities = (
        Activity.objects.filter(source=Activity.Source.CAST, device_id__in=seen_devices)
        .annotate(row=Window(RowNumber(), partition_by=[F("device_id")], order_by=[F("start").desc(), F("pk").desc()]))
        .filter(row__lte=CAST_HISTORY_PER_DEVICE)
        .order_by("-start", "-pk")
    )

    by_device: dict[int, list[CastHistoryEntry]] = defaultdict(list)
    for activity in activities:
        bucket = by_device[activity.device_id]
        app_name = _str_field(activity.data, "app_name") or activity.subject
        player_state = _str_field(activity.data, "player_state")
        player_state_label = _PLAYER_STATE_LABELS.get(player_state, player_state)
        bucket.append(
            CastHistoryEntry(
                app_name=app_name,
                title=_str_field(activity.data, "title"),
                subtitle=_str_field(activity.data, "subtitle"),
                player_state=player_state,
                player_state_label=player_state_label,
                start=activity.start,
                start_iso=format_utc_iso(activity.start),
                end=activity.end,
                end_iso=format_utc_iso(activity.end) if activity.end is not None else "",
                is_ongoing=activity.end is None,
                duration_label=format_duration(activity.duration(now), whole_seconds=True),
            )
        )

    return [
        CastDeviceHistory(
            device_id=device_id,
            name=name,
            is_unnamed=is_unnamed,
            entries=tuple(by_device[device_id]),
        )
        for device_id, name, is_unnamed in devices_in_order
        if by_device.get(device_id)
    ]


def cast_page(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    heartbeat_row = CollectorHeartbeat.objects.filter(pk=1).first()
    heartbeat = health.check_heartbeat(heartbeat_row, now)
    rows, ignored_count = cast_rows(now)
    history = cast_history(rows, now)
    active_count = sum(1 for row in rows if row.is_active)
    unreachable_count = sum(1 for row in rows if not row.reachable)
    context: dict[str, object] = {
        "rows": rows,
        "history": history,
        "device_count": len(rows),
        "active_count": active_count,
        "unreachable_count": unreachable_count,
        "ignored_count": ignored_count,
        "heartbeat": heartbeat,
        "rendered_at": now,
        "rendered_at_iso": format_utc_iso(now),
    }
    return _live_page(request, "cast", title="Cast", interval=settings.NETRECON_CAST_INTERVAL, context=context)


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
        messages.success(request, "Acknowledged 1 event.")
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
        messages.info(request, "Nothing to acknowledge.")
    return redirect(_events_redirect_url(status, kind))


@dataclass(frozen=True)
class InterfaceRow:
    id: int
    mac: str
    vendor: str
    locally_administered: bool
    is_self: bool
    first_seen: datetime
    first_seen_iso: str
    last_seen: datetime
    last_seen_iso: str
    can_split: bool
    # "home" or "shared" for an appearance of a shared MAC.
    shared: str = ""
    active: bool = False
    shared_mac_id: int | None = None
    can_mark_shared: bool = False
    can_unmark: bool = False
    hint: tuple[str, ...] = ()


@dataclass(frozen=True)
class TimelineSegment:
    left_pct: float
    width_pct: float


@dataclass(frozen=True)
class TimelineEntry:
    """One address on one interface, with a bar segment per sighting."""

    address: str
    family: int
    scope_label: str
    mac: str
    sources: tuple[str, ...]
    first_seen: datetime
    first_seen_iso: str
    last_seen: datetime
    last_seen_iso: str
    duration_label: str
    sighting_count: int
    segments: tuple[TimelineSegment, ...]


@dataclass(frozen=True)
class AddressTimeline:
    entries: tuple[TimelineEntry, ...]
    span_start: datetime | None
    span_start_iso: str
    span_end: datetime | None
    span_end_iso: str
    truncated: bool = False


@dataclass(frozen=True)
class FactRow:
    key: str
    value: str
    mac: str
    first_seen: datetime
    first_seen_iso: str
    last_seen: datetime
    last_seen_iso: str


@dataclass(frozen=True)
class FactSourceGroup:
    source: str
    facts: tuple[FactRow, ...]


@dataclass(frozen=True)
class ActivityRow:
    source: str
    source_label: str
    subject: str
    title: str
    subtitle: str
    detail: str
    state_label: str
    start: datetime
    start_iso: str
    end: datetime | None
    end_iso: str
    is_ongoing: bool
    duration_label: str


def _activity_row(activity: Activity, now: datetime) -> ActivityRow:
    title = _str_field(activity.data, "title")
    subtitle = _str_field(activity.data, "subtitle")
    detail = activity.detail()
    state_label = activity.state_label()
    return ActivityRow(
        source=activity.source,
        source_label=str(activity.get_source_display()),
        subject=activity.subject,
        title=title,
        subtitle=subtitle,
        detail=detail,
        state_label=state_label,
        start=activity.start,
        start_iso=format_utc_iso(activity.start),
        end=activity.end,
        end_iso=format_utc_iso(activity.end) if activity.end is not None else "",
        is_ongoing=activity.end is None,
        duration_label=format_duration(activity.duration(now), whole_seconds=True),
    )


@dataclass(frozen=True)
class ScanRunRow:
    id: int
    source: str
    started: datetime
    started_iso: str
    finished: datetime | None
    finished_iso: str
    duration_label: str
    status: str
    status_label: str
    observation_count: int
    new_interface_count: int


@dataclass(frozen=True)
class NmapTarget:
    address: str
    interface_id: int
    interface_mac: str
    family: int
    scope_label: str
    last_seen: datetime


@dataclass(frozen=True)
class NmapRequestRow:
    id: int
    target: str
    profile: str
    profile_label: str
    status: str
    status_label: str
    requested_by: str
    created: datetime
    created_iso: str
    started: datetime | None
    started_iso: str
    finished: datetime | None
    finished_iso: str
    duration_label: str
    result_summary: str
    scan_run_id: int | None


_NMAP_SCOPE_PRIORITY: dict[Scope, int] = {
    Scope.GLOBAL: 1,
    Scope.ULA: 2,
    Scope.LINK_LOCAL: 3,
}
_VALID_NMAP_PROFILES = frozenset(choice.value for choice in ScanRequest.Profile)
NMAP_REQUEST_HISTORY_LIMIT = 10


def _scannable_targets(device: Device, *, sightings: Sequence[AddressSighting] | None = None) -> list[NmapTarget]:
    """Return ``device``'s scannable LAN IP addresses seen within the online
    window, best target first. Older addresses may belong to another device by
    now, and nmap reports no MAC for IPv6 targets."""
    cutoff = online_since()
    if sightings is None:
        sightings = list(
            AddressSighting.objects.filter(interface__device=device, interface__is_self=False, last_seen__gte=cutoff)
            .select_related("interface")
            .order_by("-last_seen", "-pk")
        )
    allowed_networks = settings.NETRECON_LAN_SUBNETS
    host_ips = settings.NETRECON_HOST_IPS
    by_ip: dict[ipaddress.IPv4Address | ipaddress.IPv6Address, NmapTarget] = {}
    for sighting in sightings:
        if sighting.interface.is_self or sighting.last_seen < cutoff:
            continue
        with contextlib.suppress(ValueError):
            ip = nmap.validate_target(sighting.address, allowed_networks, host_ips=host_ips)
            if ip in by_ip:
                continue
            by_ip[ip] = NmapTarget(
                address=str(ip),
                interface_id=sighting.interface_id,
                interface_mac=sighting.interface.mac,
                family=ip.version,
                scope_label=str(sighting.get_scope_display()),
                last_seen=sighting.last_seen,
            )

    def sort_key(item: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, NmapTarget]) -> tuple[int, float, str]:
        ip, target = item
        priority = 0 if ip.version == 4 else _NMAP_SCOPE_PRIORITY.get(address_scope(ip), 4)
        return (priority, -target.last_seen.timestamp(), target.address)

    return [target for _ip, target in sorted(by_ip.items(), key=sort_key)]


def _host_scan_target(device: Device) -> NmapTarget | None:
    """The single bridge-scan target for the host device, or ``None`` if
    ``NETRECON_HOST_MACS`` is unset or has no matching interface."""
    primary_mac = ingest.host_primary_mac(settings.NETRECON_HOST_MACS)
    if primary_mac is None:
        return None
    iface = (
        device.interfaces.filter(mac=primary_mac).first()
        or device.interfaces.filter(is_self=True).order_by("mac").first()
    )
    if iface is None:
        return None
    return NmapTarget(
        address=nmap.HOST_TARGET,
        interface_id=iface.pk,
        interface_mac=iface.mac,
        family=4,
        scope_label="Docker bridge",
        last_seen=iface.last_seen,
    )


@require_POST
def request_device_scan(request: HttpRequest, device_id: int) -> HttpResponse:
    """Queue an on-demand nmap scan for ``device`` (LAN IP, or bridge gateway for this machine)."""
    device = get_object_or_404(Device, pk=device_id)
    if not heartbeat_is_fresh():
        messages.warning(request, "collector down")
        return redirect(device.get_absolute_url())

    if device.is_host():
        host_target = _host_scan_target(device)
        targets = [host_target] if host_target is not None else []
    else:
        targets = _scannable_targets(device)
    targets_by_address = {t.address: t for t in targets}
    raw_target = request.POST.get("target", "").strip()
    if not raw_target and len(targets) == 1:
        chosen = targets[0]
    else:
        chosen_opt = targets_by_address.get(raw_target)
        if chosen_opt is None:
            messages.warning(request, f"not scannable: {raw_target or '(none)'}")
            return redirect(device.get_absolute_url())
        chosen = chosen_opt

    profile = request.POST.get("profile", "").strip() or ScanRequest.Profile.STANDARD
    if profile not in _VALID_NMAP_PROFILES:
        messages.warning(request, f"unknown profile: {profile}")
        return redirect(device.get_absolute_url())

    label = "this machine" if chosen.address == nmap.HOST_TARGET else chosen.address
    if ScanRequest.objects.filter(
        source=nmap.SOURCE,
        target=chosen.address,
        status__in=(ScanRequest.Status.PENDING, ScanRequest.Status.RUNNING),
    ).exists():
        messages.info(request, f"already queued: nmap {label}")
        return redirect(device.get_absolute_url())

    ScanRequest.objects.create(
        source=nmap.SOURCE,
        target=chosen.address,
        profile=profile,
        device=device,
        interface_id=chosen.interface_id,
        status=ScanRequest.Status.PENDING,
        requested_by=request.user.get_username(),
        created=timezone.now(),
    )
    messages.success(request, f"queued nmap {label}")
    return redirect(device.get_absolute_url())


def _nmap_request_rows(device: Device, now: datetime) -> tuple[tuple[NmapRequestRow, ...], bool]:
    """The device's latest on-demand nmap requests, and whether any is still queued or running."""
    recent_nmap = list(
        ScanRequest.objects.filter(device=device, source=nmap.SOURCE)
        .select_related("scan_run")
        .order_by("-created", "-pk")[:NMAP_REQUEST_HISTORY_LIMIT]
    )
    rows = tuple(
        NmapRequestRow(
            id=req.pk,
            target="this machine" if req.target == nmap.HOST_TARGET else req.target,
            profile=req.profile,
            profile_label=str(req.get_profile_display()) if req.profile else str(ScanRequest.Profile.STANDARD.label),
            status=req.status,
            status_label=str(req.get_status_display()),
            requested_by=req.requested_by,
            created=req.created,
            created_iso=format_utc_iso(req.created),
            started=req.started,
            started_iso=format_utc_iso(req.started) if req.started is not None else "",
            finished=req.finished,
            finished_iso=format_utc_iso(req.finished) if req.finished is not None else "",
            duration_label=req.duration_label(now),
            result_summary=req.result_summary,
            scan_run_id=req.scan_run_id,
        )
        for req in recent_nmap
    )
    active = any(req.status in (ScanRequest.Status.PENDING, ScanRequest.Status.RUNNING) for req in recent_nmap)
    return rows, active


def device_scans_partial(request: HttpRequest, device_id: int) -> HttpResponse:
    """The device page's nmap scans table, polled by htmx while a scan is queued
    or running; once none is, the whole page reloads to show the new facts."""
    device = get_object_or_404(Device, pk=device_id)
    now = timezone.now()
    nmap_requests, active = _nmap_request_rows(device, now)
    if not active:
        response = HttpResponse(status=204, headers={"HX-Refresh": "true"})
    else:
        context = {
            "device": device,
            "nmap_requests": nmap_requests,
            "has_active_nmap_scan": active,
            "nmap_refresh_seconds": _nmap_refresh_seconds(),
        }
        response = TemplateResponse(request, "admin/_device_nmap_scans.html", context)
    add_never_cache_headers(response)
    return response


def _nmap_refresh_seconds() -> int:
    return max(1, round(settings.NETRECON_NMAP_POLL_INTERVAL.total_seconds()))


def _segment(first_seen: datetime, last_seen: datetime, span_start: datetime, total_seconds: float) -> TimelineSegment:
    if total_seconds <= 0:
        return TimelineSegment(left_pct=0.0, width_pct=100.0)
    start_offset = (first_seen - span_start).total_seconds()
    dur_seconds = max(0.0, (last_seen - first_seen).total_seconds())
    raw_left = max(0.0, min(100.0, (start_offset / total_seconds) * 100.0))
    raw_width = max(MIN_BAR_WIDTH_PCT, min(100.0, (dur_seconds / total_seconds) * 100.0))
    left_pct = round(min(raw_left, 100.0 - raw_width), 3)
    width_pct = round(min(raw_width, 100.0 - left_pct), 3)
    return TimelineSegment(left_pct=left_pct, width_pct=width_pct)


def build_address_timeline(sightings: Sequence[AddressSighting], *, truncated: bool = False) -> AddressTimeline:
    """Compute timeline rows for ``sightings``: one per address and interface.

    Rows keep the order in which their address first appears in ``sightings``,
    and each sighting becomes one bar segment of its row.
    """
    if not sightings:
        return AddressTimeline(
            entries=(),
            span_start=None,
            span_start_iso="",
            span_end=None,
            span_end_iso="",
            truncated=truncated,
        )

    span_start = min(s.first_seen for s in sightings)
    span_end = max(s.last_seen for s in sightings)
    total_seconds = (span_end - span_start).total_seconds()

    groups: dict[tuple[int, str], list[AddressSighting]] = {}
    for sighting in sightings:
        groups.setdefault((sighting.interface_id, sighting.address), []).append(sighting)

    entries: list[TimelineEntry] = []
    for group in groups.values():
        group.sort(key=lambda s: s.first_seen)
        first = group[0]
        first_seen = first.first_seen
        last_seen = max(s.last_seen for s in group)
        seen_for = sum((s.last_seen - s.first_seen for s in group), timedelta(0))
        entries.append(
            TimelineEntry(
                address=first.address,
                family=first.family,
                scope_label=str(first.get_scope_display()),
                mac=first.interface.mac,
                sources=tuple(sorted({str(source) for s in group for source in s.sources})),
                first_seen=first_seen,
                first_seen_iso=format_utc_iso(first_seen),
                last_seen=last_seen,
                last_seen_iso=format_utc_iso(last_seen),
                duration_label=format_duration(seen_for, whole_seconds=True),
                sighting_count=len(group),
                segments=tuple(_segment(s.first_seen, s.last_seen, span_start, total_seconds) for s in group),
            )
        )

    return AddressTimeline(
        entries=tuple(entries),
        span_start=span_start,
        span_start_iso=format_utc_iso(span_start),
        span_end=span_end,
        span_end_iso=format_utc_iso(span_end),
        truncated=truncated,
    )


def group_facts_by_source(facts: Iterable[Fact]) -> list[FactSourceGroup]:
    """Group ``facts`` by source, sorted case-insensitively by source name."""
    buckets: dict[str, list[FactRow]] = defaultdict(list)
    for fact in facts:
        buckets[fact.source].append(
            FactRow(
                key=fact.key,
                value=fact.value,
                mac=fact.interface.mac,
                first_seen=fact.first_seen,
                first_seen_iso=format_utc_iso(fact.first_seen),
                last_seen=fact.last_seen,
                last_seen_iso=format_utc_iso(fact.last_seen),
            )
        )
    return [
        FactSourceGroup(source=source, facts=tuple(buckets[source]))
        for source in sorted(buckets, key=lambda name: (name.casefold(), name))
    ]


def _shared_fields(interface: Interface, *, is_host: bool) -> dict[str, Any]:
    shared = interface.shared_mac
    if shared is None:
        return {"can_mark_shared": not interface.is_self and not is_host}
    return {
        "shared": "home" if shared.home_device_id == interface.device_id else "shared",
        "active": shared.active_id == interface.pk,
        "shared_mac_id": shared.pk,
        "can_unmark": can_unmark(shared),
    }


def device_detail_page(request: HttpRequest, device_id: int) -> HttpResponse:
    now = timezone.now()
    device = get_object_or_404(Device.objects.select_related("owner", "adb_target"), pk=device_id)
    interfaces = list(
        Interface.objects.filter(device=device).select_related("shared_mac").order_by("-last_seen", "mac")
    )
    is_host = device.is_host()
    hints = {hint.interface.pk: hint.signals for hint in shared_mac_hints([device])}
    interface_rows = tuple(
        InterfaceRow(
            id=interface.pk,
            mac=interface.mac,
            vendor=interface.vendor,
            locally_administered=interface.locally_administered,
            is_self=interface.is_self,
            first_seen=interface.first_seen,
            first_seen_iso=format_utc_iso(interface.first_seen),
            last_seen=interface.last_seen,
            last_seen_iso=format_utc_iso(interface.last_seen),
            can_split=len(interfaces) > 1 and not (is_host and interface.is_self) and not is_home_appearance(interface),
            **_shared_fields(interface, is_host=is_host),
            hint=hints.get(interface.pk, ()),
        )
        for interface in interfaces
    )

    raw_sightings = list(
        AddressSighting.objects.filter(interface__device=device)
        .select_related("interface")
        .order_by("-last_seen", "-first_seen", "pk")[: TIMELINE_LIMIT + 1]
    )
    truncated = len(raw_sightings) > TIMELINE_LIMIT
    timeline = build_address_timeline(raw_sightings[:TIMELINE_LIMIT], truncated=truncated)

    facts = (
        Fact.objects.filter(interface__device=device)
        .select_related("interface")
        .order_by("source", "key", "-last_seen", "pk")
    )
    fact_groups = group_facts_by_source(facts)

    raw_activities = list(Activity.objects.filter(device=device).order_by("-start", "-pk")[: ACTIVITY_LIMIT + 1])
    activities_truncated = len(raw_activities) > ACTIVITY_LIMIT
    activities = tuple(_activity_row(activity, now) for activity in raw_activities[:ACTIVITY_LIMIT])

    # The latest run from each source that saw the device: the neighbour table
    # runs every minute and would otherwise fill the list.
    latest = (
        ScanRun.objects.filter(interfaces__device=device).values("source").annotate(latest=Max("pk")).values("latest")
    )
    runs = ScanRun.objects.filter(pk__in=latest).order_by("source")
    scan_runs = tuple(
        ScanRunRow(
            id=run.pk,
            source=run.source,
            started=run.started,
            started_iso=format_utc_iso(run.started),
            finished=run.finished,
            finished_iso=format_utc_iso(run.finished) if run.finished is not None else "",
            duration_label=run.duration_label(now),
            status=run.status,
            status_label=str(run.get_status_display()),
            observation_count=run.observation_count,
            new_interface_count=run.new_interface_count,
        )
        for run in runs
    )

    collector_alive = heartbeat_is_fresh(now)
    if is_host:
        host_target = _host_scan_target(device)
        nmap_targets = [host_target] if host_target is not None else []
    else:
        nmap_targets = _scannable_targets(device, sightings=None if truncated else raw_sightings)
    nmap_profiles = [(choice.value, str(choice.label)) for choice in ScanRequest.Profile]
    nmap_requests, has_active_nmap_scan = _nmap_request_rows(device, now)
    can_scan_device = bool(nmap_targets) and collector_alive
    adb_target: AdbTarget | None = getattr(device, "adb_target", None)
    has_ai_usage = AiUsageTarget.objects.filter(device=device).exists()

    friendly = device.friendly_name.strip()
    if friendly:
        display_name = friendly
        is_unnamed = False
    elif is_host:
        display_name = "This machine"
        is_unnamed = False
    else:
        display_name = "(unnamed)"
        is_unnamed = True
    context = {
        **admin.site.each_context(request),
        "title": display_name,
        "device": device,
        "display_name": display_name,
        "is_unnamed": is_unnamed,
        "is_host": is_host,
        "is_online": device.is_online(now, heartbeat_fresh=collector_alive),
        "first_seen_iso": format_utc_iso(device.first_seen),
        "last_seen_iso": format_utc_iso(device.last_seen),
        "interfaces": interface_rows,
        "has_multiple_interfaces": len(interface_rows) > 1,
        "can_split": any(row.can_split for row in interface_rows)
        and request.user.has_perms(("inventory.change_device", "inventory.add_device")),
        "can_share": request.user.has_perms(
            ("inventory.change_device", "inventory.add_device", "inventory.delete_device")
        ),
        "timeline": timeline,
        "timeline_limit": TIMELINE_LIMIT,
        "fact_groups": fact_groups,
        "activities": activities,
        "activities_truncated": activities_truncated,
        "activity_limit": ACTIVITY_LIMIT,
        "scan_runs": scan_runs,
        "collector_alive": collector_alive,
        "nmap_targets": nmap_targets,
        "nmap_profiles": nmap_profiles,
        "nmap_requests": nmap_requests,
        "has_active_nmap_scan": has_active_nmap_scan,
        "nmap_refresh_seconds": _nmap_refresh_seconds(),
        "can_scan_device": can_scan_device,
        "has_ai_usage": has_ai_usage,
        "adb_target": adb_target,
        "adb_last_success_iso": (
            format_utc_iso(adb_target.last_success_at)
            if adb_target is not None and adb_target.last_success_at is not None
            else ""
        ),
    }
    return TemplateResponse(request, "admin/device_detail.html", context)
