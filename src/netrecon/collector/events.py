"""Event rules raised by the collector (PLAN.md sections 5 and 6).

Pure helpers live alongside the database checks so the prefix matching logic can
be tested directly without Django.
"""

import ipaddress
import logging
from collections.abc import Iterable
from datetime import datetime, timedelta

from django.conf import settings
from django.db.models import Count, Max, Q
from django.utils import timezone

from netrecon.inventory.addresses import IPAddress, Scope, address_scope, address_sort_key
from netrecon.inventory.models import AddressSighting, Event, Interface, ScanRun

logger = logging.getLogger(__name__)


def report_collector_error(detail: str, *, now: datetime | None = None) -> Event | None:
    """Log ``detail`` and raise a collector_error Event for it, unless the same
    one is already waiting to be acknowledged."""
    logger.error("%s", detail)
    kind = Event.Kind.COLLECTOR_ERROR
    if Event.objects.filter(kind=kind, detail=detail, acknowledged=False).exists():
        return None
    return Event.objects.create(kind=kind, detail=detail, created=now or timezone.now())


def mismatched_prefixes(
    configured: ipaddress.IPv6Network, addresses: Iterable[IPAddress]
) -> list[ipaddress.IPv6Network]:
    """Global IPv6 prefixes (at ``configured.prefixlen``) among ``addresses``
    that fall outside ``configured``, sorted and deduplicated."""
    prefixes: set[ipaddress.IPv6Network] = set()
    for address in addresses:
        if not isinstance(address, ipaddress.IPv6Address):
            continue
        if address.is_multicast or address.is_loopback or address.is_unspecified:
            continue
        # Use address_scope() rather than address.is_global: RFC 3849
        # documentation space (2001:db8::/32) has is_global == False.
        if address_scope(address) != Scope.GLOBAL:
            continue
        if address not in configured:
            prefixes.add(ipaddress.IPv6Network((address, configured.prefixlen), strict=False))
    return sorted(prefixes)


def check_prefix_mismatch(
    configured: ipaddress.IPv6Network | None,
    addresses: Iterable[IPAddress],
    *,
    now: datetime | None = None,
) -> list[Event]:
    """Raise a prefix_mismatch Event for each global IPv6 prefix among
    ``addresses`` that differs from ``configured``."""
    if configured is None:
        return []
    created_at = now or timezone.now()
    created: list[Event] = []
    for prefix in mismatched_prefixes(configured, addresses):
        detail = f"{prefix} not in NETRECON_LAN_SUBNET6 ({configured}); run install.py --reconfigure"
        if Event.objects.filter(kind=Event.Kind.PREFIX_MISMATCH, detail=detail, acknowledged=False).exists():
            continue
        logger.warning("%s", detail)
        created.append(Event.objects.create(kind=Event.Kind.PREFIX_MISMATCH, detail=detail, created=created_at))
    return created


def _format_window(window: timedelta) -> str:
    total_seconds = round(window.total_seconds())
    if total_seconds % 3600 == 0:
        hours = total_seconds // 3600
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    if total_seconds % 60 == 0:
        minutes = total_seconds // 60
        return f"{minutes} minute" if minutes == 1 else f"{minutes} minutes"
    return str(window)


def _ipv6_only_interfaces(cutoff: datetime, recent: datetime) -> dict[int, datetime | None]:
    """When each non-self interface seen over IPv6 at ``cutoff`` and since
    ``recent``, and not over IPv4 since ``cutoff``, was last seen over IPv4, if
    ever. Keyed by ID.

    Requiring a sighting at ``cutoff`` skips a device back from more than a
    window away, whose IPv6 is often seen before its IPv4."""
    v6 = Q(family=AddressSighting.Family.IPV6)
    v4 = Q(family=AddressSighting.Family.IPV4)
    aggregates = (
        AddressSighting.objects.filter(interface__is_self=False)
        .values("interface_id")
        .annotate(
            v6_at_cutoff=Count("pk", filter=v6 & Q(first_seen__lte=cutoff, last_seen__gte=cutoff)),
            v6_last=Max("last_seen", filter=v6),
            v4_last=Max("last_seen", filter=v4),
        )
        .filter(v6_at_cutoff__gt=0, v6_last__gte=recent)
    )
    qualifying: dict[int, datetime | None] = {}
    for row in aggregates:
        v4_last: datetime | None = row["v4_last"]
        if v4_last is not None and v4_last >= cutoff:
            continue
        qualifying[int(row["interface_id"])] = v4_last
    return qualifying


def _ipv6_only_reported(interface: Interface, v4_last: datetime | None) -> bool:
    """Whether the interface's current spell without IPv4 has an Event already, or an older one awaits a look."""
    latest = Event.objects.filter(kind=Event.Kind.IPV6_ONLY, interface=interface).order_by("-created", "-pk").first()
    if latest is None:
        return False
    return not latest.acknowledged or v4_last is None or latest.created >= v4_last


def check_ipv6_only(*, now: datetime | None = None, window: timedelta | None = None) -> list[Event]:
    """Raise an ipv6_only Event for each non-self interface seen over IPv6 at
    the start of ``window`` and within the online window, without any IPv4
    sighting in ``window``."""
    current = now or timezone.now()
    effective_window = settings.NETRECON_IPV6_ONLY_WINDOW if window is None else window
    cutoff = current - effective_window
    qualifying = _ipv6_only_interfaces(cutoff, current - settings.NETRECON_ONLINE_WINDOW)
    if not qualifying:
        return []

    window_label = _format_window(effective_window)
    created: list[Event] = []
    for interface in Interface.objects.filter(pk__in=qualifying).select_related("device").order_by("pk"):
        if _ipv6_only_reported(interface, qualifying[interface.pk]):
            continue
        addresses = sorted(
            set(
                AddressSighting.objects.filter(
                    interface=interface,
                    family=AddressSighting.Family.IPV6,
                    last_seen__gte=cutoff,
                ).values_list("address", flat=True)
            ),
            key=address_sort_key,
        )
        addr_text = f" ({', '.join(addresses)})" if addresses else ""
        created.append(
            Event.objects.create(
                kind=Event.Kind.IPV6_ONLY,
                interface=interface,
                device=interface.device,
                detail=f"{interface.mac}: no IPv4 for {window_label}{addr_text}",
                created=current,
            )
        )
    return created


def check_source_failures(source: str, *, threshold: int | None = None, now: datetime | None = None) -> Event | None:
    """Raise a collector_error Event when the latest ``threshold`` completed
    ScanRuns for ``source`` all failed."""
    limit = settings.NETRECON_SOURCE_FAILURE_THRESHOLD if threshold is None else threshold
    recent = list(
        ScanRun.objects.filter(source=source).exclude(status=ScanRun.Status.RUNNING).order_by("-started", "-pk")[:limit]
    )
    if len(recent) < limit or any(run.status != ScanRun.Status.FAILED for run in recent):
        return None
    prefix = f"{source}: failed"
    if Event.objects.filter(kind=Event.Kind.COLLECTOR_ERROR, acknowledged=False, detail__startswith=prefix).exists():
        return None
    latest_error = recent[0].error or "unknown error"
    detail = f"{prefix} {limit} times in a row: {latest_error}"
    logger.error("%s", detail)
    return Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, detail=detail, created=now or timezone.now())
