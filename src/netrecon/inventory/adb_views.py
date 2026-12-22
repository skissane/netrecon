"""The admin's Android page: the devices netrecon connects to over adb, and pairing with new ones.

The web container can't reach the LAN, so the page saves an ``AdbRequest``,
which the collector carries out (``collector/sources/adb_pair.py``).
"""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.conf import settings
from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers
from django.views.decorators.http import require_POST

from netrecon.collector import adb_server, health
from netrecon.collector.sources import adb, adb_pair
from netrecon.inventory.models import (
    AdbRequest,
    AdbTarget,
    AddressSighting,
    CollectorHeartbeat,
    ScanRequest,
    heartbeat_is_fresh,
    online_since,
)
from netrecon.inventory.views import format_utc_iso

REFRESH_SECONDS = 2

_CODE_RE = re.compile(r"[0-9]{6}")


@dataclass(frozen=True)
class TargetRow:
    target: AdbTarget
    last_success_iso: str


@dataclass(frozen=True)
class FoundDevice:
    """A device showing a pairing code."""

    endpoint: str
    name: str


@dataclass(frozen=True)
class OnlineAddress:
    address: str
    name: str


def _require(request: HttpRequest, permission: str) -> None:
    if not request.user.has_perm(f"inventory.{permission}_adbtarget"):
        raise PermissionDenied


def parse_endpoint(text: str) -> tuple[str, int]:
    """``192.0.2.30:37123``, as the device shows it. Raises ``ValueError``."""
    host, _separator, raw_port = text.strip().rpartition(":")
    if not re.fullmatch(r"[0-9]{1,5}", raw_port) or not 0 < int(raw_port) < 65536:
        raise ValueError(f"not IP:port: {text.strip()!r}")
    return str(adb_pair.parse_target(host)), int(raw_port)


def _online_addresses(now: datetime) -> list[OnlineAddress]:
    """The IPv4 addresses of devices seen lately, for netrecon to connect to."""
    sightings = (
        AddressSighting.objects.select_related("interface__device")
        .filter(
            family=AddressSighting.Family.IPV4,
            last_seen__gte=online_since(now),
            interface__is_self=False,
            interface__device__ignored=False,
        )
        .order_by("-last_seen", "-pk")
    )
    names: dict[str, str] = {}
    for sighting in sightings:
        names.setdefault(sighting.address, str(sighting.interface.device))
    return sorted(
        (OnlineAddress(address, name) for address, name in names.items()), key=lambda row: (row.name, row.address)
    )


def _request_context(adb_request: AdbRequest | None, online: list[OnlineAddress]) -> dict[str, Any]:
    names = {row.address: row.name for row in online}
    found = adb_request.found if adb_request is not None else []
    return {
        "adb_request": adb_request,
        "found": [FoundDevice(f"{address}:{port}", names.get(address, "")) for address, port in found],
        "refresh_seconds": REFRESH_SECONDS,
    }


def adb_page(request: HttpRequest) -> HttpResponse:
    _require(request, "view")
    now = timezone.now()
    heartbeat = CollectorHeartbeat.objects.filter(pk=1).first()
    targets = AdbTarget.objects.select_related("device").order_by("device__friendly_name", "pk")
    online = _online_addresses(now)
    try:
        fingerprint = adb_server.key_fingerprint(settings.NETRECON_ADB_HOME)
    except OSError, ValueError:
        # The Settings page says why.
        fingerprint = None
    context = {
        **admin.site.each_context(request),
        "title": "Android",
        "heartbeat": health.check_heartbeat(heartbeat, now),
        "rows": [
            TargetRow(target, format_utc_iso(target.last_success_at) if target.last_success_at else "")
            for target in targets
        ],
        "online": online,
        "fingerprint": fingerprint,
        "can_add": request.user.has_perm("inventory.add_adbtarget"),
        "can_delete": request.user.has_perm("inventory.delete_adbtarget"),
        **_request_context(AdbRequest.objects.order_by("-created", "-pk").first(), online),
    }
    return TemplateResponse(request, "admin/adb.html", context)


def adb_request_partial(request: HttpRequest) -> HttpResponse:
    """The latest request, polled by htmx until it's done; the page then reloads to show the new device."""
    _require(request, "view")
    adb_request = AdbRequest.objects.order_by("-created", "-pk").first()
    # Finding devices adds nothing elsewhere on the page, where a form may be half filled in.
    if adb_request is None or not (adb_request.is_active or adb_request.kind == AdbRequest.Kind.FIND):
        response = HttpResponse(status=204, headers={"HX-Refresh": "true"})
    else:
        context = {
            "can_add": request.user.has_perm("inventory.add_adbtarget"),
            **_request_context(adb_request, _online_addresses(timezone.now())),
        }
        response = TemplateResponse(request, "admin/_adb_request.html", context)
    add_never_cache_headers(response)
    return response


def _parse_request(data: Any) -> AdbRequest:
    """The request a form makes. Raises ``ValueError`` if it's not valid."""
    kind = data.get("kind", "")
    if kind == AdbRequest.Kind.FIND:
        return AdbRequest(kind=kind)
    if kind == AdbRequest.Kind.CONNECT:
        return AdbRequest(kind=kind, address=str(adb_pair.parse_target(data.get("address", ""))))
    if kind == AdbRequest.Kind.PAIR:
        address, port = parse_endpoint(data.get("endpoint", ""))
        code = "".join(data.get("code", "").split())
        if not _CODE_RE.fullmatch(code):
            raise ValueError("pairing code must be 6 digits")
        return AdbRequest(kind=kind, address=address, port=port, code=code)
    raise ValueError(f"unknown request: {kind}")


@require_POST
def request_adb(request: HttpRequest) -> HttpResponse:
    """Ask the collector to find devices showing a pairing code, pair with one, or connect to one."""
    _require(request, "add")
    try:
        adb_request = _parse_request(request.POST)
    except ValueError as e:
        messages.warning(request, str(e))
        return redirect("adb")
    if not heartbeat_is_fresh():
        messages.warning(request, "collector down")
    elif AdbRequest.objects.filter(status__in=AdbRequest.ACTIVE).exists():
        messages.info(request, "already running")
    else:
        AdbRequest.objects.all().delete()
        adb_request.requested_by = request.user.get_username()
        adb_request.save()
    return redirect("adb")


@require_POST
def remove_adb_target(request: HttpRequest, target_id: int) -> HttpResponse:
    """Delete the target; the adb job, run now if the collector is up, drops the connection."""
    _require(request, "delete")
    target = get_object_or_404(AdbTarget.objects.select_related("device"), pk=target_id)
    name = str(target.device)
    target.delete()
    if (
        heartbeat_is_fresh()
        and not ScanRequest.objects.filter(source=adb.SOURCE, target="", handled__isnull=True).exists()
    ):
        ScanRequest.objects.create(source=adb.SOURCE, requested_by=request.user.get_username(), created=timezone.now())
    messages.success(request, f"removed {name}")
    return redirect("adb")
