"""Source: Google Cast current playback status over TCP 8009.

Polls discovered Cast devices (interfaces with a ``_googlecast._tcp`` mDNS
service fact or an existing ``CastStatus`` row) on Cast v2 port TCP 8009 using
``pychromecast`` in read-only mode.

Three layers are kept separate:
- Pure parsing, quiet/idle classification, and neighbour-table correlation
  (``parse_status``, ``is_quiet_status``, ``correlate_polls``).
- Read-only ``pychromecast`` client behind the ``CastProber`` protocol and
  bounded concurrent polling (``probe_pychromecast``, ``probe_all``).
- Target selection and database orchestration (``candidate_targets``, ``run``),
  overwriting one ``CastStatus`` row per Cast interface with no viewing history.
"""

import concurrent.futures
import contextlib
import dataclasses
import ipaddress
import logging
import threading
import time
import uuid
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Protocol

import pychromecast
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from pychromecast.const import CAST_TYPE_CHROMECAST
from pychromecast.models import CastInfo, HostServiceInfo

from netrecon.collector import events, ingest, lan
from netrecon.collector.sources import neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import AddressSighting, CastStatus, Interface, ScanRun, online_since

logger = logging.getLogger(__name__)

SOURCE = "cast"
CAST_SERVICE = "_googlecast._tcp"
CAST_PORT = 8009

HOST_TIMEOUT = 5.0
MAX_WORKERS = 16
MAX_TARGETS = 128
_NEIGH_RESERVE = 5.0
_DISCONNECT_TIMEOUT = 2.0

# Google Cast's built-in Backdrop / Ambient Mode screensaver app ID.
BACKDROP_APP_ID = "E8C28D3C"
_QUIET_APP_NAMES = frozenset({"", "backdrop", "ambient mode"})

_ACTIVE_PLAYER_STATES = frozenset(
    {
        CastStatus.PlayerState.PLAYING.value,
        CastStatus.PlayerState.PAUSED.value,
        CastStatus.PlayerState.BUFFERING.value,
    }
)
_VALID_PLAYER_STATES = frozenset(state.value for state in CastStatus.PlayerState)

_MAX_APP_ID = 100
_MAX_APP_NAME = 200
_MAX_TITLE = 500
_MAX_SUBTITLE = 500
_MAX_ERROR = 300


@dataclasses.dataclass(frozen=True)
class CastTarget:
    """One Cast interface selected for polling."""

    interface_id: int
    mac: str
    address: IPAddress


@dataclasses.dataclass(frozen=True)
class RawCastResponse:
    """Raw receiver and media fields read from a Cast device."""

    app_id: str = ""
    app_name: str = ""
    is_stand_by: bool = False
    player_state: str = ""
    title: str = ""
    series_title: str = ""
    season: int | None = None
    episode: int | None = None
    artist: str = ""
    album_artist: str = ""


@dataclasses.dataclass(frozen=True)
class CastSnapshot:
    """Normalized current status for one Cast device."""

    reachable: bool
    app_id: str = ""
    app_name: str = ""
    player_state: str = CastStatus.PlayerState.UNKNOWN.value
    title: str = ""
    subtitle: str = ""
    error: str = ""


@dataclasses.dataclass(frozen=True)
class CastUpdate:
    """A CastStatus update correlated to a specific interface MAC."""

    mac: str
    snapshot: CastSnapshot


class CastProber(Protocol):
    """Read-only probe of one Cast device at ``(address, port)``."""

    def __call__(self, address: IPAddress, *, port: int, timeout: float) -> RawCastResponse: ...


def _clean(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(value.split())
    return cleaned[:limit]


def _positive_int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def is_quiet_status(app_id: str, app_name: str, player_state: str) -> bool:
    """Whether a Cast status is idle or showing a screensaver rather than active playback."""
    if app_id.strip().upper() == BACKDROP_APP_ID:
        return True
    if app_name.strip().casefold() in _QUIET_APP_NAMES:
        return True
    return player_state.strip().upper() not in _ACTIVE_PLAYER_STATES


def _format_subtitle(raw: RawCastResponse) -> str:
    series = _clean(raw.series_title, _MAX_SUBTITLE)
    if series:
        season = _positive_int(raw.season)
        episode = _positive_int(raw.episode)
        if season is not None and episode is not None:
            return _clean(f"{series} S{season:02d}E{episode:02d}", _MAX_SUBTITLE)
        if season is not None:
            return _clean(f"{series} S{season:02d}", _MAX_SUBTITLE)
        if episode is not None:
            return _clean(f"{series} E{episode:02d}", _MAX_SUBTITLE)
        return series
    artist = _clean(raw.artist, _MAX_SUBTITLE)
    if artist:
        return artist
    return _clean(raw.album_artist, _MAX_SUBTITLE)


def parse_status(raw: RawCastResponse) -> CastSnapshot:
    """Normalize a ``RawCastResponse`` into a ``CastSnapshot``.

    Titles and subtitles are kept only during active playback (playing, paused,
    or buffering in a non-screensaver app) so stopped titles are never stored.
    """
    app_id = _clean(raw.app_id, _MAX_APP_ID)
    app_name = _clean(raw.app_name, _MAX_APP_NAME)
    raw_state = _clean(raw.player_state, 20).upper()
    if raw_state in _VALID_PLAYER_STATES:
        player_state = raw_state
    elif raw.is_stand_by or not app_id:
        player_state = CastStatus.PlayerState.IDLE.value
    else:
        player_state = CastStatus.PlayerState.UNKNOWN.value

    if is_quiet_status(app_id, app_name, player_state):
        title = ""
        subtitle = ""
    else:
        title = _clean(raw.title, _MAX_TITLE)
        subtitle = _format_subtitle(raw)

    return CastSnapshot(
        reachable=True,
        app_id=app_id,
        app_name=app_name,
        player_state=player_state,
        title=title,
        subtitle=subtitle,
    )


def correlate_polls(
    targets: Sequence[CastTarget],
    results_by_ip: Mapping[IPAddress, CastSnapshot],
    neighbours: Mapping[IPAddress, str],
    known: Mapping[IPAddress, str],
    seen: datetime,
) -> tuple[list[CastUpdate], list[ingest.Observation]]:
    """Map poll results back to interface MACs using the neighbour table and recent sightings.

    Neighbour-table entries take precedence over ``known`` so DHCP address
    reassignment cannot attribute one device's status to another.
    """
    ip_to_mac: dict[IPAddress, str] = {**known, **neighbours}
    updates_by_mac: dict[str, CastSnapshot] = {}
    observations: list[ingest.Observation] = []

    for target in targets:
        snapshot = results_by_ip.get(target.address)
        if snapshot is None:
            snapshot = CastSnapshot(reachable=False, error="No response")

        if snapshot.reachable:
            actual_mac = ip_to_mac.get(target.address, target.mac)
            updates_by_mac[actual_mac] = snapshot
            observations.append(ingest.Observation(mac=actual_mac, source=SOURCE, seen=seen, address=target.address))
            if actual_mac != target.mac and target.mac not in updates_by_mac:
                updates_by_mac[target.mac] = CastSnapshot(
                    reachable=False,
                    error="Address reassigned to another interface",
                )
        elif target.mac not in updates_by_mac:
            updates_by_mac[target.mac] = snapshot

    updates = [CastUpdate(mac=mac, snapshot=snapshot) for mac, snapshot in updates_by_mac.items()]
    return updates, observations


def probe_pychromecast(address: IPAddress, *, port: int = CAST_PORT, timeout: float = HOST_TIMEOUT) -> RawCastResponse:
    """Connect to one Cast device over TCP ``port`` and read receiver/media status.

    Strictly read-only: only waits for receiver status and sends ``GET_STATUS``
    to the media controller when an active media session is present.
    """
    budget = max(0.5, timeout)
    deadline = time.monotonic() + budget
    host = str(address)
    cast_info = CastInfo(
        services={HostServiceInfo(host, port)},
        uuid=uuid.uuid5(uuid.NAMESPACE_DNS, f"{host}:{port}"),
        model_name=None,
        friendly_name=None,
        host=host,
        port=port,
        cast_type=CAST_TYPE_CHROMECAST,
        manufacturer=None,
    )
    cast = pychromecast.Chromecast(cast_info, tries=1, timeout=budget, retry_wait=0)
    try:
        cast.wait(timeout=max(0.1, deadline - time.monotonic()))
        receiver = cast.status
        app_id = (receiver.app_id or "") if receiver is not None else ""
        app_name = (receiver.display_name or "") if receiver is not None else ""
        is_stand_by = bool(receiver.is_stand_by) if receiver is not None and receiver.is_stand_by is not None else False
        namespaces = receiver.namespaces if receiver is not None and receiver.namespaces else []

        media_controller = cast.media_controller
        if app_id and not is_stand_by and media_controller.namespace in namespaces:
            remaining = deadline - time.monotonic()
            if remaining > 0.1:
                media_controller.block_until_active(timeout=min(remaining, 2.0))
                remaining = deadline - time.monotonic()
                if media_controller.is_active and remaining > 0.1:
                    done = threading.Event()
                    media_controller.update_status(callback_function=lambda _ok, _resp: done.set())
                    done.wait(timeout=remaining)

        media = media_controller.status
        return RawCastResponse(
            app_id=app_id,
            app_name=app_name,
            is_stand_by=is_stand_by,
            player_state=media.player_state or "",
            title=media.title or "",
            series_title=media.series_title or "",
            season=_positive_int(media.season),
            episode=_positive_int(media.episode),
            artist=media.artist or "",
            album_artist=media.album_artist or "",
        )
    finally:
        with contextlib.suppress(Exception):
            cast.disconnect(timeout=min(_DISCONNECT_TIMEOUT, budget))


def probe_all(
    targets: Sequence[CastTarget],
    *,
    prober: CastProber = probe_pychromecast,
    timeout: float = 25.0,
) -> dict[IPAddress, CastSnapshot]:
    """Probe all ``targets`` concurrently within an overall ``timeout``."""
    unique_addresses: list[IPAddress] = list(dict.fromkeys(target.address for target in targets))
    if not unique_addresses:
        return {}

    deadline = time.monotonic() + max(0.5, timeout)
    per_host_timeout = min(HOST_TIMEOUT, max(0.5, timeout))
    results: dict[IPAddress, CastSnapshot] = {}

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(unique_addresses)))
    try:
        futures: dict[concurrent.futures.Future[RawCastResponse], IPAddress] = {
            executor.submit(prober, address, port=CAST_PORT, timeout=per_host_timeout): address
            for address in unique_addresses
        }
        remaining = max(0.0, deadline - time.monotonic())
        done, not_done = concurrent.futures.wait(futures, timeout=remaining)
        for future in done:
            address = futures[future]
            try:
                raw = future.result()
            except Exception as exc:
                error = _clean(str(exc) or type(exc).__name__, _MAX_ERROR)
                results[address] = CastSnapshot(reachable=False, error=error)
            else:
                results[address] = parse_status(raw)
        for future in not_done:
            address = futures[future]
            future.cancel()
            results[address] = CastSnapshot(reachable=False, error="Timed out")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return results


def _latest_address_for_interface(interface_id: int) -> IPAddress | None:
    sightings = AddressSighting.objects.filter(interface_id=interface_id).order_by("-last_seen", "-pk")
    ipv4 = sightings.filter(family=AddressSighting.Family.IPV4).values_list("address", flat=True).first()
    if ipv4 is not None:
        return ipaddress.ip_address(ipv4)
    ipv6 = (
        sightings.filter(
            family=AddressSighting.Family.IPV6,
            scope__in=(AddressSighting.AddressScope.GLOBAL, AddressSighting.AddressScope.ULA),
        )
        .values_list("address", flat=True)
        .first()
    )
    if ipv6 is not None:
        return ipaddress.ip_address(ipv6)
    return None


def candidate_targets() -> list[CastTarget]:
    """Select non-self interfaces known to advertise ``_googlecast._tcp`` or already tracked."""
    interfaces = (
        Interface.objects.filter(is_self=False)
        .filter(
            Q(facts__key="service", facts__value=CAST_SERVICE) | Q(cast_status__isnull=False),
        )
        .distinct()
        .order_by("pk")[:MAX_TARGETS]
    )
    targets: list[CastTarget] = []
    for interface in interfaces:
        address = _latest_address_for_interface(interface.pk)
        if address is not None:
            targets.append(CastTarget(interface_id=interface.pk, mac=interface.mac, address=address))
    return targets


def _read_neighbours(interface_name: str, *, timeout: float, seen: datetime) -> dict[IPAddress, str]:
    try:
        raw = neigh.run(interface_name, timeout=timeout)
    except ToolError as exc:
        logger.warning("Cast poll could not read neighbour table: %s", exc)
        return {}
    return {obs.address: obs.mac for obs in neigh.parse(raw, seen) if obs.address is not None}


def run(
    interface: lan.Link,
    *,
    timeout: float,
    gap: timedelta,
    self_macs: Collection[str],
    prober: CastProber = probe_pychromecast,
) -> bool:
    """Poll known Cast devices, update ``CastStatus`` in-place, and record a ``ScanRun``."""
    started = timezone.now()
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    deadline = time.monotonic() + timeout
    try:
        targets = candidate_targets()
        if not targets:
            scan.status = ScanRun.Status.OK
            scan.finished = timezone.now()
            scan.save()
            logger.info("Source %s: no Cast devices known yet", SOURCE)
            return True

        probe_budget = max(1.0, (deadline - time.monotonic()) - _NEIGH_RESERVE)
        results_by_ip = probe_all(targets, prober=prober, timeout=probe_budget)

        neigh_budget = max(1.0, deadline - time.monotonic())
        neighbours = _read_neighbours(interface.name, timeout=neigh_budget, seen=started)
        known = ingest.recent_macs(online_since(started))
        updates, observations = correlate_polls(targets, results_by_ip, neighbours, known, started)

        with transaction.atomic():
            result = (
                ingest.ingest(observations, gap=gap, self_macs=self_macs) if observations else ingest.IngestResult(0, 0)
            )
            interfaces_by_mac = {
                iface.mac: iface for iface in Interface.objects.filter(mac__in=[update.mac for update in updates])
            }
            for update in updates:
                iface = interfaces_by_mac.get(update.mac)
                if iface is None:
                    continue
                snap = update.snapshot
                if snap.reachable:
                    CastStatus.objects.update_or_create(
                        interface=iface,
                        defaults={
                            "reachable": True,
                            "app_id": snap.app_id,
                            "app_name": snap.app_name,
                            "player_state": snap.player_state,
                            "title": snap.title,
                            "subtitle": snap.subtitle,
                            "polled_at": started,
                            "last_reachable_at": started,
                            "last_error": "",
                        },
                    )
                else:
                    CastStatus.objects.update_or_create(
                        interface=iface,
                        defaults={
                            "reachable": False,
                            "app_id": "",
                            "app_name": "",
                            "player_state": CastStatus.PlayerState.UNKNOWN,
                            "title": "",
                            "subtitle": "",
                            "polled_at": started,
                            "last_error": snap.error,
                        },
                    )
    except Exception as exc:
        logger.exception("Source %s failed", SOURCE)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(exc) or type(exc).__name__
    else:
        # Leave raw_output empty so media titles are never retained in scan logs.
        scan.status = ScanRun.Status.OK
        scan.observation_count = result.observations
        scan.new_interface_count = result.new_interfaces
        if result.interface_ids:
            scan.interfaces.set(result.interface_ids)
        logger.info(
            "Source %s: %d observations, %d new interfaces",
            SOURCE,
            result.observations,
            result.new_interfaces,
        )

    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(SOURCE)
    return scan.status == ScanRun.Status.OK
