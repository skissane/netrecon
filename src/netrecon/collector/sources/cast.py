"""Source: Google Cast current playback status over TCP 8009.

Polls discovered Cast devices (interfaces with a ``_googlecast._tcp`` mDNS
service fact or an existing ``CastStatus`` row) on Cast v2 port TCP 8009 using
``pychromecast`` in read-only mode.

Three layers are kept separate:
- Pure parsing, quiet/idle classification, interval transition helpers, and
  neighbour-table correlation (``parse_status``, ``cast_activity_payload``,
  ``matches_cast_activity``, ``resolve_device_snapshot``, ``correlate_polls``;
  quiet/idle rules live on ``CastStatus``).
- Read-only ``pychromecast`` client behind the ``CastProber`` protocol and
  bounded concurrent polling (``probe_pychromecast``, ``probe_all``).
- Target selection and database orchestration (``candidate_targets``, ``run``),
  overwriting one ``CastStatus`` row per Cast interface and recording playback
  intervals in ``Activity``.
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
from pychromecast.error import ChromecastConnectionError, RequestTimeout
from pychromecast.models import CastInfo, HostServiceInfo

from netrecon.collector import events, ingest, lan
from netrecon.collector.sources import neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.activity_rules import apply_owner_rules
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import Activity, AddressSighting, CastStatus, Interface, ScanRun, online_since

logger = logging.getLogger(__name__)

SOURCE = "cast"
CAST_SERVICE = "_googlecast._tcp"
CAST_PORT = 8009

HOST_TIMEOUT = 5.0
MAX_WORKERS = 16
MAX_TARGETS = 128
_NEIGH_RESERVE = 5.0
_DISCONNECT_TIMEOUT = 2.0

NO_RESPONSE = "no response"

_VALID_PLAYER_STATES = frozenset(state.value for state in CastStatus.PlayerState)

_MAX_APP_ID = 100
_MAX_APP_NAME = 200
_MAX_TITLE = 500
_MAX_SUBTITLE = 500
_MAX_ERROR = 300
_MAX_CONTENT_ID = 500

# Shown when the YouTube app plays with no title or content ID, which is what
# it reports for Shorts. The brackets mark it as not a real title.
UNKNOWN_YOUTUBE_TITLE = "[Unknown title: possibly YouTube Shorts?]"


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
    content_id: str = ""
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
    content_id: str = ""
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

    Titles, subtitles and content IDs are kept only during active playback
    (playing, paused, or buffering in a non-screensaver app) so stopped titles
    are never stored. YouTube playing with neither a title nor a content ID
    (Shorts) gets ``UNKNOWN_YOUTUBE_TITLE``.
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

    if CastStatus.is_quiet(app_id, app_name, player_state):
        content_id = ""
        title = ""
        subtitle = ""
    else:
        content_id = _clean(raw.content_id, _MAX_CONTENT_ID)
        title = _clean(raw.title, _MAX_TITLE)
        subtitle = _format_subtitle(raw)
        if not title and not content_id and app_name.casefold() == "youtube":
            title = UNKNOWN_YOUTUBE_TITLE

    return CastSnapshot(
        reachable=True,
        app_id=app_id,
        app_name=app_name,
        player_state=player_state,
        content_id=content_id,
        title=title,
        subtitle=subtitle,
    )


def cast_activity_payload(snapshot: CastSnapshot) -> tuple[str, dict[str, str | None]] | None:
    """Return ``(subject, data)`` for an active Cast snapshot, or ``None`` if quiet/unreachable.

    ``content_id`` is ``None`` when the app reported none.
    """
    if not snapshot.reachable or CastStatus.is_quiet(snapshot.app_id, snapshot.app_name, snapshot.player_state):
        return None
    subject = snapshot.app_name or snapshot.app_id
    data: dict[str, str | None] = {
        "app_id": snapshot.app_id,
        "app_name": snapshot.app_name,
        "player_state": snapshot.player_state,
        "content_id": snapshot.content_id or None,
        "title": snapshot.title,
        "subtitle": snapshot.subtitle,
    }
    return subject, data


def matches_cast_activity(
    activity_subject: str,
    activity_data: Mapping[str, object],
    snapshot: CastSnapshot,
) -> bool:
    """Whether an open Cast ``Activity`` matches ``snapshot``'s playback state."""
    payload = cast_activity_payload(snapshot)
    if payload is None:
        return False
    subject, data = payload
    return (
        activity_subject == subject
        and activity_data.get("app_id", "") == data["app_id"]
        and activity_data.get("app_name", "") == data["app_name"]
        and activity_data.get("player_state", "") == data["player_state"]
        and activity_data.get("content_id") == data["content_id"]
        and activity_data.get("title", "") == data["title"]
        and activity_data.get("subtitle", "") == data["subtitle"]
    )


def _snapshot_priority(snapshot: CastSnapshot) -> int:
    if cast_activity_payload(snapshot) is not None:
        return 0
    if snapshot.reachable:
        return 1
    return 2


def resolve_device_snapshot(snapshots: Sequence[CastSnapshot]) -> CastSnapshot:
    """Pick the most informative snapshot when a device has multiple Cast interfaces."""
    return min(snapshots, key=_snapshot_priority)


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
            snapshot = CastSnapshot(reachable=False, error=NO_RESPONSE)

        if snapshot.reachable:
            actual_mac = ip_to_mac.get(target.address, target.mac)
            updates_by_mac[actual_mac] = snapshot
            observations.append(ingest.Observation(mac=actual_mac, source=SOURCE, seen=seen, address=target.address))
            if actual_mac != target.mac and target.mac not in updates_by_mac:
                updates_by_mac[target.mac] = CastSnapshot(
                    reachable=False,
                    error="address reassigned",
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
            content_id=media.content_id or "",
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
            except ChromecastConnectionError, RequestTimeout:
                results[address] = CastSnapshot(reachable=False, error=NO_RESPONSE)
            except Exception as exc:
                error = _clean(str(exc) or type(exc).__name__, _MAX_ERROR)
                results[address] = CastSnapshot(reachable=False, error=error)
            else:
                results[address] = parse_status(raw)
        for future in not_done:
            address = futures[future]
            future.cancel()
            results[address] = CastSnapshot(reachable=False, error=NO_RESPONSE)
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
        Interface.objects.filter(is_self=False, device__ignored=False)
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


@dataclasses.dataclass(frozen=True)
class _PrevPoll:
    """The latest ``CastStatus`` times across a device's interfaces, read before this poll's updates."""

    polled_at: datetime | None
    last_reachable_at: datetime | None


def _latest(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def _open_cast_activities() -> dict[int, list[Activity]]:
    """Open Cast intervals per device, newest first."""
    open_by_device: dict[int, list[Activity]] = {}
    for activity in Activity.objects.filter(source=Activity.Source.CAST, end__isnull=True).order_by("-start", "-pk"):
        open_by_device.setdefault(activity.device_id, []).append(activity)
    return open_by_device


def _prev_polls(device_ids: Collection[int]) -> dict[int, _PrevPoll]:
    prev: dict[int, _PrevPoll] = {}
    if not device_ids:
        return prev
    for device_id, polled_at, last_reachable_at in CastStatus.objects.filter(
        interface__device_id__in=device_ids
    ).values_list("interface__device_id", "polled_at", "last_reachable_at"):
        old = prev.get(device_id, _PrevPoll(None, None))
        prev[device_id] = _PrevPoll(
            polled_at=_latest(old.polled_at, polled_at),
            last_reachable_at=_latest(old.last_reachable_at, last_reachable_at),
        )
    return prev


def _sync_cast_activities(
    open_by_device: Mapping[int, Sequence[Activity]],
    snapshots_by_device: Mapping[int, Sequence[CastSnapshot]],
    prev_polls: Mapping[int, _PrevPoll],
    started: datetime,
    *,
    stale_after: timedelta,
) -> None:
    """Close and open Cast intervals so each polled device has at most one, matching its state.

    An interval closes at this poll when the device was seen at the previous
    poll, and otherwise at the last poll that reached it: when it is
    unreachable, no longer polled (ignored, split off, dropped), or not polled
    for longer than ``stale_after`` (the collector was down).  Without a
    ``last_reachable_at`` it closes at its own start rather than guess.
    """
    to_close: list[Activity] = []
    to_create: list[Activity] = []

    def close(intervals: Sequence[Activity], at: datetime | None) -> None:
        for interval in intervals:
            interval.end = max(interval.start, at if at is not None else interval.start)
            to_close.append(interval)

    for device_id in open_by_device.keys() - snapshots_by_device.keys():
        close(open_by_device[device_id], prev_polls.get(device_id, _PrevPoll(None, None)).last_reachable_at)

    for device_id, snapshots in snapshots_by_device.items():
        snap = resolve_device_snapshot(snapshots)
        open_intervals = open_by_device.get(device_id, [])
        prev = prev_polls.get(device_id, _PrevPoll(None, None))
        stale = prev.polled_at is None or started - prev.polled_at > stale_after
        close_at = started if snap.reachable and not stale else prev.last_reachable_at
        payload = cast_activity_payload(snap)

        if payload is None:
            close(open_intervals, close_at)
            continue
        if (
            open_intervals
            and not stale
            and matches_cast_activity(open_intervals[0].subject, open_intervals[0].data, snap)
        ):
            close(open_intervals[1:], started)
            continue
        close(open_intervals, close_at)
        subject, data = payload
        to_create.append(
            Activity(
                device_id=device_id,
                source=Activity.Source.CAST,
                subject=subject,
                start=started,
                end=None,
                data=data,
            )
        )

    if to_close:
        Activity.objects.bulk_update(to_close, ["end"])
        apply_owner_rules(activity_ids=[interval.pk for interval in to_close], now=started)
    if to_create:
        Activity.objects.bulk_create(to_create)


def run(
    interface: lan.Link,
    *,
    timeout: float,
    gap: timedelta,
    self_macs: Collection[str],
    prober: CastProber = probe_pychromecast,
) -> bool:
    """Poll known Cast devices, update ``CastStatus`` and ``Activity`` intervals, and record a ``ScanRun``."""
    started = timezone.now()
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    deadline = time.monotonic() + timeout
    try:
        targets = candidate_targets()
        if not targets:
            with transaction.atomic():
                open_by_device = _open_cast_activities()
                _sync_cast_activities(open_by_device, {}, _prev_polls(open_by_device.keys()), started, stale_after=gap)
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
            snapshots_by_device: dict[int, list[CastSnapshot]] = {}
            for update in updates:
                iface = interfaces_by_mac.get(update.mac)
                if iface is not None:
                    snapshots_by_device.setdefault(iface.device_id, []).append(update.snapshot)
            open_by_device = _open_cast_activities()
            prev_polls = _prev_polls(open_by_device.keys() | snapshots_by_device.keys())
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
                            "content_id": snap.content_id,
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
                            "content_id": "",
                            "title": "",
                            "subtitle": "",
                            "polled_at": started,
                            "last_error": snap.error,
                        },
                    )
            _sync_cast_activities(open_by_device, snapshots_by_device, prev_polls, started, stale_after=gap)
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
