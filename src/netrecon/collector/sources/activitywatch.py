"""Source: desktop usage from ActivityWatch, over SSH.

ActivityWatch (here awatcher's bundled aw-server-rust) serves its REST API on
127.0.0.1 only. Each run opens one SSH connection per ``ActivityWatchTarget``,
as a forward-only user that ``install/aw_setup.py`` creates on the desktop, and
sends each HTTP request down its own ``direct-tcpip`` channel: no persistent
tunnel and no local socket. The desktop's host key must match one the SSH
source (``sources/ssh.py``) recorded for the device; nothing is trusted on
first use.

Three layers are kept apart:
- Parsing: ``parse_buckets`` and ``parse_events``, pure functions from the API's
  JSON to dataclasses.
- I/O: ``connect`` (paramiko, with a watchdog that closes the connection at
  the deadline) and ``SshHttp.get``.
- Storing: ``store`` upserts events into ``Activity`` by ActivityWatch event id,
  so a heartbeat that extends an event updates its row.
"""

import contextlib
import dataclasses
import http.client
import io
import ipaddress
import json
import logging
import socket
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import paramiko
from django.db import transaction
from django.utils import timezone

from netrecon.collector import events, sshkey
from netrecon.collector.sources import ssh
from netrecon.inventory.activity_rules import apply_owner_rules
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import Activity, ActivityWatchTarget, AddressSighting, Device, Fact, ScanRun

logger = logging.getLogger(__name__)

SOURCE = "activitywatch"
SSH_PORT = 22

# How far back the first pull of a target goes, and how much each later pull
# overlaps the one before it (for clock skew between the desktop and the host).
INITIAL_LOOKBACK = timedelta(days=7)
OVERLAP = timedelta(minutes=10)

# Events per request; older ones come in further requests, up to MAX_PAGES.
PAGE_SIZE = 5000
MAX_PAGES = 20
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
HOST_TIMEOUT = 30.0

BUCKET_WINDOW = "currentwindow"
BUCKET_AFK = "afkstatus"

NOT_LISTENING = "not listening"

_MAX_SUBJECT = 200
_MAX_VALUE = 500
_MAX_ERROR = 300


class PullError(Exception):
    """A target couldn't be pulled; the message is terse, for the target's ``last_error``."""


class NotListening(PullError):
    """SSH worked but nothing listens on the port (nobody logged in, or the watcher is down)."""


@dataclasses.dataclass(frozen=True)
class Bucket:
    id: str
    type: str
    hostname: str


@dataclasses.dataclass(frozen=True)
class AwEvent:
    id: int
    start: datetime
    end: datetime
    data: Mapping[str, object]


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _clean_data(data: object) -> dict[str, object]:
    """Keep scalar values, with strings cut to ``_MAX_VALUE`` characters."""
    if not isinstance(data, dict):
        return {}
    result: dict[str, object] = {}
    for key, value in data.items():
        if not isinstance(key, str):
            continue
        if isinstance(value, str):
            result[key] = value[:_MAX_VALUE]
        elif isinstance(value, bool | int | float) or value is None:
            result[key] = value
    return result


def parse_buckets(text: str) -> list[Bucket]:
    """``GET /api/0/buckets/``: an object of bucket id to bucket."""
    raw = json.loads(text)
    if not isinstance(raw, dict):
        raise ValueError("buckets: not an object")
    buckets = []
    for key, value in raw.items():
        if not isinstance(value, dict):
            continue
        bucket_id = value.get("id", key)
        if not isinstance(bucket_id, str) or not bucket_id:
            continue
        kind = value.get("type")
        hostname = value.get("hostname")
        buckets.append(
            Bucket(
                id=bucket_id,
                type=kind if isinstance(kind, str) else "",
                hostname=hostname if isinstance(hostname, str) else "",
            )
        )
    return sorted(buckets, key=lambda bucket: bucket.id)


def parse_events(text: str) -> list[AwEvent]:
    """``GET /api/0/buckets/<id>/events``: a list of events, newest first.

    Events without an integer id or a valid timestamp are dropped."""
    raw = json.loads(text)
    if not isinstance(raw, list):
        raise ValueError("events: not a list")
    result = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        event_id = item.get("id")
        start = _parse_time(item.get("timestamp"))
        duration = item.get("duration", 0)
        if not isinstance(event_id, int) or isinstance(event_id, bool) or start is None:
            continue
        if not isinstance(duration, int | float) or isinstance(duration, bool) or duration < 0:
            duration = 0
        try:
            end = start + timedelta(seconds=duration)
        except OverflowError:
            continue
        result.append(AwEvent(id=event_id, start=start, end=end, data=_clean_data(item.get("data"))))
    return result


def subject(os_user: str, bucket_id: str) -> str:
    return f"{os_user}/{bucket_id}"[:_MAX_SUBJECT]


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def events_path(bucket_id: str, start: datetime, end: datetime | None = None) -> str:
    query = {"start": _iso(start), "limit": str(PAGE_SIZE)}
    if end is not None:
        query["end"] = _iso(end)
    return f"/api/0/buckets/{urllib.parse.quote(bucket_id, safe='')}/events?{urllib.parse.urlencode(query)}"


class HttpGetter(Protocol):
    def get(self, path: str) -> bytes: ...


def fetch_bucket_events(client: HttpGetter, bucket_id: str, since: datetime) -> list[AwEvent]:
    """Every event in the bucket that ends at or after ``since``, by paging back
    from the newest while pages come back full."""
    seen: dict[int, AwEvent] = {}
    end: datetime | None = None
    for _page in range(MAX_PAGES):
        page = parse_events(client.get(events_path(bucket_id, since, end)).decode())
        new = [event for event in page if event.id not in seen]
        for event in new:
            seen[event.id] = event
        if len(page) < PAGE_SIZE or not new:
            break
        end = min(event.start for event in page)
    else:
        logger.warning("Source %s: bucket %s has more than %d events to pull", SOURCE, bucket_id, PAGE_SIZE * MAX_PAGES)
    return sorted(seen.values(), key=lambda event: (event.start, event.id))


@dataclasses.dataclass(frozen=True)
class Pull:
    buckets: list[Bucket]
    events: dict[str, list[AwEvent]]


def pull(client: HttpGetter, since: datetime) -> Pull:
    buckets = parse_buckets(client.get("/api/0/buckets/").decode())
    events = {bucket.id: fetch_bucket_events(client, bucket.id, since) for bucket in buckets}
    return Pull(buckets=buckets, events=events)


# --- SSH and HTTP ------------------------------------------------------------


def key_type_fact(algorithm: str) -> str | None:
    """The SSH source's fact suffix (``hostkey_<suffix>``) for a host key algorithm."""
    if algorithm.startswith("rsa-sha2-"):
        return "rsa"
    return ssh.normalize_key_type(algorithm)


def fingerprint(blob: bytes) -> str | None:
    key = ssh.host_key(blob)
    return key.fingerprint if key is not None else None


def pinned_host_keys(device: Device) -> dict[str, str]:
    """The newest host key fingerprint the SSH source saw for each key type on the device."""
    pins: dict[str, str] = {}
    facts = (
        Fact.objects.filter(interface__device=device, source=ssh.SOURCE, key__startswith="hostkey_")
        .order_by("-last_seen", "-pk")
        .values_list("key", "value")
    )
    for key, value in facts:
        pins.setdefault(key.removeprefix("hostkey_"), value)
    return pins


def target_address(device: Device) -> IPAddress | None:
    """The device's latest IPv4 address, else its latest global or unique local IPv6 address."""
    sightings = AddressSighting.objects.filter(interface__device=device, interface__is_self=False).order_by(
        "-last_seen", "-pk"
    )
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
    return ipaddress.ip_address(ipv6) if ipv6 is not None else None


class _ResponseBytes:
    """Enough of a socket for ``http.client.HTTPResponse`` to parse a response already read."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def makefile(self, mode: str) -> io.BytesIO:
        return io.BytesIO(self._data)


def parse_http_response(raw: bytes) -> tuple[int, bytes]:
    """Status and body of a complete HTTP/1.1 response (handles chunked bodies)."""
    response = http.client.HTTPResponse(_ResponseBytes(raw))  # type: ignore[arg-type]
    try:
        response.begin()
        body = response.read()
    except (http.client.HTTPException, ValueError) as error:
        raise PullError(f"bad HTTP response: {type(error).__name__}") from None
    return response.status, body


def build_request(path: str, port: int, api_key: str) -> bytes:
    if not api_key or not api_key.isprintable() or any(char.isspace() for char in api_key):
        raise PullError("bad api key")
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
        f"Authorization: Bearer {api_key}",
        "Accept: application/json",
        "Connection: close",
        "User-Agent: netrecon",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


class SshHttp:
    """HTTP GETs to ``127.0.0.1:<port>`` on the desktop, one ``direct-tcpip`` channel each."""

    def __init__(self, transport: paramiko.Transport, port: int, api_key: str, deadline: float) -> None:
        self._transport = transport
        self._port = port
        self._api_key = api_key
        self._deadline = deadline

    def _remaining(self) -> float:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise PullError("timed out")
        return remaining

    def get(self, path: str) -> bytes:
        try:
            channel = self._transport.open_channel(
                "direct-tcpip", ("127.0.0.1", self._port), ("127.0.0.1", 0), timeout=self._remaining()
            )
        except paramiko.ChannelException as error:
            if error.code == paramiko.common.OPEN_FAILED_CONNECT_FAILED:
                raise NotListening(NOT_LISTENING) from None
            raise PullError(f"forward refused: {error.text}") from None
        except (paramiko.SSHException, OSError) as error:
            raise PullError(f"forward failed: {error}") from None
        with contextlib.closing(channel):
            try:
                channel.settimeout(self._remaining())
                channel.sendall(build_request(path, self._port, self._api_key))
                chunks: list[bytes] = []
                size = 0
                while True:
                    channel.settimeout(self._remaining())
                    chunk = channel.recv(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise PullError("response too large")
                    chunks.append(chunk)
            except TimeoutError:
                raise PullError("timed out") from None
            except OSError as error:
                raise PullError(f"read failed: {error}") from None
        status, body = parse_http_response(b"".join(chunks))
        if status in (401, 403):
            raise PullError("api key rejected")
        if status != 200:
            raise PullError(f"HTTP {status}")
        return body


@contextlib.contextmanager
def connect(
    address: IPAddress,
    *,
    username: str,
    key: paramiko.PKey,
    pins: Mapping[str, str],
    deadline: float,
    port: int = SSH_PORT,
) -> Iterator[paramiko.Transport]:
    """An authenticated SSH transport whose host key matches ``pins``, closed at ``deadline`` at the latest."""
    if not pins:
        raise PullError("no pinned host key")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise PullError("timed out")
    try:
        sock = socket.create_connection((str(address), port), timeout=min(remaining, HOST_TIMEOUT))
    except OSError as error:
        raise PullError(f"connect failed: {error.strerror or error}") from None
    transport = paramiko.Transport(sock)
    watchdog = threading.Timer(max(0.0, deadline - time.monotonic()), transport.close)
    watchdog.daemon = True
    watchdog.start()
    try:
        options = transport.get_security_options()
        offered = [name for name in options.key_types if key_type_fact(name) in pins]
        if not offered:
            raise PullError("no usable pinned host key")
        options.key_types = offered
        try:
            transport.start_client(timeout=max(0.1, deadline - time.monotonic()))
            server_key = transport.get_remote_server_key()
        except (paramiko.SSHException, OSError, EOFError) as error:
            raise PullError(f"ssh failed: {error}") from None
        kind = key_type_fact(server_key.get_name())
        if kind is None or fingerprint(server_key.asbytes()) != pins.get(kind):
            raise PullError(f"host key mismatch ({server_key.get_name()})")
        try:
            transport.auth_publickey(username, key)
        except paramiko.AuthenticationException:
            raise PullError("auth failed") from None
        except (paramiko.SSHException, OSError, EOFError) as error:
            raise PullError(f"ssh failed: {error}") from None
        yield transport
    finally:
        watchdog.cancel()
        transport.close()
        # A transport that never started doesn't close its socket.
        sock.close()


# --- Storing -------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class StoreResult:
    created: int
    updated: int
    last_window_at: datetime | None
    last_titled_window_at: datetime | None


def _later(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


def store(target: ActivityWatchTarget, result: Pull, *, now: datetime | None = None) -> StoreResult:
    """Upsert the pulled events as ``Activity`` rows keyed by event id."""
    created = updated = 0
    last_window_at: datetime | None = None
    last_titled_window_at: datetime | None = None
    for bucket in result.buckets:
        bucket_events = result.events.get(bucket.id, [])
        if bucket.type == BUCKET_WINDOW:
            for event in bucket_events:
                last_window_at = _later(last_window_at, event.end)
                title = event.data.get("title")
                if isinstance(title, str) and title.strip():
                    last_titled_window_at = _later(last_titled_window_at, event.end)
        if not bucket_events:
            continue
        subj = subject(target.os_user, bucket.id)
        existing: dict[str, Activity] = {}
        keys = [str(event.id) for event in bucket_events]
        for chunk_start in range(0, len(keys), 500):
            chunk = keys[chunk_start : chunk_start + 500]
            for row in Activity.objects.filter(
                device_id=target.device_id, source=Activity.Source.AW, subject=subj, source_key__in=chunk
            ):
                assert row.source_key is not None
                existing[row.source_key] = row
        to_create: list[Activity] = []
        to_update: list[Activity] = []
        for event in bucket_events:
            data = {"bucket_type": bucket.type, **event.data}
            activity = existing.get(str(event.id))
            if activity is None:
                to_create.append(
                    Activity(
                        device_id=target.device_id,
                        source=Activity.Source.AW,
                        subject=subj,
                        start=event.start,
                        end=event.end,
                        data=data,
                        source_key=str(event.id),
                    )
                )
            elif activity.start != event.start or activity.end != event.end or activity.data != data:
                activity.start, activity.end, activity.data = event.start, event.end, data
                to_update.append(activity)
        Activity.objects.bulk_create(to_create, batch_size=500)
        Activity.objects.bulk_update(to_update, ["start", "end", "data"], batch_size=500)
        created += len(to_create)
        updated += len(to_update)
    apply_owner_rules(device_ids=[target.device_id], now=now)
    return StoreResult(created, updated, last_window_at, last_titled_window_at)


# --- Running -------------------------------------------------------------------


Puller = Callable[[ActivityWatchTarget, datetime, float], Pull]


def ssh_puller(key_file: Path) -> Puller:
    """Pull a target over SSH with netrecon's client key."""

    def pull_target(target: ActivityWatchTarget, since: datetime, deadline: float) -> Pull:
        address = target_address(target.device)
        if address is None:
            raise PullError("no address")
        try:
            key = sshkey.load_private_key(key_file)
        except (OSError, paramiko.SSHException) as error:
            raise PullError(f"client key: {error}") from None
        with connect(
            address,
            username=target.ssh_user,
            key=key,
            pins=pinned_host_keys(target.device),
            deadline=deadline,
            port=SSH_PORT,
        ) as transport:
            return pull(SshHttp(transport, target.port, target.api_key, deadline), since)

    return pull_target


def due_targets() -> list[ActivityWatchTarget]:
    """Enabled targets on devices that aren't ignored."""
    return list(
        ActivityWatchTarget.objects.select_related("device").filter(enabled=True, device__ignored=False).order_by("pk")
    )


def _record(target: ActivityWatchTarget, now: datetime, error: str, stored: StoreResult | None) -> None:
    target.last_attempt_at = now
    target.last_error = error[:_MAX_ERROR]
    fields = ["last_attempt_at", "last_error"]
    if stored is not None:
        target.last_success_at = now
        target.last_window_at = _later(target.last_window_at, stored.last_window_at)
        target.last_titled_window_at = _later(target.last_titled_window_at, stored.last_titled_window_at)
        fields += ["last_success_at", "last_window_at", "last_titled_window_at"]
    target.save(update_fields=fields)


def run(*, timeout: float, puller: Puller) -> bool:
    """Pull every due target one after the other, recording a ``ScanRun`` if there are any.

    A target whose device is offline is skipped. One whose port isn't listening
    (nobody logged in) isn't a failure; any other error fails the run."""
    targets = due_targets()
    if not targets:
        # Nothing set up: no ScanRun, and no health check (see health.sources).
        return True
    started = timezone.now()
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    deadline = time.monotonic() + timeout
    lines: list[str] = []
    errors: list[str] = []
    count = 0
    try:
        for target in targets:
            label = f"{target.os_user}@{target.device.pk}:{target.port}"
            if not target.device.is_online(started):
                lines.append(f"{label}: offline")
                continue
            now = timezone.now()
            since = (target.last_success_at or now - INITIAL_LOOKBACK) - OVERLAP
            try:
                result = puller(target, since, deadline)
            except NotListening as error:
                _record(target, now, str(error), None)
                lines.append(f"{label}: {error}")
                continue
            except PullError as error:
                _record(target, now, str(error), None)
                lines.append(f"{label}: {error}")
                errors.append(f"{label}: {error}")
                continue
            except ValueError as error:
                message = f"bad response: {error}"
                _record(target, now, message, None)
                lines.append(f"{label}: {message}")
                errors.append(f"{label}: {message}")
                continue
            with transaction.atomic():
                stored = store(target, result, now=now)
                _record(target, now, "", stored)
            pulled = sum(len(events) for events in result.events.values())
            count += pulled
            lines.append(
                f"{label}: {len(result.buckets)} buckets, {pulled} events, "
                f"{stored.created} new, {stored.updated} updated"
            )
    except Exception as exc:
        logger.exception("Source %s failed", SOURCE)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(exc) or type(exc).__name__
    else:
        scan.status = ScanRun.Status.FAILED if errors else ScanRun.Status.OK
        scan.error = "; ".join(errors)
        scan.observation_count = count
        logger.info("Source %s: %s", SOURCE, "; ".join(lines))
    # Counts only: window titles stay out of the scan log.
    scan.set_raw_output("\n".join(lines))
    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(SOURCE)
    return scan.status == ScanRun.Status.OK
