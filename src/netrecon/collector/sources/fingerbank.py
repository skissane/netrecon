"""Device and OS identification from DHCP fingerprints via the Fingerbank API.

Three layers:
- Key-file helpers and bounded HTTPS client (``interrogate``) sending only
  ``dhcp_fingerprint`` and ``dhcp_vendor`` (never MAC, hostname, or IP).
- Pure JSON response parsing (``parse_response``) and fact generation
  (``match_facts``).
- Cache, rate-limit, and ingest orchestration (``run``).
"""

import contextlib
import dataclasses
import http.client
import json
import logging
import os
import tempfile
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from django.db import transaction
from django.utils import timezone

from netrecon.collector import events, httpclient, ingest
from netrecon.collector.packets import DHCP_SOURCE
from netrecon.inventory.models import Fact, FingerbankCache, FingerbankState, ScanRun

logger = logging.getLogger(__name__)

SOURCE = "fingerbank"
API_URL = "https://api.fingerbank.org/api/v2/combinations/interrogate"

MAX_RESPONSE_BYTES = 64 * 1024
REQUEST_TIMEOUT = 10.0

CACHE_TTL = timedelta(days=30)
HOUR_WINDOW = timedelta(hours=1)
RATE_LIMIT_COOLDOWN = timedelta(hours=1)
ERROR_BACKOFF_BASE = timedelta(minutes=15)
ERROR_BACKOFF_MAX = timedelta(hours=24)
# Cap lookups per single run to stay safely under Fingerbank's 250/min limit.
MAX_PER_RUN = 200

# Group-readable so web (10001:10001) and collector (0:10001, no DAC_OVERRIDE)
# can both access keys saved in the setgid /data directory.
KEY_FILE_MODE = 0o640


class ApiStatus(StrEnum):
    OK = "ok"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"
    AUTH_ERROR = "auth_error"
    ERROR = "error"


@dataclasses.dataclass(frozen=True)
class FingerbankMatch:
    """One parsed Fingerbank API identification result."""

    device_name: str
    parents: tuple[str, ...] = ()
    os_name: str = ""
    version: str = ""
    score: int | None = None


@dataclasses.dataclass(frozen=True)
class ApiResponse:
    """Classified outcome of a single Fingerbank API call."""

    status: ApiStatus
    match: FingerbankMatch | None = None
    error: str = ""


class Fetcher(Protocol):
    def __call__(
        self,
        dhcp_fingerprint: str,
        vendor_class: str,
        api_key: str,
        /,
        *,
        timeout: float,
    ) -> ApiResponse: ...


def read_api_key(path: Path) -> str | None:
    """Read the Fingerbank API key from ``path``, or None if missing or empty.

    Permission or other I/O errors are raised so callers can report them.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    key = raw.strip()
    return key or None


def validate_api_key(key: str) -> str:
    """Validate and strip a Fingerbank API key, rejecting empty strings,
    whitespace, and control characters."""
    cleaned = key.strip()
    if not cleaned:
        raise ValueError("API key must not be empty.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("API key must not contain whitespace or control characters.")
    return cleaned


def write_api_key(path: Path, key: str) -> None:
    """Atomically write ``key`` to ``path`` with mode ``0o640``."""
    cleaned = validate_api_key(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".fingerbank_api_key.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, KEY_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(cleaned + "\n")
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def delete_api_key(path: Path) -> None:
    """Remove ``path`` if it exists."""
    path.unlink(missing_ok=True)


def mask_api_key(key: str) -> str:
    """Return a non-sensitive representation of ``key`` for display."""
    if len(key) >= 8:
        return f"…{key[-4:]}"
    return "set"


def _sanitize_error(text: str, api_key: str) -> str:
    """Ensure ``api_key`` (raw or URL-encoded) never appears in error text."""
    if not api_key:
        return text
    sanitized = text.replace(api_key, "[redacted]")
    encoded = urllib.parse.quote_plus(api_key)
    if encoded != api_key:
        sanitized = sanitized.replace(encoded, "[redacted]")
    return sanitized


def _nonempty_str(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _parent_names(device: Mapping[str, object]) -> tuple[str, ...]:
    parents = device.get("parents")
    if not isinstance(parents, list):
        return ()
    names = (_nonempty_str(parent.get("name")) for parent in parents if isinstance(parent, dict))
    return tuple(name for name in names if name)


def parse_response(body: str) -> FingerbankMatch | None:
    """Parse a Fingerbank v2 interrogate JSON response into a FingerbankMatch,
    or None if malformed or empty."""
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_device = data.get("device")
    device = raw_device if isinstance(raw_device, dict) else {}
    device_name = _nonempty_str(device.get("name"))
    # Present only when the inputs tie the device to an OS; its name may be empty.
    os_obj = data.get("operating_system")
    os_name = _nonempty_str(os_obj.get("name")) if isinstance(os_obj, dict) else ""
    if not device_name and not os_name:
        return None

    raw_score = data.get("score")
    score: int | None = None
    if isinstance(raw_score, int) and not isinstance(raw_score, bool) and 0 <= raw_score <= 32767:
        score = raw_score

    return FingerbankMatch(
        device_name=device_name,
        parents=_parent_names(device),
        os_name=os_name,
        version=_nonempty_str(data.get("version")),
        score=score,
    )


def match_facts(match: FingerbankMatch) -> tuple[tuple[str, str], ...]:
    """Convert a FingerbankMatch into ``(key, value)`` fact pairs."""
    facts: list[tuple[str, str]] = []
    # Fingerbank lists parents nearest first; the version belongs to the OS when
    # there is one, otherwise to the device.
    version_on_device = bool(match.version) and not match.os_name
    if match.device_name:
        chain = " > ".join([*reversed(match.parents), match.device_name])
        if version_on_device:
            chain = f"{chain} ({match.version})"
        facts.append(("device", chain))
    elif version_on_device:
        facts.append(("version", match.version))
    if match.os_name:
        os_value = f"{match.os_name} {match.version}" if match.version else match.os_name
        facts.append(("os", os_value))
    if match.score is not None:
        facts.append(("score", str(match.score)))
    return tuple(facts)


def _is_no_match(body: bytes) -> bool:
    """Whether a 404 body is Fingerbank's own "no result found" reply."""
    try:
        data = json.loads(body)
    except ValueError:
        return False
    return isinstance(data, dict) and isinstance(data.get("errors"), dict)


def interrogate(
    dhcp_fingerprint: str,
    vendor_class: str,
    api_key: str,
    *,
    timeout: float,
    api_url: str = API_URL,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> ApiResponse:
    """Query the Fingerbank v2 API for one ``(dhcp_fingerprint, vendor_class)``
    combination with bounded timeout, bounded response size, and no redirects.

    Sends only ``dhcp_fingerprint`` and ``dhcp_vendor``; never sends MAC,
    hostname, or IP addresses. Never includes ``api_key`` in errors or logs.
    """
    if timeout <= 0:
        return ApiResponse(ApiStatus.ERROR, error="timed out")

    deadline = time.monotonic() + timeout
    try:
        parsed = urllib.parse.urlsplit(api_url)
        conn = httpclient.open_url(parsed, timeout=timeout)
    except ValueError:
        return ApiResponse(ApiStatus.ERROR, error="invalid API URL")

    query = urllib.parse.urlencode({"key": api_key})
    base_path = parsed.path or "/"
    path = f"{base_path}?{parsed.query}&{query}" if parsed.query else f"{base_path}?{query}"

    payload: dict[str, str] = {"dhcp_fingerprint": dhcp_fingerprint}
    if vendor_class:
        payload["dhcp_vendor"] = vendor_class
    body = json.dumps(payload).encode("utf-8")

    try:
        with httpclient.connected(conn, deadline) as expired:
            conn.request(
                "POST",
                path,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": httpclient.USER_AGENT,
                    "Connection": "close",
                },
            )
            response = conn.getresponse()

            if response.status == 404:
                # A real "no match" carries a JSON "errors" object; anything else
                # (a wrong path, a proxy's page) must not be cached for 30 days.
                body_404 = response.read(max_bytes + 1)
                if len(body_404) <= max_bytes and _is_no_match(body_404):
                    return ApiResponse(ApiStatus.NOT_FOUND)
                return ApiResponse(ApiStatus.ERROR, error="HTTP 404")
            if response.status == 429:
                return ApiResponse(ApiStatus.RATE_LIMITED, error="HTTP 429 rate limited")
            if response.status in (401, 403):
                return ApiResponse(ApiStatus.AUTH_ERROR, error=f"HTTP {response.status} authentication failed")
            if response.status != 200:
                return ApiResponse(ApiStatus.ERROR, error=f"HTTP {response.status}")

            text = httpclient.decode_body(
                response, httpclient.read_body(response, max_bytes=max_bytes, expired=expired)
            )
    except httpclient.ResponseTooLarge as error:
        return ApiResponse(ApiStatus.ERROR, error=str(error))
    except (OSError, http.client.HTTPException) as error:
        return ApiResponse(
            ApiStatus.ERROR,
            error=_sanitize_error(str(error) or type(error).__name__, api_key),
        )

    match = parse_response(text)
    if match is None:
        return ApiResponse(ApiStatus.ERROR, error="invalid JSON response")
    return ApiResponse(ApiStatus.OK, match=match)


def _error_backoff(consecutive_errors: int) -> timedelta:
    multiplier = 1 << max(0, consecutive_errors - 1)
    delay = ERROR_BACKOFF_BASE * multiplier
    return min(delay, ERROR_BACKOFF_MAX)


def _needs_refresh(entry: FingerbankCache | None, now: datetime) -> bool:
    if entry is None:
        return True
    if entry.next_retry_at is not None:
        return entry.next_retry_at <= now
    return now - entry.fetched_at >= CACHE_TTL


def _collect_interface_combinations() -> list[tuple[str, str, str, datetime]]:
    """Return ``(mac, dhcp_fingerprint, vendor_class, fp_last_seen)`` for every
    interface that has a DHCP fingerprint fact."""
    fp_rows = (
        Fact.objects.filter(source=DHCP_SOURCE, key="dhcp_fingerprint")
        .exclude(value="")
        .order_by("-last_seen", "-pk")
        .values_list("interface_id", "interface__mac", "value", "last_seen")
    )
    latest_fp: dict[int, tuple[str, str, datetime]] = {}
    for interface_id, mac, value, last_seen in fp_rows:
        latest_fp.setdefault(interface_id, (mac, value, last_seen))

    if not latest_fp:
        return []

    vc_rows = (
        Fact.objects.filter(source=DHCP_SOURCE, key="vendor_class", interface_id__in=latest_fp)
        .exclude(value="")
        .order_by("-last_seen", "-pk")
        .values_list("interface_id", "value")
    )
    latest_vc: dict[int, str] = {}
    for interface_id, value in vc_rows:
        latest_vc.setdefault(interface_id, value)

    return [
        (mac, fp, latest_vc.get(interface_id, ""), last_seen)
        for interface_id, (mac, fp, last_seen) in latest_fp.items()
    ]


def _entry_to_match(entry: FingerbankCache) -> FingerbankMatch:
    parents = tuple(p for p in entry.device_parents if isinstance(p, str) and p)
    return FingerbankMatch(
        device_name=entry.device_name,
        parents=parents,
        os_name=entry.os_name,
        version=entry.version,
        score=entry.score,
    )


def _cache_answer(fp: str, vc: str, match: FingerbankMatch | None, now: datetime) -> FingerbankCache:
    """Store Fingerbank's match for a combination, or that it has none."""
    status = FingerbankCache.Status.OK if match is not None else FingerbankCache.Status.NOT_FOUND
    found = match or FingerbankMatch(device_name="")
    entry, _ = FingerbankCache.objects.update_or_create(
        dhcp_fingerprint=fp,
        vendor_class=vc,
        defaults={
            "status": status,
            "device_name": found.device_name[:255],
            "device_parents": list(found.parents),
            "os_name": found.os_name[:255],
            "version": found.version[:100],
            "score": found.score,
            "fetched_at": now,
            "next_retry_at": now + CACHE_TTL,
            "consecutive_errors": 0,
            "last_error": "",
        },
    )
    return entry


def _cache_error(fp: str, vc: str, existing: FingerbankCache | None, error: str, now: datetime) -> FingerbankCache:
    """Store a failed lookup, to be retried after a backoff."""
    errors = (existing.consecutive_errors if existing is not None else 0) + 1
    retry_at = now + _error_backoff(errors)
    if existing is not None and existing.status == FingerbankCache.Status.OK:
        # Keep the previously cached identification active while backing off.
        existing.consecutive_errors = errors
        existing.next_retry_at = retry_at
        existing.last_error = error
        existing.save(update_fields=["consecutive_errors", "next_retry_at", "last_error"])
        return existing
    entry, _ = FingerbankCache.objects.update_or_create(
        dhcp_fingerprint=fp,
        vendor_class=vc,
        defaults={
            "status": FingerbankCache.Status.ERROR,
            "fetched_at": now,
            "next_retry_at": retry_at,
            "consecutive_errors": errors,
            "last_error": error,
        },
    )
    return entry


class _Lookups:
    """One run's API lookups: updates ``cache`` and the saved ``FingerbankState``, within the rate limits."""

    def __init__(self, cache: dict[tuple[str, str], FingerbankCache], api_key: str, now: datetime | None) -> None:
        self.cache = cache
        self.requests = 0
        self.auth_error: str | None = None
        self._api_key = api_key
        self._fixed_now = now
        self._state, _ = FingerbankState.objects.get_or_create(pk=1)

    def _now(self) -> datetime:
        return self._fixed_now or timezone.now()

    def start_hour_window(self, started: datetime) -> None:
        """Reset the hourly request count if its hour is over."""
        state = self._state
        if state.hour_window_start is None or started - state.hour_window_start >= HOUR_WINDOW:
            state.hour_window_start = started
            state.hour_request_count = 0
            state.save(update_fields=["hour_window_start", "hour_request_count"])

    def _is_capped(self, max_per_hour: int) -> bool:
        state = self._state
        if state.rate_limited_until is not None and state.rate_limited_until > self._now():
            logger.info("Fingerbank rate limited until %s; skipping lookups", state.rate_limited_until)
            return True
        if state.hour_request_count >= max_per_hour or self.requests >= MAX_PER_RUN:
            logger.info(
                "Fingerbank lookup cap reached (%d/%d this hour, %d this run)",
                state.hour_request_count,
                max_per_hour,
                self.requests,
            )
            return True
        return False

    def look_up(self, combos: Sequence[tuple[str, str]], fetch: Fetcher, *, max_per_hour: int, deadline: float) -> None:
        """Look up ``combos`` until done, out of time, capped, or refused by the API."""
        for fp, vc in combos:
            if self._is_capped(max_per_hour):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            resp = fetch(fp, vc, self._api_key, timeout=min(REQUEST_TIMEOUT, remaining))
            self.requests += 1
            if not self._store(fp, vc, resp):
                break

    @transaction.atomic
    def _store(self, fp: str, vc: str, resp: ApiResponse) -> bool:
        """Record a response; False if there's no point asking for more."""
        now = self._now()
        state = self._state
        state.hour_request_count += 1
        state.last_lookup_at = now
        go_on = True
        if resp.status == ApiStatus.NOT_FOUND or (resp.status == ApiStatus.OK and resp.match is not None):
            match = resp.match if resp.status == ApiStatus.OK else None
            self.cache[(fp, vc)] = _cache_answer(fp, vc, match, now)
            state.last_status = FingerbankState.Status.OK
            state.last_error = ""
            state.rate_limited_until = None
        elif resp.status == ApiStatus.RATE_LIMITED:
            state.rate_limited_until = now + RATE_LIMIT_COOLDOWN
            state.last_status = FingerbankState.Status.RATE_LIMITED
            state.last_error = _sanitize_error(resp.error or "HTTP 429 rate limited", self._api_key)
            logger.warning("Fingerbank API rate limited; pausing lookups for 1 hour")
            go_on = False
        elif resp.status == ApiStatus.AUTH_ERROR:
            self.auth_error = _sanitize_error(resp.error or "authentication failed", self._api_key)
            state.last_status = FingerbankState.Status.AUTH_ERROR
            state.last_error = self.auth_error
            logger.warning("Fingerbank API authentication failed: %s", self.auth_error)
            go_on = False
        else:
            error = _sanitize_error(resp.error or "request failed", self._api_key)
            self.cache[(fp, vc)] = _cache_error(fp, vc, self.cache.get((fp, vc)), error, now)
            state.last_status = FingerbankState.Status.ERROR
            state.last_error = error
            logger.warning("Fingerbank lookup failed: %s", error)
        state.save()
        return go_on


def _cached_observations(
    interface_combos: Sequence[tuple[str, str, str, datetime]], cache: Mapping[tuple[str, str], FingerbankCache]
) -> list[ingest.Observation]:
    """The facts cached for each interface's DHCP fingerprint and vendor class."""
    observations: list[ingest.Observation] = []
    for mac, fp, vc, fp_last_seen in interface_combos:
        entry = cache.get((fp, vc))
        if entry is None or entry.status != FingerbankCache.Status.OK:
            continue
        facts = match_facts(_entry_to_match(entry))
        if facts:
            observations.append(
                ingest.Observation(mac=mac, source=SOURCE, seen=fp_last_seen, address=None, facts=facts)
            )
    return observations


def run(
    api_key_file: Path,
    *,
    timeout: float,
    max_per_hour: int,
    gap: timedelta,
    now: datetime | None = None,
    fetch: Fetcher = interrogate,
) -> bool:
    """Enrich interfaces that have DHCP fingerprints using the Fingerbank API.

    When no API key is configured, returns ``True`` immediately without making
    any network requests. Cached results are reused for 30 days; rate limits
    and transient errors are tracked in ``FingerbankState`` and
    ``FingerbankCache``.
    """
    started = now or timezone.now()
    try:
        api_key = read_api_key(api_key_file)
    except OSError as error:
        message = f"could not read API key: {error}"
        logger.warning("%s", message)
        ScanRun.objects.create(
            source=SOURCE,
            started=started,
            finished=now or timezone.now(),
            status=ScanRun.Status.FAILED,
            error=message,
        )
        events.check_source_failures(SOURCE)
        return False

    if api_key is None:
        return True

    deadline = time.monotonic() + timeout
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    try:
        interface_combos = _collect_interface_combinations()
        unique_combos = sorted({(fp, vc) for _mac, fp, vc, _seen in interface_combos})
        cache: dict[tuple[str, str], FingerbankCache] = {
            (entry.dhcp_fingerprint, entry.vendor_class): entry
            for entry in FingerbankCache.objects.filter(dhcp_fingerprint__in={fp for fp, _vc in unique_combos})
        }
        lookups = _Lookups(cache, api_key, now)
        lookups.start_hour_window(started)
        to_fetch = [combo for combo in unique_combos if _needs_refresh(cache.get(combo), started)]
        lookups.look_up(to_fetch, fetch, max_per_hour=max_per_hour, deadline=deadline)
        result = ingest.ingest(_cached_observations(interface_combos, cache), gap=gap)
    except Exception as error:
        message = _sanitize_error(str(error) or type(error).__name__, api_key)
        logger.warning("Source %s failed: %s", SOURCE, message)
        scan.status = ScanRun.Status.FAILED
        scan.error = message
    else:
        scan.observation_count = result.observations
        scan.new_interface_count = result.new_interfaces
        if result.interface_ids:
            scan.interfaces.set(result.interface_ids)
        if lookups.auth_error is not None:
            scan.status = ScanRun.Status.FAILED
            scan.error = lookups.auth_error
        else:
            scan.status = ScanRun.Status.OK
            logger.info(
                "Source %s: %d observations, %d API lookups",
                SOURCE,
                result.observations,
                lookups.requests,
            )

    scan.finished = now or timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(SOURCE)
        return False
    return True
