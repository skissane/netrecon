"""Host-triggered upgrade state, file I/O, and duration-based down threshold.

The host's ``netrecon-upgrade.service`` writes ``status.json`` and ``upgrade.log``
into ``NETRECON_UPGRADE_DIR`` (mounted read-only at ``/upgrade`` in the web container),
and watches ``/upgrade/request`` (a single-file writable bind mount) via
``netrecon-upgrade.path``.
"""

import json
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from netrecon.core import version
from netrecon.core.durations import format_duration
from netrecon.inventory.models import UpgradeRun

STATUS_FILE = "status.json"
LOG_FILE = "upgrade.log"
REQUEST_FILE = "request"

HOST_STATES = frozenset({"idle", "running", "ok", "failed"})

MAX_LOG_BYTES = 64 * 1024
MAX_LOG_LINES = 200

REQUEST_PICKUP_TIMEOUT = timedelta(seconds=60)
REQUEST_MATCH_WINDOW = timedelta(minutes=15)
# How long after a run finishes its target is checked against the running SHA.
VERIFY_WINDOW = timedelta(minutes=15)

DEFAULT_DOWN_TIMEOUT_SECONDS = 180
MIN_DOWN_TIMEOUT_SECONDS = 120
MAX_DOWN_TIMEOUT_SECONDS = 900
RECENT_RUNS_WINDOW = 10
DOWN_TIMEOUT_MULTIPLIER = 2.0

POLL_INTERVAL_SECONDS = 2

_HEX_SHA = re.compile(r"^[0-9a-f]{7,40}$")


class UpgradeState(StrEnum):
    """The six states shown on the upgrade progress page."""

    IDLE = "idle"
    REQUESTED = "requested"
    RUNNING = "running"
    DOWN = "down"
    OK = "ok"
    FAILED = "failed"


@dataclass(frozen=True)
class PreflightStatus:
    """Checkout preflight state from ``status.json``."""

    ok: bool
    branch: str | None
    dirty: bool | None
    head: str | None
    reason: str | None
    checked_at: datetime | None


@dataclass(frozen=True)
class UpgradePhase:
    """One phase of an upgrade from ``status.json``: ``seconds`` is None while it runs."""

    name: str
    started_at: datetime
    seconds: float | None


@dataclass(frozen=True)
class HostUpgradeStatus:
    """Parsed contents of ``status.json`` written by ``install/upgrade.py``."""

    state: str
    from_sha: str | None
    to_sha: str | None
    started_at: datetime | None
    finished_at: datetime | None
    exit_code: int | None
    preflight: PreflightStatus | None
    phases: tuple[UpgradePhase, ...] = ()


@dataclass(frozen=True)
class PhaseRow:
    """A phase as the Upgrade page and the deploy status show it."""

    name: str
    started_at: datetime
    started_at_iso: str
    seconds: float | None
    label: str
    running: bool


@dataclass(frozen=True)
class UpgradeRequestInfo:
    """Parsed contents of ``/upgrade/request`` written by the web UI."""

    requested_at: datetime
    from_sha: str
    target_sha: str
    requested_by: str


@dataclass(frozen=True)
class UpgradeSnapshot:
    """Authoritative server-side view of an upgrade for templates and polling."""

    state: UpgradeState
    summary: str
    from_sha: str
    from_short: str
    target_sha: str
    target_short: str
    running_sha: str
    running_short: str
    started_at: datetime | None
    started_at_iso: str
    finished_at: datetime | None
    finished_at_iso: str
    duration_label: str
    exit_code: int | None
    preflight: PreflightStatus | None
    status_error: str
    log_tail: str
    log_truncated: bool
    is_active: bool
    phases: tuple[PhaseRow, ...] = ()


def format_utc_iso(value: datetime | None) -> str:
    """UTC timestamp formatted for ``core/static/core/local_times.js``."""
    if value is None:
        return ""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def same_commit(left: str, right: str) -> bool:
    """True when ``left`` and ``right`` name the same commit (handling short vs full SHAs)."""
    a = left.strip().lower()
    b = right.strip().lower()
    if not _HEX_SHA.fullmatch(a) or not _HEX_SHA.fullmatch(b):
        return False
    return a.startswith(b) or b.startswith(a)


def _parse_iso_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _opt_str(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _opt_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _opt_bool(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _parse_preflight(raw: object) -> PreflightStatus | None:
    if not isinstance(raw, dict):
        return None
    ok = _opt_bool(raw.get("ok"))
    if ok is None:
        return None
    return PreflightStatus(
        ok=ok,
        branch=_opt_str(raw.get("branch")),
        dirty=_opt_bool(raw.get("dirty")),
        head=_opt_str(raw.get("head")),
        reason=_opt_str(raw.get("reason")),
        checked_at=_parse_iso_datetime(raw.get("checked_at")),
    )


def _opt_seconds(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
        return None
    return float(value)


def _parse_phases(raw: object) -> tuple[UpgradePhase, ...]:
    """The well-formed entries of ``status.json``'s ``phases`` list."""
    if not isinstance(raw, list):
        return ()
    phases = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        name, started_at = _opt_str(item.get("name")), _parse_iso_datetime(item.get("started_at"))
        if name is not None and started_at is not None:
            phases.append(UpgradePhase(name, started_at, _opt_seconds(item.get("seconds"))))
    return tuple(phases)


def phase_rows(phases: Sequence[UpgradePhase], running_until: datetime | None) -> tuple[PhaseRow, ...]:
    """The phases with their lengths, counting an unfinished phase up to ``running_until``, if given (the run
    is still going), else leaving its length unknown (the run was interrupted)."""
    rows = []
    for phase in phases:
        seconds = phase.seconds
        running = seconds is None and running_until is not None
        if seconds is None and running_until is not None:
            seconds = max((running_until - phase.started_at).total_seconds(), 0.0)
        rows.append(
            PhaseRow(
                name=phase.name,
                started_at=phase.started_at,
                started_at_iso=format_utc_iso(phase.started_at),
                seconds=seconds,
                label="" if seconds is None else format_duration(timedelta(seconds=seconds), whole_seconds=True),
                running=running,
            )
        )
    return tuple(rows)


def phase_summary(phases: object) -> str:
    """``UpgradeRun.phases`` in a line, such as "git 2s, image 15s, restart 48s, check 1m 2s"."""
    if not isinstance(phases, list):
        return ""
    parts = []
    for item in phases:
        if not isinstance(item, dict) or not isinstance(name := item.get("name"), str):
            continue
        seconds = _opt_seconds(item.get("seconds"))
        length = "?" if seconds is None else format_duration(timedelta(seconds=seconds), whole_seconds=True)
        parts.append(f"{name} {length}")
    return ", ".join(parts)


def parse_status_json(text: str) -> HostUpgradeStatus | None:
    """Parse ``status.json`` text into a ``HostUpgradeStatus``, or ``None`` if invalid."""
    try:
        data: Any = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    state = data.get("state")
    if not isinstance(state, str) or state not in HOST_STATES:
        return None
    return HostUpgradeStatus(
        state=state,
        from_sha=_opt_str(data.get("from_sha")),
        to_sha=_opt_str(data.get("to_sha")),
        started_at=_parse_iso_datetime(data.get("started_at")),
        finished_at=_parse_iso_datetime(data.get("finished_at")),
        exit_code=_opt_int(data.get("exit_code")),
        preflight=_parse_preflight(data.get("preflight")),
        phases=_parse_phases(data.get("phases")),
    )


def read_status(upgrade_dir: Path | None) -> tuple[HostUpgradeStatus | None, str]:
    """Read ``status.json`` from ``upgrade_dir``, returning ``(status, error_reason)``."""
    if upgrade_dir is None:
        return None, "upgrade dir not configured"
    path = upgrade_dir / STATUS_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None, "status.json missing"
    except OSError as error:
        return None, f"cannot read status.json: {error.strerror or error}"
    status = parse_status_json(text)
    if status is None:
        return None, "invalid status.json"
    return status, ""


def parse_request_json(text: str) -> UpgradeRequestInfo | None:
    """Parse ``/upgrade/request`` JSON text, returning ``None`` when empty or malformed."""
    if not text.strip():
        return None
    try:
        data: Any = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    requested_at = _parse_iso_datetime(data.get("requested_at"))
    if requested_at is None:
        return None
    return UpgradeRequestInfo(
        requested_at=requested_at,
        from_sha=(_opt_str(data.get("from_sha")) or "").lower(),
        target_sha=(_opt_str(data.get("target_sha")) or "").lower(),
        requested_by=_opt_str(data.get("requested_by")) or "",
    )


def read_request(upgrade_dir: Path | None) -> UpgradeRequestInfo | None:
    """Read ``/upgrade/request`` tolerantly; returns ``None`` if absent, empty, or invalid."""
    if upgrade_dir is None:
        return None
    path = upgrade_dir / REQUEST_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    return parse_request_json(text)


def write_request(
    upgrade_dir: Path,
    *,
    from_sha: str,
    target_sha: str,
    requested_by: str,
    requested_at: datetime,
) -> None:
    """Write ``/upgrade/request`` in place (never renaming into the read-only ``/upgrade`` mount)."""
    payload = {
        "requested_at": requested_at.astimezone(UTC).isoformat(),
        "from_sha": from_sha.strip().lower(),
        "target_sha": target_sha.strip().lower(),
        "requested_by": requested_by,
    }
    encoded = (json.dumps(payload) + "\n").encode("utf-8")
    path = upgrade_dir / REQUEST_FILE
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    try:
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def read_log_tail(
    upgrade_dir: Path | None,
    *,
    max_bytes: int = MAX_LOG_BYTES,
    max_lines: int = MAX_LOG_LINES,
) -> tuple[str, bool]:
    """Read a bounded tail of ``upgrade.log``; returns ``(text, truncated)``."""
    if upgrade_dir is None:
        return "", False
    path = upgrade_dir / LOG_FILE
    try:
        with path.open("rb") as log_file:
            log_file.seek(0, os.SEEK_END)
            size = log_file.tell()
            if size <= 0:
                return "", False
            truncated = False
            if size > max_bytes:
                log_file.seek(size - max_bytes)
                raw = log_file.read(max_bytes)
                truncated = True
                newline = raw.find(b"\n")
                raw = raw[newline + 1 :] if newline != -1 else b""
            else:
                log_file.seek(0)
                raw = log_file.read()
    except OSError:
        return "", False
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
        truncated = True
    return "\n".join(lines), truncated


def record_completed_run(status: HostUpgradeStatus | None) -> UpgradeRun | None:
    """Persist a completed ``status.json`` run in ``UpgradeRun`` once (keyed on ``started_at``)."""
    if (
        status is None
        or status.state not in (UpgradeRun.Status.OK, UpgradeRun.Status.FAILED)
        or status.started_at is None
        or status.finished_at is None
        or status.finished_at < status.started_at
    ):
        return None
    duration = (status.finished_at - status.started_at).total_seconds()
    # A finished run never changes, so polls only read once it is recorded.
    run, _ = UpgradeRun.objects.get_or_create(
        started_at=status.started_at,
        defaults={
            "finished_at": status.finished_at,
            "duration_seconds": duration,
            "status": status.state,
            "from_sha": (status.from_sha or "")[:40],
            "to_sha": (status.to_sha or "")[:40],
            "exit_code": status.exit_code,
            "phases": [{"name": phase.name, "seconds": phase.seconds} for phase in status.phases],
        },
    )
    return run


def down_timeout_seconds(past_durations: Sequence[float]) -> int:
    """Derive the down-time failure threshold from past successful upgrade durations."""
    valid = [value for value in past_durations if value >= 0]
    if not valid:
        return DEFAULT_DOWN_TIMEOUT_SECONDS
    scaled = round(max(valid) * DOWN_TIMEOUT_MULTIPLIER)
    return max(MIN_DOWN_TIMEOUT_SECONDS, min(MAX_DOWN_TIMEOUT_SECONDS, scaled))


def current_down_timeout_seconds() -> int:
    """Compute the down threshold from the most recent successful ``UpgradeRun`` rows."""
    durations = list(
        UpgradeRun.objects.filter(status=UpgradeRun.Status.OK)
        .order_by("-started_at")
        .values_list("duration_seconds", flat=True)[:RECENT_RUNS_WINDOW]
    )
    return down_timeout_seconds(durations)


def _request_matches_run(request_info: UpgradeRequestInfo | None, host_status: HostUpgradeStatus | None) -> bool:
    if request_info is None or host_status is None or host_status.started_at is None:
        return False
    if request_info.requested_at > host_status.started_at:
        return False
    if (host_status.started_at - request_info.requested_at) <= REQUEST_MATCH_WINDOW:
        return True
    return bool(
        host_status.from_sha and request_info.from_sha and same_commit(host_status.from_sha, request_info.from_sha)
    )


def _finished_target(host_status: HostUpgradeStatus, request: UpgradeRequestInfo | None) -> str:
    """The commit a finished run went to: the host's checkout HEAD, else its request's target.

    The request's target is the version check's latest master, which may be older than what the host pulled.
    """
    if host_status.to_sha:
        return host_status.to_sha.lower()
    return request.target_sha if request is not None else ""


@dataclass(frozen=True)
class _Run:
    """The upgrade a snapshot describes: requested, running or finished."""

    state: UpgradeState
    summary: str
    from_sha: str
    target_sha: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_label: str = ""
    exit_code: int | None = None


def _requested_run(request: UpgradeRequestInfo, now: datetime) -> _Run:
    elapsed = now - request.requested_at
    duration_label = format_duration(elapsed, whole_seconds=True)
    picked_up_late = elapsed > REQUEST_PICKUP_TIMEOUT
    return _Run(
        state=UpgradeState.FAILED if picked_up_late else UpgradeState.REQUESTED,
        summary="request not picked up" if picked_up_late else f"requested ({duration_label})",
        from_sha=request.from_sha,
        target_sha=request.target_sha,
        started_at=request.requested_at,
        duration_label=duration_label,
    )


def _ongoing_run(host_status: HostUpgradeStatus, request: UpgradeRequestInfo | None, now: datetime) -> _Run:
    started_at = host_status.started_at
    duration_label = format_duration(now - started_at, whole_seconds=True) if started_at is not None else ""
    from_sha = host_status.from_sha or (request.from_sha if request is not None else "")
    target_sha = (request.target_sha if request is not None else "") or host_status.to_sha or ""
    return _Run(
        state=UpgradeState.RUNNING,
        summary=f"running ({duration_label})" if duration_label else "running",
        from_sha=from_sha.lower(),
        target_sha=target_sha.lower(),
        started_at=started_at,
        duration_label=duration_label,
    )


def _finished_run(
    host_status: HostUpgradeStatus, request: UpgradeRequestInfo | None, *, running: str, now: datetime
) -> _Run:
    started_at, finished_at = host_status.started_at, host_status.finished_at
    target_sha = _finished_target(host_status, request)
    # A later upgrade outside the web UI leaves status.json behind, so the
    # running SHA only says something about a run that just finished.
    just_finished = finished_at is not None and now - finished_at <= VERIFY_WINDOW
    if host_status.state == "failed":
        state = UpgradeState.FAILED
        summary = f"failed (exit {host_status.exit_code})" if host_status.exit_code is not None else "failed"
    elif just_finished and target_sha and not (running and same_commit(running, target_sha)):
        state = UpgradeState.FAILED
        summary = f"status ok, still on {version.short_sha(running)}" if running else "status ok, unknown running sha"
    else:
        state = UpgradeState.OK
        summary = f"ok ({version.short_sha(target_sha)})" if target_sha else "ok"
    duration_label = ""
    if started_at is not None and finished_at is not None:
        duration_label = format_duration(finished_at - started_at, whole_seconds=True)
    return _Run(
        state=state,
        summary=summary,
        from_sha=(host_status.from_sha or "").lower(),
        target_sha=target_sha,
        started_at=started_at,
        finished_at=finished_at,
        duration_label=duration_label,
        exit_code=host_status.exit_code,
    )


def build_snapshot(
    host_status: HostUpgradeStatus | None,
    request_info: UpgradeRequestInfo | None,
    *,
    running_sha: str,
    now: datetime,
    status_error: str = "",
    log_tail: str = "",
    log_truncated: bool = False,
) -> UpgradeSnapshot:
    """Derive the server-side upgrade snapshot from ``status.json``, ``request``, and running SHA."""
    running = running_sha.strip().lower()
    host_state = host_status.state if host_status is not None else ""
    own_request = request_info if _request_matches_run(request_info, host_status) else None
    request_is_newer = request_info is not None and (
        host_status is None or host_status.started_at is None or request_info.requested_at > host_status.started_at
    )
    phases: tuple[PhaseRow, ...] = ()
    if host_status is not None and host_state == "running":
        run = _ongoing_run(host_status, own_request, now)
        phases = phase_rows(host_status.phases, now)
    elif request_info is not None and request_is_newer:
        run = _requested_run(request_info, now)
    elif host_status is not None and host_state in ("ok", "failed"):
        run = _finished_run(host_status, own_request, running=running, now=now)
        phases = phase_rows(host_status.phases, None)
    else:
        run = _Run(UpgradeState.IDLE, status_error or "idle", from_sha=running)

    return UpgradeSnapshot(
        state=run.state,
        summary=run.summary,
        from_sha=run.from_sha,
        from_short=version.short_sha(run.from_sha),
        target_sha=run.target_sha,
        target_short=version.short_sha(run.target_sha),
        running_sha=running,
        running_short=version.short_sha(running),
        started_at=run.started_at,
        started_at_iso=format_utc_iso(run.started_at),
        finished_at=run.finished_at,
        finished_at_iso=format_utc_iso(run.finished_at),
        duration_label=run.duration_label,
        exit_code=run.exit_code,
        preflight=host_status.preflight if host_status is not None else None,
        status_error=status_error,
        log_tail=log_tail,
        log_truncated=log_truncated,
        is_active=run.state in (UpgradeState.REQUESTED, UpgradeState.RUNNING),
        phases=phases,
    )


@dataclass(frozen=True)
class UpgradeAvailability:
    """Whether the UI should show the Upgrade button, a preflight reason, or an active link."""

    can_upgrade: bool
    active: bool
    reason: str


def upgrade_availability(
    upgrade_dir: Path | None,
    *,
    has_update: bool,
    snapshot: UpgradeSnapshot,
) -> UpgradeAvailability:
    """Compute upgrade button/status visibility for the Health and Upgrade pages."""
    if snapshot.is_active:
        return UpgradeAvailability(can_upgrade=False, active=True, reason="")
    if upgrade_dir is None:
        return UpgradeAvailability(can_upgrade=False, active=False, reason="")
    if snapshot.status_error:
        return UpgradeAvailability(can_upgrade=False, active=False, reason=snapshot.status_error)
    if snapshot.preflight is None:
        return UpgradeAvailability(can_upgrade=False, active=False, reason="preflight missing")
    if not snapshot.preflight.ok:
        return UpgradeAvailability(
            can_upgrade=False,
            active=False,
            reason=snapshot.preflight.reason or "preflight failed",
        )
    return UpgradeAvailability(can_upgrade=has_update, active=False, reason="")


def request_problem(upgrade_dir: Path | None, snapshot: UpgradeSnapshot) -> str | None:
    """Why the host can't be asked to upgrade now, or None if it can."""
    if snapshot.is_active:
        return "upgrade already running"
    if upgrade_dir is None:
        return "upgrade dir not configured"
    if snapshot.status_error:
        return snapshot.status_error
    if snapshot.preflight is None or not snapshot.preflight.ok:
        reason = (snapshot.preflight.reason if snapshot.preflight else None) or "preflight failed"
        return f"preflight failed: {reason}"
    return None


def load_snapshot(upgrade_dir: Path | None, *, now: datetime, include_log: bool = True) -> UpgradeSnapshot:
    """Read host upgrade files, record any completed run, and build an ``UpgradeSnapshot``."""
    host_status, status_error = read_status(upgrade_dir)
    if host_status is not None:
        record_completed_run(host_status)
    request_info = read_request(upgrade_dir)
    log_tail, log_truncated = read_log_tail(upgrade_dir) if include_log else ("", False)
    return build_snapshot(
        host_status,
        request_info,
        running_sha=version.running_sha(),
        now=now,
        status_error=status_error,
        log_tail=log_tail,
        log_truncated=log_truncated,
    )
