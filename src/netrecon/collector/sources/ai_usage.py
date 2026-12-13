"""Source: Claude Code, Codex and Antigravity usage limits, CLI versions and logins, over SSH.

Each run opens one SSH connection per ``AiUsageTarget`` as the target's OS user,
whose ``authorized_keys`` makes ``netrecon-ai-usage`` (``install/ai_usage.py``) the
forced command of netrecon's key; the command line names the tool. The host key
must match one the SSH source recorded for the device, as for ActivityWatch.
netrecon's own host is reached over the Docker bridge gateway.

Three layers are kept apart:
- Parsing: ``parse_output``, a pure function from the script's JSON to a ``Probe``.
- I/O: ``run_script`` runs the forced command on an SSH transport from
  ``activitywatch.connect``.
- Storing: ``store`` writes one ``AiUsageSample`` with its ``AiUsageLimit`` rows.
"""

import contextlib
import dataclasses
import ipaddress
import json
import logging
import re
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path

import paramiko
from django.db import transaction
from django.utils import timezone

from netrecon.collector import events, sshkey
from netrecon.collector.sources import activitywatch
from netrecon.collector.sources.activitywatch import PullError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import AiUsageLimit, AiUsageSample, AiUsageTarget, ScanRun

logger = logging.getLogger(__name__)

SOURCE = "ai_usage"
MAX_OUTPUT_BYTES = 1024 * 1024

_MAX_TEXT = 200
_MAX_ERROR = 300
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+\S*")

# Labels for Claude's usage windows; others keep their key as the name.
CLAUDE_WINDOW_NAMES = {
    "five_hour": "5-hour",
    "seven_day": "7-day",
    "seven_day_opus": "7-day Opus",
    "seven_day_sonnet": "7-day Sonnet",
    "seven_day_oauth_apps": "7-day OAuth apps",
}


@dataclasses.dataclass(frozen=True)
class Limit:
    key: str
    group: str
    name: str
    used_fraction: float
    resets_at: datetime | None


@dataclasses.dataclass(frozen=True)
class Identity:
    email: str = ""
    org_id: str = ""
    org_name: str = ""
    plan: str = ""
    login_expires_at: datetime | None = None


@dataclasses.dataclass(frozen=True)
class Probe:
    tool: str
    cli_version: str
    identity: Identity
    limits: list[Limit]
    error: str | None
    # From the script's credential write-back (Claude only).
    credentials: Mapping[str, bool] | None = None
    lifetime_tokens: int | None = None


# --- Parsing -------------------------------------------------------------------


def _text(value: object, limit: int = _MAX_TEXT) -> str:
    return value.strip()[:limit] if isinstance(value, str) else ""


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        return float(value)
    except OverflowError:
        return None


def parse_time(value: object) -> datetime | None:
    """An ISO 8601 time with an offset, in UTC; the Unix epoch (Antigravity's "no reset") is None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    parsed = parsed.astimezone(UTC)
    return None if parsed == datetime(1970, 1, 1, tzinfo=UTC) else parsed


def parse_version(text: object) -> str:
    """``2.1.337 (Claude Code)`` -> ``2.1.337``; else the first line."""
    if not isinstance(text, str):
        return ""
    match = _VERSION_RE.search(text)
    if match is not None:
        return match.group(0)[:100]
    lines = text.strip().splitlines()
    return lines[0][:100] if lines else ""


def _commands(raw: Mapping[str, object]) -> list[Mapping[str, object]]:
    commands = raw.get("commands")
    if not isinstance(commands, list):
        return []
    return [item for item in commands if isinstance(item, dict) and isinstance(item.get("cmd"), list)]


def _find(commands: list[Mapping[str, object]], *args: str) -> Mapping[str, object] | None:
    """The command whose arguments after the tool's name are ``args``."""
    for command in commands:
        cmd = command["cmd"]
        assert isinstance(cmd, list)
        if cmd[1:] == list(args):
            return command
    return None


def _stdout(command: Mapping[str, object] | None) -> str:
    if command is None or command.get("returncode") != 0:
        return ""
    stdout = command.get("stdout")
    return stdout if isinstance(stdout, str) else ""


def _json_object(text: str) -> Mapping[str, object]:
    try:
        parsed = json.loads(text)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _dict(value: object) -> Mapping[str, object]:
    return value if isinstance(value, dict) else {}


def claude_identity(auth_status: Mapping[str, object], profile: Mapping[str, object]) -> Identity:
    """From ``claude auth status``, falling back to ``/api/oauth/profile``. The account's
    UUID and the person's name are left out."""
    account, organization = _dict(profile.get("account")), _dict(profile.get("organization"))
    return Identity(
        email=_text(auth_status.get("email")) or _text(account.get("email")),
        org_id=_text(auth_status.get("orgId")) or _text(organization.get("uuid")),
        org_name=_text(auth_status.get("orgName")) or _text(organization.get("name")),
        plan=_text(auth_status.get("subscriptionType"))
        or _text(auth_status.get("planTier"))
        or _text(organization.get("organization_type")),
        login_expires_at=parse_time(auth_status.get("loginExpiresAt")),
    )


def claude_limits(usage: Mapping[str, object]) -> list[Limit]:
    """Every window in ``/api/oauth/usage`` with a utilization percentage, using the precise one."""
    limits = []
    for key, value in usage.items():
        if not isinstance(value, dict):
            continue
        percent = _number(value.get("utilization_precise"))
        if percent is None:
            percent = _number(value.get("utilization"))
        if percent is None:
            continue
        limits.append(
            Limit(
                key=key[:100],
                group="",
                name=CLAUDE_WINDOW_NAMES.get(key, key)[:_MAX_TEXT],
                used_fraction=percent / 100,
                resets_at=parse_time(value.get("resets_at")),
            )
        )
    return sorted(limits, key=lambda limit: limit.key)


def agy_limits(usage: Mapping[str, object]) -> list[Limit]:
    """``agy --output-format json -p /usage``: groups of buckets with the fraction remaining."""
    limits = []
    groups = _dict(_dict(usage.get("command")).get("data")).get("groups")
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict):
            continue
        buckets = group.get("buckets")
        for bucket in buckets if isinstance(buckets, list) else []:
            if not isinstance(bucket, dict):
                continue
            key = _text(bucket.get("id"), 100)
            remaining = _number(bucket.get("remaining_fraction"))
            if not key or remaining is None:
                continue
            limits.append(
                Limit(
                    key=key,
                    group=_text(group.get("name")),
                    name=_text(bucket.get("name")),
                    used_fraction=max(0.0, 1 - remaining),
                    resets_at=parse_time(bucket.get("reset_time")),
                )
            )
    return sorted(limits, key=lambda limit: limit.key)


def codex_limits(data: Mapping[str, object]) -> list[Limit]:
    """Prefer named buckets, filling missing windows from the legacy rateLimits object."""
    buckets = dict(_dict(data.get("rateLimitsByLimitId")))
    default = _dict(data.get("rateLimits"))
    default_id = _text(default.get("limitId")) or "codex"
    limits: dict[str, Limit] = {}
    for bucket_id, raw in [*buckets.items(), (default_id, default)]:
        bucket = _dict(raw)
        for slot in ("primary", "secondary"):
            window = _dict(bucket.get(slot))
            percent = _number(window.get("usedPercent"))
            if percent is None or not 0 <= percent < float("inf"):
                continue
            reset = _number(window.get("resetsAt"))
            resets_at = None
            if reset is not None and reset > 0:
                with contextlib.suppress(ValueError, OverflowError, OSError):
                    resets_at = datetime.fromtimestamp(reset, UTC)
            minutes = window.get("windowDurationMins")
            name = slot.title()
            if isinstance(minutes, int) and not isinstance(minutes, bool) and minutes > 0:
                name = {300: "5 hours", 10080: "7 days"}.get(minutes, f"{minutes} minutes")[:_MAX_TEXT]
            key = f"{bucket_id[:89]}:{slot}"
            limits.setdefault(
                key, Limit(key, _text(bucket.get("limitName")) or bucket_id[:200], name, percent / 100, resets_at)
            )
    return list(limits.values())


def _credentials(value: object) -> Mapping[str, bool] | None:
    if not isinstance(value, dict):
        return None
    return {key: item for key, item in value.items() if isinstance(key, str) and isinstance(item, bool)}


def parse_output(text: str, tool: str) -> Probe:
    """The JSON ``netrecon-ai-usage`` printed for ``tool``. Raises ``ValueError`` if it isn't that."""
    raw = json.loads(text)
    if not isinstance(raw, dict):
        raise ValueError("not an object")
    error = raw.get("error")
    error_text = (_text(error, _MAX_ERROR) or "failed") if error is not None else None
    if "tool" not in raw and error_text is not None:
        # The script failed before it started the tool (bad command line, busy, ...).
        return Probe(tool=tool, cli_version="", identity=Identity(), limits=[], error=error_text)
    if raw.get("tool") != tool:
        raise ValueError(f"tool {raw.get('tool')!r}, expected {tool!r}")
    commands = _commands(raw)
    version = parse_version(_stdout(_find(commands, "--version")))
    lifetime_tokens = None
    if tool == AiUsageTarget.Tool.CLAUDE:
        responses = _dict(raw.get("responses"))
        identity = claude_identity(
            _json_object(_stdout(_find(commands, "auth", "status"))), _dict(responses.get("profile"))
        )
        limits = claude_limits(_dict(responses.get("usage")))
    elif tool == AiUsageTarget.Tool.CODEX:
        responses = _dict(raw.get("responses"))
        account = _dict(_dict(responses.get("account")).get("account"))
        rates = _dict(responses.get("limits"))
        identity = Identity(
            email=_text(account.get("email"), 254),
            org_name=_text(account.get("workspaceName")),
            plan=_text(account.get("planType"), 100) or _text(_dict(rates.get("rateLimits")).get("planType"), 100),
        )
        limits = codex_limits(rates)
        tokens = _dict(_dict(responses.get("usage")).get("summary")).get("lifetimeTokens")
        if isinstance(tokens, int) and not isinstance(tokens, bool) and 0 <= tokens < 2**63:
            lifetime_tokens = tokens
    else:
        identity = Identity()
        usage = _json_object(_stdout(_find(commands, "--output-format", "json", "-p", "/usage")))
        limits = agy_limits(usage)
        status = usage.get("status")
        if error_text is None and status is not None and status != "SUCCESS":
            error_text = f"status {_text(status, 50)}"
    if error_text is None and not limits:
        error_text = "no limits"
    return Probe(
        tool=tool,
        cli_version=version,
        identity=identity,
        limits=limits,
        error=error_text,
        credentials=_credentials(raw.get("credentials")),
        lifetime_tokens=lifetime_tokens,
    )


def credentials_note(credentials: Mapping[str, bool] | None) -> str:
    """Terse note on a token refresh during the poll, or empty."""
    if not credentials or not credentials.get("refreshed"):
        return ""
    rotated = "rotated" if credentials.get("refresh_token_rotated") else "kept"
    written = "written back" if credentials.get("written_back") else "not written back"
    return f"token refreshed, refresh token {rotated}, {written}"


# --- SSH -------------------------------------------------------------------------


def run_script(transport: paramiko.Transport, tool: str, deadline: float) -> str:
    """Run the forced command for ``tool`` and return what it printed."""

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise PullError("timed out")
        return left

    try:
        channel = transport.open_session(timeout=remaining())
    except (paramiko.SSHException, OSError, EOFError) as error:
        raise PullError(f"session failed: {error}") from None
    with channel:
        try:
            channel.settimeout(remaining())
            channel.exec_command(tool)
            chunks: list[bytes] = []
            size = 0
            while True:
                channel.settimeout(remaining())
                chunk = channel.recv(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_OUTPUT_BYTES:
                    raise PullError("output too large")
                chunks.append(chunk)
        except TimeoutError:
            raise PullError("timed out") from None
        except (paramiko.SSHException, OSError) as error:
            raise PullError(f"exec failed: {error}") from None
    output = b"".join(chunks).decode(errors="replace")
    if not output.strip():
        stderr = _stderr_tail(channel)
        raise PullError(f"no output: {stderr}" if stderr else "no output")
    return output


def _stderr_tail(channel: paramiko.Channel, limit: int = 200) -> str:
    """The last line of what's already buffered on stderr (a missing script, a traceback)."""
    data = b""
    while channel.recv_stderr_ready() and len(data) < 65536:
        data += channel.recv_stderr(4096)
    lines = data.decode(errors="replace").strip().splitlines()
    return lines[-1][-limit:] if lines else ""


# --- Storing -----------------------------------------------------------------------


def store(target: AiUsageTarget, probe: Probe, now: datetime) -> AiUsageSample:
    sample = AiUsageSample.objects.create(
        target=target,
        taken_at=now,
        cli_version=probe.cli_version,
        lifetime_tokens=probe.lifetime_tokens,
        email=probe.identity.email,
        org_id=probe.identity.org_id,
        org_name=probe.identity.org_name,
        plan=probe.identity.plan,
        login_expires_at=probe.identity.login_expires_at,
    )
    AiUsageLimit.objects.bulk_create(
        AiUsageLimit(
            sample=sample,
            key=limit.key,
            group=limit.group,
            name=limit.name,
            used_fraction=limit.used_fraction,
            resets_at=limit.resets_at,
        )
        for limit in probe.limits
    )
    return sample


# --- Running -------------------------------------------------------------------------


Prober = Callable[[AiUsageTarget, float], str]
# netrecon's own host's bridge gateway; raises PullError saying why there isn't one.
HostAddress = Callable[[], ipaddress.IPv4Address]


def target_address(target: AiUsageTarget, host_address: HostAddress) -> IPAddress:
    """netrecon's own host over the bridge gateway, else the device's latest LAN address."""
    if target.device.is_host():
        return host_address()
    address = activitywatch.target_address(target.device)
    if address is None:
        raise PullError("no LAN address seen (not this machine)")
    return address


def ssh_prober(key_file: Path, host_address: HostAddress) -> Prober:
    """Run a target's script over SSH with netrecon's client key."""

    def probe_target(target: AiUsageTarget, deadline: float) -> str:
        address = target_address(target, host_address)
        try:
            key = sshkey.load_private_key(key_file)
        except (OSError, paramiko.SSHException) as error:
            raise PullError(f"client key: {error}") from None
        with activitywatch.connect(
            address,
            username=target.os_user,
            key=key,
            pins=activitywatch.pinned_host_keys(target.device),
            deadline=deadline,
        ) as transport:
            return run_script(transport, target.tool, deadline)

    return probe_target


def due_targets() -> list[AiUsageTarget]:
    """Enabled targets on devices that aren't ignored."""
    return list(
        AiUsageTarget.objects.select_related("device").filter(enabled=True, device__ignored=False).order_by("pk")
    )


def _record(target: AiUsageTarget, now: datetime, error: str) -> None:
    target.last_attempt_at = now
    target.last_error = error[:_MAX_ERROR]
    fields = ["last_attempt_at", "last_error"]
    if not error:
        target.last_success_at = now
        fields.append("last_success_at")
    target.save(update_fields=fields)


def run(*, timeout: float, prober: Prober) -> bool:
    """Poll every due target one after the other, recording a ``ScanRun`` if there are any.

    A target whose device is offline is skipped; any other failure fails the run."""
    targets = due_targets()
    if not targets:
        return True
    started = timezone.now()
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    deadline = time.monotonic() + timeout
    lines: list[str] = []
    errors: list[str] = []
    count = 0
    try:
        for target in targets:
            label = f"{target.tool} {target.os_user}@{target.device.pk}"
            if not target.device.is_online(started):
                lines.append(f"{label}: offline")
                continue
            now = timezone.now()
            probe: Probe | None = None
            try:
                probe = parse_output(prober(target, deadline), target.tool)
            except PullError as error:
                message = str(error)
            except ValueError as error:
                message = f"bad output: {error}"
            else:
                message = probe.error or ""
            if probe is None or message:
                _record(target, now, message)
                lines.append(f"{label}: {message}")
                errors.append(f"{label}: {message}")
                continue
            with transaction.atomic():
                store(target, probe, now)
                _record(target, now, "")
            count += len(probe.limits)
            parts = [probe.cli_version or "no version", f"{len(probe.limits)} limits"]
            note = credentials_note(probe.credentials)
            if note:
                parts.append(note)
            lines.append(f"{label}: {', '.join(parts)}")
    except Exception as exc:
        logger.exception("Source %s failed", SOURCE)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(exc) or type(exc).__name__
    else:
        scan.status = ScanRun.Status.FAILED if errors else ScanRun.Status.OK
        scan.error = "; ".join(errors)
        scan.observation_count = count
        logger.info("Source %s: %s", SOURCE, "; ".join(lines))
    # Versions and counts only: logins stay out of the scan log.
    scan.set_raw_output("\n".join(lines))
    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(SOURCE)
    return scan.status == ScanRun.Status.OK
