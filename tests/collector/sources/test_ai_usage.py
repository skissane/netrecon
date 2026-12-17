import contextlib
import ipaddress
import json
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import override

import paramiko
import pytest
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector.sources import activitywatch as aw
from netrecon.collector.sources import ai_usage
from netrecon.inventory.models import AiUsageLimit, AiUsageSample, AiUsageTarget, ScanRun
from tests.collector.sources.test_activitywatch import new_key, pin
from tests.fixtures import read_fixture
from tests.inventory.factories import T0, make_interface, make_sighting

CLAUDE = read_fixture("ai_usage_claude.json")
AGY = read_fixture("ai_usage_agy.json")

_macs = iter(f"02:00:5e:00:02:{n:02x}" for n in range(256))


def make_target(*, online: bool = True, tool: str = AiUsageTarget.Tool.CLAUDE, **fields: object) -> AiUsageTarget:
    seen = timezone.now() if online else T0
    interface = make_interface(next(_macs), first_seen=seen)
    make_sighting(interface, "192.0.2.30", first_seen=seen)
    fields.setdefault("os_user", "alice")
    return AiUsageTarget.objects.create(device=interface.device, tool=tool, **fields)


# --- Parsing -----------------------------------------------------------------


def test_parse_claude() -> None:
    probe = ai_usage.parse_output(CLAUDE, "claude")
    assert probe.error is None
    assert probe.cli_version == "2.1.300"
    assert probe.identity == ai_usage.Identity(
        email="alice@example.com",
        org_id="00000000-0000-4000-8000-000000000001",
        org_name="alice@example.com's Organization",
        plan="pro",
        login_expires_at=datetime(2026, 1, 15, 10, 0, tzinfo=UTC),
    )
    assert [
        (limit.key, limit.group, limit.name, round(limit.used_fraction, 4), limit.resets_at) for limit in probe.limits
    ] == [
        ("five_hour", "", "5-hour", 0.073, datetime(2026, 1, 1, 16, 59, 59, 654679, tzinfo=UTC)),
        ("seven_day", "", "7-day", 0.722, datetime(2026, 1, 4, 23, 59, 59, 654696, tzinfo=UTC)),
        # No precise figure: the rounded one.
        ("seven_day_sonnet", "", "7-day Sonnet", 0.12, None),
    ]
    assert probe.credentials == {"refreshed": False, "refresh_token_rotated": False, "written_back": False}


def test_parse_claude_identity_falls_back_to_profile() -> None:
    raw = json.loads(CLAUDE)
    raw["commands"][1]["returncode"] = 1
    probe = ai_usage.parse_output(json.dumps(raw), "claude")
    assert probe.identity == ai_usage.Identity(
        email="alice@example.com",
        org_id="00000000-0000-4000-8000-000000000001",
        org_name="alice@example.com's Organization",
        plan="claude_pro",
    )


def test_parse_agy() -> None:
    probe = ai_usage.parse_output(AGY, "agy")
    assert probe.error is None
    assert probe.cli_version == "1.4.2"
    assert probe.identity == ai_usage.Identity()
    assert probe.limits == [
        ai_usage.Limit(
            "3p-5h", "Claude and GPT models", "Five Hour Limit Remaining", 0.0, None
        ),  # 1970-01-01 means no reset.
        ai_usage.Limit(
            "3p-weekly",
            "Claude and GPT models",
            "Weekly Limit Remaining",
            0.5,
            datetime(2026, 1, 7, 5, 27, 1, tzinfo=UTC),
        ),
        ai_usage.Limit(
            "gemini-5h", "Gemini Models", "Five Hour Limit Remaining", 0.0, datetime(2026, 1, 1, 17, 57, 53, tzinfo=UTC)
        ),
        ai_usage.Limit(
            "gemini-weekly",
            "Gemini Models",
            "Weekly Limit Remaining",
            0.75,
            datetime(2026, 1, 2, 23, 2, 14, tzinfo=UTC),
        ),
    ]


def test_parse_agy_status_not_success() -> None:
    raw = json.loads(AGY)
    usage = json.loads(raw["commands"][1]["stdout"])
    usage["status"] = "ERROR"
    raw["commands"][1]["stdout"] = json.dumps(usage)
    assert ai_usage.parse_output(json.dumps(raw), "agy").error == "status ERROR"


def test_parse_errors() -> None:
    assert ai_usage.parse_output('{"error": "busy"}', "claude").error == "busy"
    raw = json.loads(CLAUDE)
    raw["error"] = "claude -p /usage: exit 1"
    assert ai_usage.parse_output(json.dumps(raw), "claude").error == "claude -p /usage: exit 1"
    raw["error"] = None
    raw["responses"]["usage"] = None
    assert ai_usage.parse_output(json.dumps(raw), "claude").error == "no limits"
    with pytest.raises(ValueError, match="expected 'agy'"):
        ai_usage.parse_output(CLAUDE, "agy")
    with pytest.raises(ValueError, match="not an object"):
        ai_usage.parse_output("[]", "claude")
    with pytest.raises(ValueError):
        ai_usage.parse_output("not json", "claude")


def test_parse_version() -> None:
    assert ai_usage.parse_version("2.1.337 (Claude Code)\n") == "2.1.337"
    assert ai_usage.parse_version("agy version 1.2.3-beta\n") == "1.2.3-beta"
    assert ai_usage.parse_version("dev build\nmore\n") == "dev build"
    assert ai_usage.parse_version(None) == ""


def test_credentials_note() -> None:
    assert ai_usage.credentials_note(None) == ""
    assert ai_usage.credentials_note({"refreshed": False}) == ""
    assert (
        ai_usage.credentials_note({"refreshed": True, "refresh_token_rotated": True, "written_back": True})
        == "token refreshed, refresh token rotated, written back"
    )
    assert (
        ai_usage.credentials_note({"refreshed": True, "refresh_token_rotated": False, "written_back": False})
        == "token refreshed, refresh token kept, not written back"
    )


# --- Running -------------------------------------------------------------------


@pytest.mark.django_db
def test_run_without_targets_records_nothing() -> None:
    assert ai_usage.run(timeout=5, prober=lambda target, deadline: CLAUDE)
    assert not ScanRun.objects.exists()


@pytest.mark.django_db
def test_run_stores_samples() -> None:
    claude = make_target()
    agy = make_target(tool=AiUsageTarget.Tool.AGY)
    outputs = {claude.pk: CLAUDE, agy.pk: AGY}
    assert ai_usage.run(timeout=5, prober=lambda target, deadline: outputs[target.pk])
    sample = AiUsageSample.objects.get(target=claude)
    assert (sample.cli_version, sample.email, sample.plan) == ("2.1.300", "alice@example.com", "pro")
    assert sorted(sample.limits.values_list("key", flat=True)) == ["five_hour", "seven_day", "seven_day_sonnet"]
    assert AiUsageLimit.objects.filter(sample__target=agy).count() == 4
    claude.refresh_from_db()
    assert claude.last_success_at is not None
    assert claude.last_error == ""
    scan = ScanRun.objects.get(source=ai_usage.SOURCE)
    assert (scan.status, scan.observation_count) == (ScanRun.Status.OK, 7)
    output = scan.get_raw_output()
    assert f"claude alice@{claude.device.pk}: 2.1.300, 3 limits" in output
    assert "example.com" not in output


@pytest.mark.django_db
def test_run_records_failures() -> None:
    failing = make_target()
    bad = make_target(tool=AiUsageTarget.Tool.AGY)
    offline = make_target(online=False)
    disabled = make_target(enabled=False)
    seen: list[int] = []

    def prober(target: AiUsageTarget, deadline: float) -> str:
        seen.append(target.pk)
        if target.pk == failing.pk:
            raise aw.PullError("auth failed")
        return "garbage"

    assert not ai_usage.run(timeout=5, prober=prober)
    assert seen == [failing.pk, bad.pk]
    failing.refresh_from_db()
    bad.refresh_from_db()
    assert failing.last_error == "auth failed"
    assert bad.last_error.startswith("bad output: ")
    assert failing.last_success_at is None
    assert not AiUsageSample.objects.exists()
    offline.refresh_from_db()
    disabled.refresh_from_db()
    assert offline.last_attempt_at is None and disabled.last_attempt_at is None
    scan = ScanRun.objects.get(source=ai_usage.SOURCE)
    assert scan.status == ScanRun.Status.FAILED
    assert f"claude alice@{failing.device.pk}: auth failed" in scan.error
    assert f"claude alice@{offline.device.pk}: offline" in scan.get_raw_output()


@pytest.mark.django_db
def test_run_records_reported_error() -> None:
    target = make_target()
    raw = json.loads(CLAUDE)
    raw["error"] = "no usage response"
    assert not ai_usage.run(timeout=5, prober=lambda t, d: json.dumps(raw))
    target.refresh_from_db()
    assert target.last_error == "no usage response"
    assert not AiUsageSample.objects.exists()


@pytest.mark.django_db
def test_run_logs_token_refresh() -> None:
    make_target()
    raw = json.loads(CLAUDE)
    raw["credentials"] = {"refreshed": True, "refresh_token_rotated": True, "written_back": True}
    assert ai_usage.run(timeout=5, prober=lambda t, d: json.dumps(raw))
    output = ScanRun.objects.get(source=ai_usage.SOURCE).get_raw_output()
    assert "token refreshed, refresh token rotated, written back" in output


@pytest.mark.django_db
def test_target_address(settings: Settings) -> None:
    target = make_target()
    gateway = ipaddress.IPv4Address("198.51.100.1")
    assert ai_usage.target_address(target, lambda: gateway) == ipaddress.ip_address("192.0.2.30")
    settings.NETRECON_HOST_MACS = {target.device.interfaces.get().mac}
    assert ai_usage.target_address(target, lambda: gateway) == gateway


def no_gateway() -> ipaddress.IPv4Address:
    raise aw.PullError("this machine: no bridge gateway")


@pytest.mark.django_db
def test_ssh_prober_errors(tmp_path: Path) -> None:
    target = make_target()
    prober = ai_usage.ssh_prober(tmp_path / "missing_key", no_gateway)
    with pytest.raises(aw.PullError, match="^client key: "):
        prober(target, time.monotonic() + 5)
    no_address = make_interface(next(_macs)).device
    other = AiUsageTarget.objects.create(device=no_address, os_user="bob", tool=AiUsageTarget.Tool.AGY)
    with pytest.raises(aw.PullError, match=r"^no LAN address seen \(not this machine\)$"):
        prober(other, time.monotonic() + 5)


@pytest.mark.django_db
def test_ssh_prober_host_without_gateway(settings: Settings, tmp_path: Path) -> None:
    target = make_target()
    settings.NETRECON_HOST_MACS = {target.device.interfaces.get().mac}
    prober = ai_usage.ssh_prober(tmp_path / "missing_key", no_gateway)
    with pytest.raises(aw.PullError, match="^this machine: no bridge gateway$"):
        prober(target, time.monotonic() + 5)


# --- SSH exec, against an in-process paramiko server ----------------------------


class ExecServer(paramiko.ServerInterface):
    def __init__(self, client_key: paramiko.PKey, output: bytes) -> None:
        self.client_key = client_key
        self.output = output
        self.commands: list[bytes] = []
        self.ready = threading.Event()

    @override
    def get_allowed_auths(self, username: str) -> str:
        return "publickey"

    @override
    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        if username == "alice" and key.asbytes() == self.client_key.asbytes():
            return paramiko.common.AUTH_SUCCESSFUL
        return paramiko.common.AUTH_FAILED

    @override
    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.common.OPEN_SUCCEEDED if kind == "session" else paramiko.common.OPEN_FAILED_UNKNOWN_CHANNEL_TYPE

    @override
    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        self.commands.append(command)
        self.ready.set()
        return True


class ExecFixture:
    def __init__(self, output: bytes, stderr: bytes = b"") -> None:
        self.stderr = stderr
        self.host_key = new_key()
        self.client_key = new_key()
        self.server = ExecServer(self.client_key, output)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.transports: list[paramiko.Transport] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        self.listener.settimeout(10)
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        transport = paramiko.Transport(conn)
        self.transports.append(transport)
        transport.add_server_key(self.host_key)
        try:
            transport.start_server(server=self.server)
        except paramiko.SSHException, EOFError, OSError:
            return
        channel = transport.accept(timeout=5)
        if channel is None or not self.server.ready.wait(5):
            return
        try:
            if self.stderr:
                channel.sendall_stderr(self.stderr)
            channel.sendall(self.server.output)
            channel.send_exit_status(0)
            channel.close()
        except paramiko.SSHException, EOFError, OSError:
            return  # the client hung up early, as it does on oversized output

    def close(self) -> None:
        self.listener.close()
        for transport in self.transports:
            transport.close()
        self.thread.join(5)

    def run(self, tool: str, *, timeout: float = 10) -> str:
        deadline = time.monotonic() + timeout
        with aw.connect(
            ipaddress.ip_address("127.0.0.1"),
            username="alice",
            key=self.client_key,
            pins={"ed25519": pin(self.host_key)},
            deadline=deadline,
            port=self.port,
        ) as transport:
            return ai_usage.run_script(transport, tool, deadline)


@contextlib.contextmanager
def exec_server(output: bytes, stderr: bytes = b"") -> Iterator[ExecFixture]:
    fixture = ExecFixture(output, stderr)
    try:
        yield fixture
    finally:
        fixture.close()


def test_run_script() -> None:
    with exec_server(CLAUDE.encode()) as server:
        assert server.run("claude") == CLAUDE
        assert server.server.commands == [b"claude"]


def test_run_script_no_output() -> None:
    with exec_server(b"") as server, pytest.raises(aw.PullError, match="^no output$"):
        server.run("agy")


def test_run_script_no_output_shows_stderr() -> None:
    stderr = b"Traceback (most recent call last):\nModuleNotFoundError: No module named 'x'\n"
    with exec_server(b"", stderr) as server:
        with pytest.raises(aw.PullError, match="^no output: ModuleNotFoundError: No module named 'x'$"):
            server.run("agy")


def test_run_script_output_too_large() -> None:
    with exec_server(b"x" * (ai_usage.MAX_OUTPUT_BYTES + 10)) as server:
        with pytest.raises(aw.PullError, match="^output too large$"):
            server.run("agy")


def test_parse_time() -> None:
    assert ai_usage.parse_time("2026-01-01T00:00:00Z") == datetime(2026, 1, 1, tzinfo=UTC)
    assert ai_usage.parse_time("2026-01-01T10:00:00+10:00") == datetime(2026, 1, 1, tzinfo=UTC)
    assert ai_usage.parse_time("1970-01-01T00:00:00Z") is None
    assert ai_usage.parse_time("2026-01-01T00:00:00") is None
    assert ai_usage.parse_time("soon") is None
    assert ai_usage.parse_time(5) is None


@pytest.mark.django_db
def test_codex_sample() -> None:
    target = make_target(tool="codex")
    rates = {
        "limitId": "codex",
        "primary": {"usedPercent": 0, "windowDurationMins": 300, "resetsAt": 3600},
        "secondary": {"usedPercent": 65, "resetsAt": 1e100},
    }
    report = {
        "tool": "codex",
        "commands": [{"cmd": ["codex", "--version"], "returncode": 0, "stdout": "codex-cli 1.2.3"}],
        "responses": {
            "account": {"account": {"email": "a@example.org", "planType": "plus", "workspaceName": "Example"}},
            "limits": {
                "rateLimits": rates,
                "rateLimitsByLimitId": {"codex": rates, "extra": {"primary": {"usedPercent": 105}}},
            },
            "usage": {"summary": {"lifetimeTokens": 123}},
        },
    }
    probe = ai_usage.parse_output(json.dumps(report), "codex")
    assert probe.error is None
    sample = ai_usage.store(target, probe, T0)
    assert (sample.cli_version, sample.email, sample.plan, sample.org_name, sample.lifetime_tokens) == (
        "1.2.3",
        "a@example.org",
        "plus",
        "Example",
        123,
    )
    assert list(sample.limits.values_list("key", "used_fraction", "resets_at")) == [
        ("codex:primary", 0, datetime(1970, 1, 1, 1, tzinfo=UTC)),
        ("codex:secondary", 0.65, None),
        ("extra:primary", 1.05, None),
    ]


def test_codex_fallback() -> None:
    invalid = {"primary": {"usedPercent": True}}
    assert not ai_usage.codex_limits({"rateLimits": invalid})
    assert (
        ai_usage.codex_limits(
            {"rateLimits": invalid, "rateLimitsByLimitId": {"codex": {"primary": {"usedPercent": 5}}}}
        )[0].used_fraction
        == 0.05
    )


def test_codex_invalid_duration() -> None:
    window = {"usedPercent": 1, "windowDurationMins": True}
    assert ai_usage.codex_limits({"rateLimits": {"primary": window}})[0].name == "Primary"
