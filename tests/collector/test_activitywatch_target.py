import io
import json
import time
from collections.abc import Callable
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from netrecon.collector.management.commands import activitywatch_target as command
from netrecon.collector.sources import activitywatch
from netrecon.inventory.models import ActivityWatchTarget, CollectorHeartbeat, Device, ScanRequest
from tests.collector.sources.test_activitywatch import new_key, pin
from tests.inventory.factories import make_fact, make_interface

pytestmark = pytest.mark.django_db

KEY = new_key()
KEY_LINE = f"ssh-ed25519 {KEY.get_base64()} root@desktop"


def make_desktop(mac: str = "02:00:5e:00:00:01") -> Device:
    interface = make_interface(mac)
    make_fact(interface, "ssh", "hostkey_ed25519", pin(KEY))
    return interface.device


@pytest.fixture
def call(monkeypatch: pytest.MonkeyPatch) -> Callable[..., dict[str, object]]:
    def run(**request: object) -> dict[str, object]:
        text = json.dumps(
            {"host_keys": ["junk", "ssh-rsa !", "ssh-rsa aGVsbG8=", KEY_LINE], "os_user": "alice", **request}
        )
        monkeypatch.setattr("sys.stdin", io.StringIO(text))
        out = io.StringIO()
        call_command("activitywatch_target", stdout=out)
        result: dict[str, object] = json.loads(out.getvalue())
        return result

    return run


def test_lookup_then_save(call: Callable[..., dict[str, object]]) -> None:
    device = make_desktop()
    assert call() == {"device": str(device), "port": 5601, "exists": False}
    assert not ActivityWatchTarget.objects.exists()
    assert call(port=5601, ssh_user="aw", api_key="k1")["exists"] is False
    target = ActivityWatchTarget.objects.get()
    assert (target.device, target.os_user, target.port, target.ssh_user, target.api_key) == (
        device,
        "alice",
        5601,
        "aw",
        "k1",
    )


def test_update_keeps_other_fields(call: Callable[..., dict[str, object]]) -> None:
    target = ActivityWatchTarget.objects.create(
        device=make_desktop(), os_user="alice", port=5605, api_key="old", enabled=False, last_error="x"
    )
    assert call(api_key="new") == {"device": str(target.device), "port": 5605, "exists": True}
    target.refresh_from_db()
    assert (target.api_key, target.enabled, target.last_error) == ("new", False, "x")


def test_ports(call: Callable[..., dict[str, object]]) -> None:
    device = make_desktop()
    ActivityWatchTarget.objects.create(device=device, os_user="bob", port=5601, api_key="k")
    assert call()["port"] == 5602
    with pytest.raises(CommandError, match="port 5601 is used by bob"):
        call(port=5601)


def test_waits_for_the_ssh_source(call: Callable[..., dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, started=now, last_alive=now)
    sleeps = 0

    def sleep(_seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        if sleeps == 2:
            make_desktop()

    monkeypatch.setattr(time, "sleep", sleep)
    assert call()["port"] == 5601
    assert sleeps == 2
    request = ScanRequest.objects.get()
    assert (request.source, request.target, request.handled) == ("ssh", "", None)


def test_reuses_a_queued_ssh_run(call: Callable[..., dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, started=now, last_alive=now)
    queued = ScanRequest.objects.create(source="ssh", created=now)
    monkeypatch.setattr(time, "sleep", lambda _seconds: make_desktop())
    assert call()["port"] == 5601
    assert ScanRequest.objects.get() == queued


def test_device_errors(call: Callable[..., dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CommandError, match="collector is down"):
        call()
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, started=now, last_alive=now)
    monkeypatch.setattr(command, "WAIT", timedelta(0))
    with pytest.raises(CommandError, match="no device with this host key"):
        call()
    make_desktop()
    make_desktop("02:00:5e:00:00:02")
    with pytest.raises(CommandError, match="several devices"):
        call()


def test_replaced_host_key_does_not_match(call: Callable[..., dict[str, object]]) -> None:
    interface = make_interface()
    make_fact(interface, "ssh", "hostkey_ed25519", pin(KEY))
    make_fact(interface, "ssh", "hostkey_ed25519", pin(new_key()), first_seen=timezone.now())
    assert len(activitywatch.pinned_host_keys(interface.device)) == 1
    with pytest.raises(CommandError, match="collector is down"):
        call()


def test_bad_requests(call: Callable[..., dict[str, object]], monkeypatch: pytest.MonkeyPatch) -> None:
    device = make_desktop()
    with pytest.raises(CommandError, match="no usable SSH host keys"):
        call(host_keys=["junk"])
    with pytest.raises(CommandError, match="os_user and host_keys are required"):
        call(os_user="")
    with pytest.raises(CommandError, match="at most 200 characters"):
        call(api_key="k" * 201)
    for _ in range(2):
        ActivityWatchTarget.objects.create(device=device, os_user="alice", api_key="k")
    with pytest.raises(CommandError, match="several ActivityWatch targets for alice"):
        call()
    monkeypatch.setattr("sys.stdin", io.StringIO("{"))
    with pytest.raises(CommandError, match="not JSON"):
        call_command("activitywatch_target")
