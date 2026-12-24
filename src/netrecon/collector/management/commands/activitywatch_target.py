"""Management command: activitywatch_target, which finds a desktop's device by its
SSH host keys and adds or updates its ``ActivityWatchTarget``.

``install/aw_deploy.py`` runs it in the web container with a JSON request on
standard input, so the API key isn't on a command line. Without an ``api_key``
it only looks things up. It prints JSON: the device's name, the port, and
whether the target existed already.
"""

import base64
import binascii
import json
import sys
import time
from collections.abc import Collection, Mapping
from datetime import timedelta
from typing import Any, override

from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from netrecon.collector.sources import activitywatch, ssh
from netrecon.inventory.models import ActivityWatchTarget, Device, ScanRequest, heartbeat_is_fresh

DEFAULT_PORT = 5601
# Long enough for the scheduler to pick the request up and the SSH source to finish.
WAIT = timedelta(minutes=2)
POLL_SECONDS = 2.0


def fingerprints(lines: Collection[str]) -> set[str]:
    """Fingerprints of public key lines (``type base64 [comment]``), skipping any that don't parse."""
    result = set()
    for line in lines:
        parts = line.split()
        if len(parts) < 2:
            continue
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except binascii.Error:
            continue
        if fingerprint := activitywatch.fingerprint(blob):
            result.add(fingerprint)
    return result


def find_device(keys: Collection[str]) -> Device | None:
    """The device whose pinned host keys include one of ``keys``."""
    candidates = Device.objects.filter(
        ignored=False,
        interfaces__facts__source=ssh.SOURCE,
        interfaces__facts__key__startswith="hostkey_",
        interfaces__facts__value__in=keys,
    ).distinct()
    # An old fact may hold a key the device no longer uses.
    devices = [
        device for device in candidates if not set(keys).isdisjoint(activitywatch.pinned_host_keys(device).values())
    ]
    if len(devices) > 1:
        raise CommandError(f"several devices have this host key: {', '.join(map(str, devices))}")
    return devices[0] if devices else None


def request_ssh_run() -> None:
    if not heartbeat_is_fresh():
        raise CommandError("host key not seen yet, and the collector is down")
    if not ScanRequest.objects.filter(source=ssh.SOURCE, target="", handled__isnull=True).exists():
        ScanRequest.objects.create(source=ssh.SOURCE, requested_by="activitywatch_target", created=timezone.now())


def wait_for_device(keys: Collection[str]) -> Device:
    """Find the device, having the SSH source run now if it hasn't recorded the host key yet."""
    device = find_device(keys)
    if device is not None:
        return device
    request_ssh_run()
    deadline = time.monotonic() + WAIT.total_seconds()
    while time.monotonic() < deadline:
        time.sleep(POLL_SECONDS)
        device = find_device(keys)
        if device is not None:
            return device
    raise CommandError("no device with this host key; is it on netrecon's LAN?")


def choose_port(device: Device, target: ActivityWatchTarget | None, os_user: str, requested: int | None) -> int:
    """The requested port, else the target's own, else the first one free on the device."""
    used = dict(device.activitywatch_targets.exclude(os_user=os_user).values_list("port", "os_user"))
    port = requested or (target.port if target is not None else None)
    if port is None:
        port = DEFAULT_PORT
        while port in used:
            port += 1
    if port in used:
        raise CommandError(f"port {port} is used by {used[port]} on {device}")
    return port


def read_request(text: str) -> Mapping[str, Any]:
    try:
        request = json.loads(text)
    except ValueError:
        raise CommandError("bad request: not JSON") from None
    if not isinstance(request, dict) or not request.get("os_user") or not isinstance(request.get("host_keys"), list):
        raise CommandError("bad request: os_user and host_keys are required")
    return request


class Command(BaseCommand):
    help = "Look up or save an ActivityWatch target from a JSON request on standard input, for aw_deploy.py."

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        request = read_request(sys.stdin.read())
        keys = fingerprints([str(line) for line in request["host_keys"]])
        if not keys:
            raise CommandError("no usable SSH host keys")
        device = wait_for_device(keys)
        os_user = str(request["os_user"])
        targets = list(device.activitywatch_targets.filter(os_user=os_user))
        if len(targets) > 1:
            raise CommandError(f"several ActivityWatch targets for {os_user} on {device}")
        target = targets[0] if targets else None
        port = choose_port(device, target, os_user, request.get("port"))
        if api_key := request.get("api_key"):
            saved = target or ActivityWatchTarget(device=device, os_user=os_user)
            saved.port = port
            saved.ssh_user = request.get("ssh_user") or saved.ssh_user
            saved.api_key = str(api_key)
            try:
                saved.full_clean()
            except ValidationError as error:
                raise CommandError("; ".join(error.messages)) from None
            if target is None:
                saved.save()
            else:
                # Not the last_* fields, which the collector may be writing.
                saved.save(update_fields=["port", "ssh_user", "api_key"])
        self.stdout.write(json.dumps({"device": str(device), "port": port, "exists": target is not None}))
