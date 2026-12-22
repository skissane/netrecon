import base64
import ipaddress
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from django.contrib.auth.models import User
from django.contrib.messages import get_messages
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector import adb_server, sshkey
from netrecon.inventory import adb_views
from netrecon.inventory.models import AdbRequest, AdbTarget, CollectorHeartbeat, Interface, ScanRequest
from tests.inventory.factories import make_interface, make_sighting

if TYPE_CHECKING:
    from django.test.client import _MonkeyPatchedWSGIResponse

pytestmark = pytest.mark.django_db

PAGE = "/admin/adb/"
REQUEST = "/admin/adb/request/"
STATUS = "/admin/adb/status/"
PAIR = {"kind": "pair", "endpoint": "192.0.2.30:37123", "code": "123 456"}
FINGERPRINT = "5D:41:40:2A:BC:4B:2A:76:B9:71:9D:91:10:17:C5:92"


@pytest.fixture(autouse=True)
def _lan(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    settings.NETRECON_HOST_IPS = frozenset()
    settings.NETRECON_ADB_HOME = tmp_path / "adb"


@pytest.fixture
def _collector() -> None:
    CollectorHeartbeat.objects.create(pk=1, last_alive=timezone.now())


@pytest.fixture
def interface() -> Interface:
    now = timezone.now()
    interface = make_interface("02:00:5e:00:00:30", first_seen=now)
    interface.device.friendly_name = "Example TV"
    interface.device.save()
    make_sighting(interface, "192.0.2.30", first_seen=now)
    return interface


def _write_public_key(home: Path, text: str) -> None:
    public = sshkey.public_key_path(adb_server.key_path(home))
    public.parent.mkdir(parents=True, exist_ok=True)
    public.write_text(text)


def _messages(response: _MonkeyPatchedWSGIResponse) -> list[str]:
    return [str(message) for message in get_messages(response.wsgi_request)]


def test_page_without_devices(admin_client: Client) -> None:
    content = admin_client.get(PAGE).content.decode()
    assert "No devices." in content
    assert "Key fingerprint" not in content
    assert 'id="adb-request"' not in content


def test_page(admin_client: Client, interface: Interface, settings: Settings) -> None:
    now = timezone.now()
    AdbTarget.objects.create(
        device=interface.device, transport="tcp", serial="EXAMPLE0001", last_attempt_at=now, last_success_at=now
    )
    states: dict[str, dict[str, object]] = {
        "wireless debugging not advertised": {
            "last_attempt_at": now,
            "last_error": "wireless debugging not advertised",
        },
        "Not checked yet": {},
        "Disabled": {"enabled": False},
    }
    for number, fields in enumerate(states.values(), start=0x31):
        other = make_interface(f"02:00:5e:00:00:{number:x}", first_seen=now)
        AdbTarget.objects.create(device=other.device, transport="tls", **fields)
    old = make_interface("02:00:5e:00:00:40", first_seen=now)
    make_sighting(old, "192.0.2.40", first_seen=now - timedelta(days=30))
    _write_public_key(settings.NETRECON_ADB_HOME, f"{base64.b64encode(b'hello').decode()} netrecon@netrecon\n")

    content = admin_client.get(PAGE).content.decode()
    assert "Devices (4)" in content
    for text in ("EXAMPLE0001", ">Connected<", *states, FINGERPRINT):
        assert text in content
    assert '<option value="192.0.2.30">Example TV</option>' in content
    assert "192.0.2.40" not in content


def test_page_with_an_unreadable_key(admin_client: Client, settings: Settings) -> None:
    _write_public_key(settings.NETRECON_ADB_HOME, "not base64\n")
    assert admin_client.get(PAGE).status_code == 200


def test_permissions(client: Client, interface: Interface) -> None:
    target = AdbTarget.objects.create(device=interface.device, transport="tcp")
    client.force_login(User.objects.create_user("viewer", password="x", is_staff=True))
    assert client.get(PAGE).status_code == 403
    assert client.get(STATUS).status_code == 403
    assert client.post(REQUEST, {"kind": "find"}).status_code == 403
    assert client.post(reverse("adb_remove", args=[target.pk])).status_code == 403
    assert AdbTarget.objects.exists()
    assert not AdbRequest.objects.exists()


@pytest.mark.usefixtures("_collector")
def test_request_pair(admin_client: Client) -> None:
    AdbRequest.objects.create(kind="find", status="ok")
    response = admin_client.post(REQUEST, PAIR)
    assert response.headers["Location"] == PAGE
    # Only the latest request is kept.
    request = AdbRequest.objects.get()
    assert (request.kind, request.address, request.port, request.code) == ("pair", "192.0.2.30", 37123, "123456")
    assert (request.status, request.requested_by) == ("pending", "admin")
    assert str(request) == "pair: pending"
    content = admin_client.get(PAGE).content.decode()
    assert f'hx-get="{STATUS}"' in content
    assert "123456" not in content

    response = admin_client.post(REQUEST, {"kind": "find"})
    assert _messages(response) == ["already running"]
    assert AdbRequest.objects.get() == request


@pytest.mark.usefixtures("_collector")
def test_request_connect(admin_client: Client) -> None:
    admin_client.post(REQUEST, {"kind": "connect", "address": " 192.0.2.30 "})
    request = AdbRequest.objects.get()
    assert (request.kind, request.address, request.port, request.code) == ("connect", "192.0.2.30", None, "")


@pytest.mark.usefixtures("_collector")
@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({}, "unknown request: "),
        ({"kind": "connect", "address": "tv"}, "invalid address: 'tv'"),
        ({"kind": "connect", "address": "198.51.100.1"}, "outside LAN subnets: 198.51.100.1"),
        ({**PAIR, "endpoint": "192.0.2.30"}, "not IP:port: '192.0.2.30'"),
        ({**PAIR, "endpoint": "192.0.2.30:70000"}, "not IP:port: '192.0.2.30:70000'"),
        ({**PAIR, "endpoint": "198.51.100.1:37123"}, "outside LAN subnets: 198.51.100.1"),
        ({**PAIR, "code": "12345"}, "pairing code must be 6 digits"),
    ],
)
def test_request_rejected(admin_client: Client, data: dict[str, str], message: str) -> None:
    assert _messages(admin_client.post(REQUEST, data)) == [message]
    assert not AdbRequest.objects.exists()


def test_request_without_a_collector(admin_client: Client) -> None:
    assert _messages(admin_client.post(REQUEST, PAIR)) == ["collector down"]
    assert not AdbRequest.objects.exists()


def test_status(admin_client: Client, interface: Interface) -> None:
    def poll() -> _MonkeyPatchedWSGIResponse:
        return admin_client.get(STATUS, headers={"HX-Request": "true"})

    # Nothing to show, such as when another tab's request replaced this one.
    assert poll().headers["HX-Refresh"] == "true"

    request = AdbRequest.objects.create(
        kind="connect", address="192.0.2.30", status="running", message="accept the prompt on the device"
    )
    content = poll().content.decode()
    assert "accept the prompt on the device" in content
    assert "hx-get" in content
    request.status = AdbRequest.Status.OK
    request.save()
    response = poll()
    assert (response.status_code, response.headers["HX-Refresh"]) == (204, "true")

    # Finding devices shows them in place, and stops polling.
    AdbRequest.objects.all().delete()
    AdbRequest.objects.create(kind="find", status="ok", found=[["192.0.2.30", 37123], ["192.0.2.31", 37124]])
    content = poll().content.decode()
    assert "hx-get" not in content
    assert "Example TV" in content
    assert 'name="endpoint" value="192.0.2.31:37124"' in " ".join(content.split())


def test_remove(admin_client: Client, interface: Interface) -> None:
    def remove() -> _MonkeyPatchedWSGIResponse:
        target = AdbTarget.objects.create(device=interface.device, transport="tcp")
        return admin_client.post(reverse("adb_remove", args=[target.pk]))

    assert _messages(remove()) == ["removed Example TV"]
    assert not AdbTarget.objects.exists()
    assert not ScanRequest.objects.exists()

    # With the collector up, its adb job runs now and disconnects; once is enough.
    CollectorHeartbeat.objects.create(pk=1, last_alive=timezone.now())
    remove()
    remove()
    request = ScanRequest.objects.get()
    assert (request.source, request.target, request.handled) == ("adb", "", None)


def test_parse_endpoint() -> None:
    assert adb_views.parse_endpoint(" 192.0.2.30:37123\n") == ("192.0.2.30", 37123)
