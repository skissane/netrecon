"""Tests for the REST API's inventory endpoints (inventory/api.py)."""

import ipaddress
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.utils import timezone
from pytest_django import DjangoAssertNumQueries
from pytest_django.fixtures import Settings

from netrecon.core import api_tokens
from netrecon.inventory.models import CollectorHeartbeat, Device
from tests.inventory.factories import make_interface, make_owner, make_sighting

URL = "/api/v1/devices"
MAC_1 = "02:00:5e:00:00:01"
MAC_2 = "02:00:5e:00:00:02"

pytestmark = pytest.mark.django_db


@pytest.fixture
def now() -> datetime:
    # The API gives times to the millisecond.
    return timezone.now().replace(microsecond=0)


def _get(client: Client, url: str = URL, **params: str) -> Any:
    response = client.get(url, params)
    assert response.status_code == 200, response.content
    return response.json()


def _ids(client: Client, **params: str) -> list[int]:
    return [item["id"] for item in _get(client, **params)["items"]]


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def test_needs_authentication(client: Client, caplog: pytest.LogCaptureFixture) -> None:
    assert client.get(URL).status_code == 401
    with caplog.at_level(logging.WARNING, logger="netrecon.core.api_tokens"):
        assert client.get(URL, headers={"Authorization": "Bearer nonsense"}).status_code == 401
    assert "rejected API token: Not enough segments" in caplog.messages
    client.force_login(User.objects.create_user("staff", is_staff=True))
    assert client.get(URL).status_code == 401


def test_token(client: Client) -> None:
    user = User.objects.create_superuser("netadmin")
    row, token = api_tokens.create_token(user, "cli", scope="read", expires_at=timezone.now() + timedelta(days=1))
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get(URL, headers=headers)
    assert response.json() == {"count": 0, "items": []}
    assert not response.cookies
    api_tokens.revoke(row)
    assert client.get(URL, headers=headers).status_code == 401


def test_device(admin_client: Client, now: datetime) -> None:
    device = Device.objects.create(
        friendly_name="Laptop",
        owner=make_owner("Alice"),
        category="computer",
        notes="Work",
        first_seen=now - timedelta(days=9),
        last_seen=now,
    )
    hour = timedelta(hours=1)
    wifi = make_interface(MAC_1, device=device, first_seen=now - 9 * hour, last_seen=now, vendor="Example")
    wired = make_interface(MAC_2, device=device, first_seen=now - 9 * hour, last_seen=now - 8 * hour)
    make_sighting(wifi, "2001:db8::1", first_seen=now - hour, duration=hour)
    # Two sightings of one address within the online window: only the newer counts.
    make_sighting(wifi, "192.0.2.10", first_seen=now - 2 * hour, duration=2 * hour - timedelta(minutes=1))
    newest = make_sighting(wifi, "192.0.2.10", first_seen=now)
    newest.sources = ["arp_scan", "neigh"]
    newest.save()
    make_sighting(wifi, "192.0.2.99", first_seen=now - 9 * hour)

    expected = {
        "id": device.pk,
        "friendly_name": "Laptop",
        "owner": {"id": device.owner_id, "name": "Alice", "kind": "person"},
        "category": "computer",
        "notes": "Work",
        "ignored": False,
        "first_seen": _iso(device.first_seen),
        "last_seen": _iso(now),
        "online": True,
        "is_host": False,
        "addresses": ["192.0.2.10", "2001:db8::1"],
        "interfaces": [
            {
                "id": wifi.pk,
                "mac": MAC_1,
                "vendor": "Example",
                "locally_administered": True,
                "is_self": False,
                "shared": False,
                "first_seen": _iso(wifi.first_seen),
                "last_seen": _iso(now),
                "addresses": [
                    {
                        "address": "192.0.2.10",
                        "family": 4,
                        "scope": newest.scope,
                        "first_seen": _iso(now),
                        "last_seen": _iso(now),
                        "sources": ["arp_scan", "neigh"],
                    },
                    {
                        "address": "2001:db8::1",
                        "family": 6,
                        "scope": "global",
                        "first_seen": _iso(now - hour),
                        "last_seen": _iso(now),
                        "sources": [],
                    },
                ],
            },
            {
                "id": wired.pk,
                "mac": MAC_2,
                "vendor": "",
                "locally_administered": True,
                "is_self": False,
                "shared": False,
                "first_seen": _iso(wired.first_seen),
                "last_seen": _iso(wired.last_seen),
                "addresses": [],
            },
        ],
    }
    assert _get(admin_client, f"{URL}/{device.pk}") == expected
    assert _get(admin_client) == {"count": 1, "items": [expected]}


def test_unknown_device(admin_client: Client) -> None:
    assert admin_client.get(f"{URL}/1").status_code == 404


def test_host(admin_client: Client, settings: Settings, now: datetime) -> None:
    settings.NETRECON_HOST_MACS = frozenset({MAC_1})
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.2")})
    host = make_interface(MAC_1, first_seen=now - timedelta(days=2)).device
    item = _get(admin_client, f"{URL}/{host.pk}")
    assert (item["is_host"], item["online"], item["addresses"], item["owner"]) == (True, False, ["192.0.2.2"], None)
    # The host is online whenever the collector is running, whenever it was last seen.
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    assert _get(admin_client, f"{URL}/{host.pk}")["online"] is True
    assert _ids(admin_client, online="true") == [host.pk]
    assert _ids(admin_client, online="false") == []


def test_filters(admin_client: Client, now: datetime) -> None:
    old = now - timedelta(days=2)
    away = make_interface(MAC_1, first_seen=old).device
    here = make_interface(MAC_2, first_seen=now).device
    here.ignored = True
    here.save()
    assert _ids(admin_client) == [away.pk, here.pk]
    assert _ids(admin_client, online="true") == [here.pk]
    assert _ids(admin_client, online="false") == [away.pk]
    assert _ids(admin_client, ignored="true") == [here.pk]
    assert _ids(admin_client, ignored="false") == [away.pk]
    assert _ids(admin_client, seen_since=_iso(old)) == [away.pk, here.pk]
    assert _ids(admin_client, seen_since=_iso(old + timedelta(seconds=1))) == [here.pk]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("seen_since", "2026-01-01T00:00:00"),
        ("limit", "0"),
        ("limit", "1001"),
        ("offset", "-1"),
        ("offset", str(2**63)),
    ],
)
def test_invalid_parameters(admin_client: Client, name: str, value: str) -> None:
    assert admin_client.get(URL, {name: value}).status_code == 422


def test_pages(admin_client: Client, now: datetime, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    ids = [make_interface(f"02:00:5e:00:00:{i:02x}", first_seen=now).device_id for i in range(5)]
    page = _get(admin_client, limit="2", offset="1")
    assert page["count"] == 5
    assert [item["id"] for item in page["items"]] == ids[1:3]
    # The session and its user, the heartbeat, the devices, interfaces and sightings, and the count.
    with django_assert_num_queries(7):
        _get(admin_client)
