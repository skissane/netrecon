from datetime import UTC, datetime

import pytest
from django.contrib.auth.models import User
from django.db import IntegrityError
from django.test import Client
from django.urls import reverse

from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Device, Event, Fact, Interface, ScanRun

pytestmark = pytest.mark.django_db

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def interface() -> Interface:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    return Interface.objects.create(mac="02:00:5e:00:00:14", device=device, first_seen=T0, last_seen=T0)


def test_str(interface: Interface) -> None:
    device = interface.device
    assert str(device) == f"Device {device.pk}"
    device.friendly_name = "Printer"
    assert str(device) == "Printer"
    assert str(interface) == "02:00:5e:00:00:14"
    sighting = AddressSighting(interface=interface, address="192.0.2.20")
    assert str(sighting) == "192.0.2.20"
    assert str(Fact(key="hostname", value="printer")) == "hostname=printer"
    assert str(ScanRun(source="neigh", started=T0)) == "neigh at 2026-01-01 12:00:00"
    assert str(Event(kind=Event.Kind.COLLECTOR_ERROR, created=T0)) == "Collector error at 2026-01-01 12:00:00"
    assert str(CollectorHeartbeat(last_alive=T0)) == "Collector last alive at 2026-01-01 12:00:00"


def test_raw_output_round_trip() -> None:
    scan = ScanRun.objects.create(source="neigh", started=T0)
    assert scan.get_raw_output() == ""
    scan.set_raw_output("[]\n" * 100)
    assert len(scan.raw_output) < 300
    scan.save()
    scan.refresh_from_db()
    assert scan.get_raw_output() == "[]\n" * 100
    scan.set_raw_output("")
    assert scan.raw_output == b""


def test_heartbeat_is_a_single_row() -> None:
    CollectorHeartbeat.objects.create(pk=1, last_alive=T0)
    with pytest.raises(IntegrityError):
        CollectorHeartbeat.objects.create(pk=2, last_alive=T0)


def test_admin_pages(client: Client, interface: Interface) -> None:
    AddressSighting.objects.create(
        interface=interface, family=4, address="192.0.2.20", scope="global", first_seen=T0, last_seen=T0
    )
    Fact.objects.create(
        interface=interface, source="mdns", key="hostname", value="printer", first_seen=T0, last_seen=T0
    )
    scan = ScanRun.objects.create(source="neigh", started=T0)
    event = Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, created=T0)
    client.force_login(User.objects.create_superuser(username="admin", password="x"))
    urls = [reverse(f"admin:inventory_{name}_changelist") for name in ("device", "interface", "scanrun", "event")]
    urls += [
        reverse("admin:inventory_device_change", args=[interface.device.pk]),
        reverse("admin:inventory_interface_change", args=[interface.pk]),
        reverse("admin:inventory_scanrun_change", args=[scan.pk]),
        reverse("admin:inventory_event_change", args=[event.pk]),
        reverse("admin:inventory_device_changelist") + "?q=192.0.2.20",
    ]
    for url in urls:
        assert client.get(url).status_code == 200, url
    assert "02:00:5e:00:00:14" in client.get(urls[4]).content.decode()
