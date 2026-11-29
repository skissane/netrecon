from datetime import timedelta

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.inventory.models import (
    AddressSighting,
    CollectorHeartbeat,
    Device,
    Event,
    ScanRun,
    validate_mac,
)
from tests.inventory.factories import T0, make_fact, make_interface, make_sighting

pytestmark = pytest.mark.django_db


def test_interface_normalises_mac_and_flags_locally_administered() -> None:
    randomised = make_interface("02-00-5E-00-00-01")
    assert randomised.mac == "02:00:5e:00:00:01"
    assert randomised.locally_administered is True
    assert make_interface("00:00:5e:00:00:02").locally_administered is False


def test_interface_update_fields_keeps_flag_in_step() -> None:
    interface = make_interface("00:00:5e:00:00:02")
    interface.mac = "02:00:5e:00:00:02"
    interface.save(update_fields=["mac"])
    interface.refresh_from_db()
    assert interface.locally_administered is True


def test_mac_unique_after_normalising() -> None:
    make_interface("02:00:5e:00:00:01")
    with pytest.raises(IntegrityError):
        make_interface("02-00-5E-00-00-01")


def test_validate_mac() -> None:
    validate_mac("02:00:5e:00:00:01")
    with pytest.raises(ValidationError):
        validate_mac("nope")


def test_last_seen_not_before_first_seen() -> None:
    with pytest.raises(IntegrityError):
        make_interface(first_seen=T0, last_seen=T0 - timedelta(seconds=1))


def test_sighting_sets_family_and_scope() -> None:
    interface = make_interface()
    v4 = make_sighting(interface, "192.0.2.10")
    v6 = make_sighting(interface, "2001:db8:0:0::10")
    assert (v4.family, v4.scope) == (4, "global")
    assert (v6.family, v6.scope) == (6, "global")
    v6.refresh_from_db()
    assert v6.address == "2001:db8::10"
    link_local = make_sighting(interface, "192.0.2.11")
    link_local.address = "fe80::1"
    link_local.save(update_fields=["address"])
    link_local.refresh_from_db()
    assert (link_local.family, link_local.scope) == (6, "link_local")


def test_sighting_add_source() -> None:
    sighting = make_sighting(make_interface(), "192.0.2.10")
    sighting.add_source("neigh")
    sighting.add_source("arp_scan")
    sighting.add_source("neigh")
    sighting.save()
    sighting.refresh_from_db()
    assert sighting.sources == ["arp_scan", "neigh"]


def test_device_refresh_seen() -> None:
    device = Device.objects.create()
    assert device.first_seen is None
    assert not device.is_online()
    make_interface("02:00:5e:00:00:01", device=device, first_seen=T0, last_seen=T0 + timedelta(hours=1))
    make_interface("02:00:5e:00:00:02", device=device, first_seen=T0 - timedelta(days=1), last_seen=T0)
    device.refresh_seen()
    device.refresh_from_db()
    assert device.first_seen == T0 - timedelta(days=1)
    assert device.last_seen == T0 + timedelta(hours=1)


def test_online(settings: Settings) -> None:
    settings.NETRECON_ONLINE_WINDOW = timedelta(minutes=10)
    now = timezone.now()
    recent = make_interface("02:00:5e:00:00:01", first_seen=now - timedelta(minutes=9))
    old = make_interface("02:00:5e:00:00:02", first_seen=now - timedelta(minutes=11))
    assert recent.is_online(now) and recent.device.is_online(now)
    assert not old.is_online(now) and not old.device.is_online(now)
    assert list(Device.objects.online(now)) == [recent.device]
    assert list(Device.objects.offline(now)) == [old.device]
    assert Device.objects.offline(now).count() == 1


def test_device_str() -> None:
    device = Device.objects.create()
    assert str(device) == f"Device {device.pk}"
    device.friendly_name = "Lounge TV"
    assert str(device) == "Lounge TV"


def test_interface_with_device_cannot_be_orphaned() -> None:
    interface = make_interface()
    with pytest.raises(IntegrityError):
        interface.device.delete()


def test_str() -> None:
    interface = make_interface()
    assert str(interface) == "02:00:5e:00:00:01"
    assert str(make_sighting(interface, "192.0.2.10")) == f"192.0.2.10 on {interface.pk}"
    assert str(make_fact(interface, "mdns", "hostname", "printer.local")) == "mdns hostname=printer.local"
    assert str(ScanRun.objects.create(source="arp_scan", started=T0)) == "arp_scan at 2026-01-01 12:00:00"
    event = Event.objects.create(kind=Event.Kind.NEW_INTERFACE, interface=interface, created=T0)
    assert str(event) == "new interface at 2026-01-01 12:00:00"


def test_scan_run_raw_output_round_trip() -> None:
    run = ScanRun.objects.create(source="arp_scan", started=T0)
    assert run.raw_output_text is None
    run.raw_output_text = "192.0.2.10\t02:00:5e:00:00:01\n" * 100
    run.save()
    run.refresh_from_db()
    assert run.raw_output is not None
    assert len(bytes(run.raw_output)) < 100
    assert run.raw_output_text == "192.0.2.10\t02:00:5e:00:00:01\n" * 100
    run.raw_output_text = None
    assert run.raw_output is None


def test_event_kept_when_device_deleted() -> None:
    device = Device.objects.create()
    event = Event.objects.create(kind=Event.Kind.IPV6_ONLY, device=device)
    assert not event.acknowledged
    device.delete()
    event.refresh_from_db()
    assert event.device is None
    event.acknowledged_at = timezone.now()
    assert event.acknowledged


def test_heartbeat_single_row(settings: Settings) -> None:
    settings.NETRECON_COMMIT_ID = "0123456789abcdef"
    assert CollectorHeartbeat.current() is None
    CollectorHeartbeat.beat(started=T0, now=T0)
    beat = CollectorHeartbeat.beat(started=T0, now=T0 + timedelta(minutes=1))
    assert CollectorHeartbeat.objects.count() == 1
    assert beat.last_alive == T0 + timedelta(minutes=1)
    assert CollectorHeartbeat.current() == beat
    assert beat.commit_id == "0123456789abcdef"
    assert str(beat) == "Collector last alive at 2026-01-01 12:01:00"
    with pytest.raises(IntegrityError):
        CollectorHeartbeat.objects.create(id=2, started=T0, last_alive=T0)


def test_sighting_family_constraint() -> None:
    sighting = make_sighting(make_interface(), "192.0.2.10")
    with pytest.raises(IntegrityError):
        AddressSighting.objects.filter(pk=sighting.pk).update(family=5)
