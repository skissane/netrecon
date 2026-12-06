import ipaddress
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from pytest_django.fixtures import Settings

from netrecon.collector.ingest import Observation, ingest, recent_macs
from netrecon.inventory.models import AddressSighting, Device, Fact, Interface
from tests.fixtures import FIXTURES

pytestmark = pytest.mark.django_db

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
GAP = timedelta(minutes=3)
MAC = "02:00:5e:00:00:14"
OTHER_MAC = "02:00:5e:00:00:15"
V4 = ipaddress.ip_address("192.0.2.20")
V6 = ipaddress.ip_address("2001:db8:0:1::20")


def obs(seen: datetime, *, mac: str = MAC, address: str | None = "192.0.2.20", source: str = "neigh") -> Observation:
    return Observation(
        mac=mac, source=source, seen=seen, address=ipaddress.ip_address(address) if address is not None else None
    )


def test_observation_normalizes_mac() -> None:
    assert Observation(mac="02-00-5E-00-00-14", source="neigh", seen=T0).mac == MAC


def test_observation_needs_aware_time() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Observation(mac=MAC, source="neigh", seen=datetime(2026, 1, 1))


def test_new_mac_creates_interface_and_device() -> None:
    result = ingest([obs(T0)], gap=GAP)
    assert (result.observations, result.new_interfaces) == (1, 1)
    interface = Interface.objects.get()
    assert interface.mac == MAC
    assert interface.locally_administered
    assert not interface.is_self
    assert (interface.first_seen, interface.last_seen) == (T0, T0)
    device = interface.device
    assert (device.first_seen, device.last_seen) == (T0, T0)
    sighting = AddressSighting.objects.get()
    assert (sighting.family, sighting.address, sighting.scope, sighting.sources) == (
        4,
        "192.0.2.20",
        "global",
        ["neigh"],
    )


def test_universal_mac_is_not_locally_administered() -> None:
    ingest([obs(T0, mac="00:00:5e:00:00:14")], gap=GAP)
    assert not Interface.objects.get().locally_administered


def test_ipv4_and_ipv6_correlate_through_the_mac() -> None:
    result = ingest(
        [obs(T0, address=str(V4)), obs(T0, address=str(V6)), obs(T0, address="fe80::14")],
        gap=GAP,
    )
    assert result.new_interfaces == 1
    assert Device.objects.count() == 1
    interface = Interface.objects.get()
    assert sorted((s.family, s.address, s.scope) for s in interface.address_sightings.all()) == [
        (4, "192.0.2.20", "global"),
        (6, "2001:db8:0:1::20", "global"),
        (6, "fe80::14", "link-local"),
    ]


def test_observation_within_gap_extends_the_interval() -> None:
    ingest([obs(T0)], gap=GAP)
    ingest([obs(T0 + GAP)], gap=GAP)
    sighting = AddressSighting.objects.get()
    assert (sighting.first_seen, sighting.last_seen) == (T0, T0 + GAP)
    interface = Interface.objects.get()
    assert interface.last_seen == T0 + GAP
    assert interface.device.last_seen == T0 + GAP


def test_observation_past_the_gap_starts_a_new_interval() -> None:
    ingest([obs(T0)], gap=GAP)
    later = T0 + GAP + timedelta(seconds=1)
    ingest([obs(later)], gap=GAP)
    assert list(AddressSighting.objects.order_by("first_seen").values_list("first_seen", "last_seen")) == [
        (T0, T0),
        (later, later),
    ]
    # Later observations extend the newest interval, not the old one.
    ingest([obs(later + GAP)], gap=GAP)
    assert list(AddressSighting.objects.order_by("first_seen").values_list("last_seen", flat=True)) == [
        T0,
        later + GAP,
    ]


def test_earlier_observation_within_gap_extends_backwards() -> None:
    ingest([obs(T0)], gap=GAP)
    ingest([obs(T0 - timedelta(minutes=1))], gap=GAP)
    sighting = AddressSighting.objects.get()
    assert (sighting.first_seen, sighting.last_seen) == (T0 - timedelta(minutes=1), T0)
    interface = Interface.objects.get()
    assert interface.first_seen == T0 - timedelta(minutes=1)
    assert interface.device.first_seen == T0 - timedelta(minutes=1)


def test_sources_are_merged() -> None:
    ingest([obs(T0, source="neigh"), obs(T0, source="arp-scan"), obs(T0, source="neigh")], gap=GAP)
    assert AddressSighting.objects.get().sources == ["arp-scan", "neigh"]


def test_observation_without_address_only_touches_the_interface() -> None:
    ingest([obs(T0, address=None)], gap=GAP)
    assert Interface.objects.count() == 1
    assert not AddressSighting.objects.exists()


def test_facts_are_intervals() -> None:
    def fact_obs(seen: datetime, value: str) -> Observation:
        return Observation(mac=MAC, source="mdns", seen=seen, facts=(("hostname", value),))

    ingest([fact_obs(T0, "printer")], gap=GAP)
    ingest([fact_obs(T0 + GAP, "printer")], gap=GAP)
    ingest([fact_obs(T0 + GAP, "printer-2")], gap=GAP)
    ingest([fact_obs(T0 + 3 * GAP, "printer")], gap=GAP)
    assert list(Fact.objects.order_by("first_seen", "value").values_list("value", "first_seen", "last_seen")) == [
        ("printer", T0, T0 + GAP),
        ("printer-2", T0 + GAP, T0 + GAP),
        ("printer", T0 + 3 * GAP, T0 + 3 * GAP),
    ]


def test_self_macs_are_marked() -> None:
    ingest([obs(T0), obs(T0, mac=OTHER_MAC)], gap=GAP, self_macs={OTHER_MAC})
    assert dict(Interface.objects.values_list("mac", "is_self")) == {MAC: False, OTHER_MAC: True}
    # An interface first seen before it was known to be ours is marked later.
    ingest([obs(T0 + GAP)], gap=GAP, self_macs={MAC})
    assert Interface.objects.get(mac=MAC).is_self


def test_batch_is_one_transaction() -> None:
    class Boom(Exception):
        pass

    def observations() -> Iterator[Observation]:
        yield obs(T0)
        raise Boom

    with pytest.raises(Boom):
        ingest(observations(), gap=GAP)
    assert not Interface.objects.exists()
    assert not Device.objects.exists()


def test_recent_macs() -> None:
    ingest([obs(T0 - timedelta(hours=1), address="192.0.2.30")], gap=GAP)
    ingest([obs(T0, mac=OTHER_MAC), obs(T0 + timedelta(minutes=1)), obs(T0, address="2001:db8:0:1::20")], gap=GAP)
    assert recent_macs(T0 - timedelta(minutes=5)) == {V4: MAC, V6: MAC}


def test_universal_mac_populates_vendor() -> None:
    universal_mac = "00:00:5e:00:00:14"
    ingest([obs(T0, mac=universal_mac)], gap=GAP, vendor_lookup=lambda _mac: "Example Registry")
    interface = Interface.objects.get(mac=universal_mac)
    assert not interface.locally_administered
    assert interface.vendor == "Example Registry"


def test_locally_administered_mac_has_no_vendor() -> None:
    # Even if a lookup function returns a vendor, locally-administered MACs never get one.
    ingest([obs(T0, mac=MAC)], gap=GAP, vendor_lookup=lambda _mac: "Should Not Be Set")
    interface = Interface.objects.get(mac=MAC)
    assert interface.locally_administered
    assert interface.vendor == ""


def test_existing_interface_vendor_backfilled_and_updated() -> None:
    universal_mac = "00:00:5e:00:00:14"
    # First seen with no vendor (simulating an interface created before OUI lookup existed).
    ingest([obs(T0, mac=universal_mac)], gap=GAP, vendor_lookup=lambda _mac: "")
    assert Interface.objects.get(mac=universal_mac).vendor == ""

    # Backfilled once the OUI database knows the vendor.
    ingest([obs(T0 + GAP, mac=universal_mac)], gap=GAP, vendor_lookup=lambda _mac: "Example Registry")
    assert Interface.objects.get(mac=universal_mac).vendor == "Example Registry"

    # Updated when a refreshed OUI database reports a newer name.
    ingest([obs(T0 + 2 * GAP, mac=universal_mac)], gap=GAP, vendor_lookup=lambda _mac: "Example Registry Inc.")
    assert Interface.objects.get(mac=universal_mac).vendor == "Example Registry Inc."

    # Preserved if a later run has an empty/unavailable OUI database.
    ingest([obs(T0 + 3 * GAP, mac=universal_mac)], gap=GAP, vendor_lookup=lambda _mac: "")
    assert Interface.objects.get(mac=universal_mac).vendor == "Example Registry Inc."


def test_existing_locally_administered_interface_clears_stale_vendor() -> None:
    ingest([obs(T0, mac=MAC)], gap=GAP)
    Interface.objects.filter(mac=MAC).update(vendor="Stale Vendor")
    ingest([obs(T0 + GAP, mac=MAC)], gap=GAP, vendor_lookup=lambda _mac: "Still Ignored")
    assert Interface.objects.get(mac=MAC).vendor == ""


def test_ingest_uses_configured_oui_file_by_default(settings: Settings) -> None:
    settings.NETRECON_OUI_FILE = FIXTURES / "ieee_oui.txt"
    ingest([obs(T0, mac="00:00:5e:12:34:56"), obs(T0, mac="02:00:5e:00:00:01")], gap=GAP)
    assert dict(Interface.objects.values_list("mac", "vendor")) == {
        "00:00:5e:12:34:56": "Example MA-S Ltd",
        "02:00:5e:00:00:01": "",
    }
