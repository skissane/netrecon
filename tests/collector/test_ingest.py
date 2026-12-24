import ipaddress
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pytest_django.fixtures import Settings

from netrecon.collector.ingest import (
    HOST_SOURCE,
    Observation,
    host_primary_mac,
    ingest,
    recent_ipv4,
    recent_macs,
    recent_targets,
    sync_host,
)
from netrecon.inventory.merge import split_interface, suggest_merges
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, Owner
from tests.fixtures import FIXTURES
from tests.inventory.factories import make_interface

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
    assert not Event.objects.exists()


def test_recent_macs() -> None:
    ingest([obs(T0 - timedelta(hours=1), address="192.0.2.30")], gap=GAP)
    ingest([obs(T0, mac=OTHER_MAC), obs(T0 + timedelta(minutes=1)), obs(T0, address="2001:db8:0:1::20")], gap=GAP)
    assert recent_macs(T0 - timedelta(minutes=5)) == {V4: MAC, V6: MAC}
    assert recent_ipv4(T0 - timedelta(minutes=5)) == [V4]


def test_recent_ipv4_exclude_self(settings: Settings) -> None:
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    self_mac = "02:00:5e:00:00:01"
    ingest(
        [
            obs(T0, mac=self_mac, address="192.0.2.11"),
            obs(T0, mac=MAC, address="192.0.2.10"),
            obs(T0, mac=MAC, address="192.0.2.20"),
            obs(T0, mac=OTHER_MAC, address="192.0.2.20"),
            obs(T0, mac=MAC, address="2001:db8:0:1::20"),
        ],
        gap=GAP,
        self_macs={self_mac},
    )
    assert recent_ipv4(T0 - timedelta(minutes=5), exclude_self=True) == [ipaddress.IPv4Address("192.0.2.20")]


def test_recent_targets_skips_self_and_prefers_best_ipv6_scope(settings: Settings) -> None:
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    self_mac = "02:00:5e:00:00:01"
    mac_a = "02:00:5e:00:00:14"
    mac_b = "02:00:5e:00:00:15"
    mac_c = "02:00:5e:00:00:16"
    ingest(
        [
            # Self interface should be excluded.
            obs(T0, mac=self_mac, address="192.0.2.11"),
            obs(T0, mac=self_mac, address="2001:db8:0:1::11"),
            # Host IP seen on a non-self MAC should also be excluded.
            obs(T0, mac=mac_c, address="192.0.2.10"),
            # Stale sighting should be excluded.
            obs(T0 - timedelta(hours=1), mac=mac_c, address="192.0.2.99"),
            # mac_a has IPv4 + link-local + ULA + two global IPv6 addresses (latest global wins).
            obs(T0, mac=mac_a, address="192.0.2.20"),
            obs(T0, mac=mac_a, address="fe80::14"),
            obs(T0, mac=mac_a, address="fd00:db8::14"),
            obs(T0, mac=mac_a, address="2001:db8:0:1::20"),
            obs(T0 + timedelta(seconds=30), mac=mac_a, address="2001:db8:0:1::21"),
            # mac_b has only ULA and link-local (ULA wins).
            obs(T0 + timedelta(seconds=10), mac=mac_b, address="fe80::15"),
            obs(T0, mac=mac_b, address="fd00:db8::15"),
        ],
        gap=GAP,
        self_macs={self_mac},
    )
    targets = recent_targets(T0 - timedelta(minutes=5))
    assert set(targets) == {
        ipaddress.ip_address("192.0.2.20"),
        ipaddress.ip_address("2001:db8:0:1::21"),
        ipaddress.ip_address("fd00:db8::15"),
    }


UNIVERSAL_MAC = "00:00:5e:00:00:14"


@pytest.fixture
def oui_file(settings: Settings, tmp_path: Path) -> Callable[[str], None]:
    """Point NETRECON_OUI_FILE at a fresh file giving 00:00:5e and 02:00:5e the vendor passed."""

    def write(vendor: str) -> None:
        path = tmp_path / f"oui-{len(list(tmp_path.iterdir()))}.txt"
        path.write_text(f"00005E\t{vendor}\n02005E\t{vendor}\n" if vendor else "", encoding="utf-8")
        settings.NETRECON_OUI_FILE = path

    return write


def test_universal_mac_populates_vendor(oui_file: Callable[[str], None]) -> None:
    oui_file("Example Registry")
    ingest([obs(T0, mac=UNIVERSAL_MAC)], gap=GAP)
    interface = Interface.objects.get(mac=UNIVERSAL_MAC)
    assert not interface.locally_administered
    assert interface.vendor == "Example Registry"


def test_locally_administered_mac_has_no_vendor(oui_file: Callable[[str], None]) -> None:
    oui_file("Should Not Be Set")
    ingest([obs(T0, mac=MAC)], gap=GAP)
    interface = Interface.objects.get(mac=MAC)
    assert interface.locally_administered
    assert interface.vendor == ""


def test_existing_interface_vendor_backfilled_and_updated(oui_file: Callable[[str], None]) -> None:
    ingest([obs(T0, mac=UNIVERSAL_MAC)], gap=GAP)
    assert Interface.objects.get(mac=UNIVERSAL_MAC).vendor == ""

    oui_file("Example Registry")
    ingest([obs(T0 + GAP, mac=UNIVERSAL_MAC)], gap=GAP)
    assert Interface.objects.get(mac=UNIVERSAL_MAC).vendor == "Example Registry"

    oui_file("Example Registry Inc.")
    ingest([obs(T0 + 2 * GAP, mac=UNIVERSAL_MAC)], gap=GAP)
    assert Interface.objects.get(mac=UNIVERSAL_MAC).vendor == "Example Registry Inc."

    # An empty database keeps the vendor.
    oui_file("")
    ingest([obs(T0 + 3 * GAP, mac=UNIVERSAL_MAC)], gap=GAP)
    assert Interface.objects.get(mac=UNIVERSAL_MAC).vendor == "Example Registry Inc."


def test_existing_locally_administered_interface_clears_stale_vendor(oui_file: Callable[[str], None]) -> None:
    ingest([obs(T0, mac=MAC)], gap=GAP)
    Interface.objects.filter(mac=MAC).update(vendor="Stale Vendor")
    oui_file("Still Ignored")
    ingest([obs(T0 + GAP, mac=MAC)], gap=GAP)
    assert Interface.objects.get(mac=MAC).vendor == ""


def test_ingest_uses_configured_oui_file(settings: Settings) -> None:
    settings.NETRECON_OUI_FILE = FIXTURES / "ieee_oui.txt"
    ingest([obs(T0, mac="00:00:5e:12:34:56"), obs(T0, mac="02:00:5e:00:00:01")], gap=GAP)
    assert dict(Interface.objects.values_list("mac", "vendor")) == {
        "00:00:5e:12:34:56": "Example MA-S Ltd",
        "02:00:5e:00:00:01": "",
    }


def test_new_interface_raises_event_once_and_skips_self(settings: Settings) -> None:
    settings.NETRECON_OUI_FILE = FIXTURES / "ieee_oui.txt"
    ingest(
        [
            obs(T0, mac="00:00:5e:12:34:56", source="arp-scan"),
            obs(T0, mac=MAC, source="neigh"),
            obs(T0, mac=OTHER_MAC, source="neigh"),
        ],
        gap=GAP,
        self_macs={OTHER_MAC},
    )
    # Subsequent sighting of existing MACs does not create new events.
    ingest([obs(T0 + GAP, mac="00:00:5e:12:34:56"), obs(T0 + GAP, mac=MAC)], gap=GAP, self_macs={OTHER_MAC})

    events = list(Event.objects.select_related("interface", "device").order_by("interface__mac"))
    assert len(events) == 2
    first, second = events
    assert first.kind == Event.Kind.NEW_INTERFACE
    assert first.interface is not None
    assert first.interface.mac == "00:00:5e:12:34:56"
    assert first.device == first.interface.device
    assert first.created == T0
    assert "Example MA-S Ltd" in first.detail
    assert "arp-scan" in first.detail

    assert second.kind == Event.Kind.NEW_INTERFACE
    assert second.interface is not None
    assert second.interface.mac == MAC
    assert "randomised MAC" in second.detail
    assert "neigh" in second.detail


def test_ingest_returns_deduplicated_interface_ids() -> None:
    empty = ingest([], gap=GAP)
    assert empty.interface_ids == frozenset()

    result = ingest(
        [obs(T0, mac=MAC, address="192.0.2.20"), obs(T0, mac=MAC, address="2001:db8:0:1::20"), obs(T0, mac=OTHER_MAC)],
        gap=GAP,
    )
    expected = frozenset(Interface.objects.filter(mac__in=[MAC, OTHER_MAC]).values_list("pk", flat=True))
    assert result.interface_ids == expected
    assert len(result.interface_ids) == 2


def test_sync_host_creates_and_updates_host_without_events(settings: Settings) -> None:
    settings.NETRECON_OUI_FILE = FIXTURES / "ieee_oui.txt"
    device = sync_host(
        ["00:00:5E:12:34:56", MAC],
        [V4, V6],
        now=T0,
        gap=GAP,
    )
    assert device is not None
    assert Device.objects.count() == 1
    assert not Event.objects.exists()
    interfaces = list(device.interfaces.order_by("mac"))
    assert [(i.mac, i.is_self, i.vendor, i.locally_administered) for i in interfaces] == [
        ("00:00:5e:12:34:56", True, "Example MA-S Ltd", False),
        (MAC, True, "", True),
    ]
    sightings = list(AddressSighting.objects.order_by("family"))
    assert [(s.interface.mac, s.address, s.sources, s.first_seen, s.last_seen) for s in sightings] == [
        ("00:00:5e:12:34:56", "192.0.2.20", [HOST_SOURCE], T0, T0),
        ("00:00:5e:12:34:56", "2001:db8:0:1::20", [HOST_SOURCE], T0, T0),
    ]

    # User edits on the host device are preserved and sightings extend cleanly.
    household = Owner.objects.create(name="Household", kind=Owner.Kind.HOUSEHOLD)
    device.friendly_name = "Home Server"
    device.owner = household
    device.save()
    later = T0 + timedelta(minutes=1)
    updated = sync_host(["00:00:5e:12:34:56", MAC], [V4, V6], now=later, gap=GAP)
    assert updated is not None
    assert updated.pk == device.pk
    device.refresh_from_db()
    assert (device.friendly_name, device.owner, device.first_seen, device.last_seen) == (
        "Home Server",
        household,
        T0,
        later,
    )
    assert AddressSighting.objects.count() == 2
    assert list(AddressSighting.objects.order_by("family").values_list("first_seen", "last_seen")) == [
        (T0, later),
        (T0, later),
    ]
    assert not Event.objects.exists()


def test_sync_host_empty_is_noop() -> None:
    assert sync_host([], [V4], now=T0) is None
    assert not Device.objects.exists()
    assert not Interface.objects.exists()
    assert not AddressSighting.objects.exists()


def test_sync_host_reuses_existing_interface_and_marks_self() -> None:
    ingest([obs(T0, mac=MAC)], gap=GAP)
    existing = Interface.objects.get(mac=MAC)
    assert not existing.is_self

    device = sync_host([MAC, OTHER_MAC], now=T0 + timedelta(minutes=1))
    assert device is not None
    assert device.pk == existing.device_id
    assert dict(Interface.objects.values_list("mac", "is_self")) == {MAC: True, OTHER_MAC: True}
    assert set(Interface.objects.values_list("device_id", flat=True)) == {existing.device_id}


def test_sync_host_gathers_its_macs_onto_one_device() -> None:
    collector_mac = "02:00:5e:00:00:f8"
    host = make_interface(MAC)
    other = make_interface(OTHER_MAC, first_seen=T0 + timedelta(minutes=1))
    collector = make_interface(collector_mac, first_seen=T0 + timedelta(minutes=2))
    phone = make_interface("02:00:5e:00:00:33", device=collector.device)
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=T0, interface=other, device=other.device)
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=T0, interface=phone, device=phone.device)

    device = sync_host([MAC, OTHER_MAC], extra_macs=[collector_mac], now=T0 + timedelta(minutes=5))

    assert device is not None
    assert device.pk == host.device_id
    assert set(device.interfaces.values_list("mac", flat=True)) == {MAC, OTHER_MAC, collector_mac}
    assert all(device.interfaces.values_list("is_self", flat=True))
    # The emptied device is gone; the one still holding another MAC stays, with that MAC's events.
    assert not Device.objects.filter(pk=other.device_id).exists()
    assert Device.objects.filter(pk=phone.device_id).exists()
    assert set(Event.objects.values_list("device_id", flat=True)) == {device.pk, phone.device_id}
    assert device.first_seen == T0


def test_host_primary_mac() -> None:
    assert host_primary_mac([]) is None
    assert host_primary_mac(["02-00-5E-00-00-15", "02:00:5e:00:00:14"]) == "02:00:5e:00:00:14"


def ssh_key(mac: str) -> Observation:
    return Observation(mac=mac, source="ssh", seen=T0 + GAP, facts=(("hostkey_ed25519", "SHA256:synthetic"),))


def test_first_hostkey_merges_into_older_and_respects_split() -> None:
    ingest([obs(T0, mac=OTHER_MAC), obs(T0 - GAP)], gap=GAP)
    older = Interface.objects.get(mac=MAC).device
    newer = Interface.objects.get(mac=OTHER_MAC)
    source_id = newer.device_id
    ingest([ssh_key(OTHER_MAC)], gap=GAP)
    ingest([ssh_key(MAC)], gap=GAP)
    assert Device.objects.get() == older
    assert Event.objects.get(kind=Event.Kind.NEW_INTERFACE, interface=newer).device == older
    event = Event.objects.get(kind=Event.Kind.AUTO_MERGED)
    assert event.device == older
    assert f"Device {source_id}" in event.detail
    assert f"Device {older.pk}" in event.detail
    assert "SHA256:synthetic" in event.detail
    split_interface(newer)
    ingest([ssh_key(MAC), ssh_key(OTHER_MAC)], gap=GAP)
    assert Device.objects.count() == 2


def test_hostkey_merge_keeps_named_device() -> None:
    ingest([obs(T0 - GAP), obs(T0, mac=OTHER_MAC)], gap=GAP)
    named = Interface.objects.get(mac=OTHER_MAC).device
    named.friendly_name = "Laptop"
    named.save(update_fields=["friendly_name"])
    ingest([ssh_key(MAC)], gap=GAP)
    ingest([ssh_key(OTHER_MAC)], gap=GAP)
    assert Device.objects.get() == named
    assert Device.objects.get().friendly_name == "Laptop"


def test_ambiguous_hostkey_batch_stays_separate() -> None:
    ingest([ssh_key(MAC), ssh_key(OTHER_MAC), ssh_key("02:00:5e:00:00:16")], gap=GAP)
    assert Device.objects.count() == 3
    assert len(suggest_merges()) == 1


@pytest.mark.parametrize("protected", [MAC, OTHER_MAC])
@pytest.mark.parametrize("reason", ["host", "ignored", "disabled", "self"])
def test_hostkey_exclusions(settings: Settings, protected: str, reason: str) -> None:
    ingest([obs(T0), obs(T0 + GAP, mac=OTHER_MAC)], gap=GAP)
    if reason == "host":
        settings.NETRECON_HOST_MACS = (protected,)
    elif reason == "self":
        settings.NETRECON_HOST_MACS = ()
        Interface.objects.filter(mac=protected).update(is_self=True)
    elif reason == "ignored":
        Device.objects.filter(interfaces__mac=protected).update(ignored=True)
    else:
        settings.NETRECON_AUTO_MERGE_HOSTKEY = False
    ingest([ssh_key(MAC), ssh_key(OTHER_MAC)], gap=GAP)
    assert Device.objects.count() == 2
    assert not Event.objects.filter(kind=Event.Kind.AUTO_MERGED).exists()


def test_conflicting_algorithms_stay_suggestions() -> None:
    rsa = ("hostkey_rsa", "SHA256:other")
    third = Observation(mac="02:00:5e:00:00:16", source="ssh", seen=T0, facts=(rsa,))
    both = Observation(mac=MAC, source="ssh", seen=T0, facts=(*ssh_key(MAC).facts, rsa))
    ingest([both, ssh_key(OTHER_MAC), third], gap=GAP)
    assert Device.objects.count() == 3


def test_ignored_device_does_not_block_unique_match() -> None:
    ignored = "02:00:5e:00:00:16"
    ingest([ssh_key(ignored)], gap=GAP)
    Device.objects.update(ignored=True)
    ingest([ssh_key(MAC), ssh_key(OTHER_MAC)], gap=GAP)
    assert Device.objects.count() == 2
    assert Interface.objects.get(mac=ignored).device.ignored
    assert Event.objects.filter(kind=Event.Kind.AUTO_MERGED).count() == 1


def test_first_key_on_another_interface_respects_split() -> None:
    ingest([ssh_key(MAC), ssh_key(OTHER_MAC)], gap=GAP)
    extra = "02:00:5e:00:00:16"
    make_interface(extra, device=Device.objects.get())
    split_interface(Interface.objects.get(mac=OTHER_MAC))

    ingest([ssh_key(extra)], gap=GAP)

    assert Device.objects.count() == 2
    assert Event.objects.filter(kind=Event.Kind.AUTO_MERGED).count() == 1


def test_sync_host_again_at_the_same_time_changes_nothing() -> None:
    device = sync_host([MAC], now=T0)
    before = Interface.objects.values().get()
    assert sync_host([MAC], now=T0) == device
    assert Interface.objects.values().get() == before
