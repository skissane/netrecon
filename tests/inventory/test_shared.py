"""Shared MACs (#315): per-session attribution at ingest, merge, unmark and hints.
Made-up MACs, documentation addresses and invented hostnames only."""

import ipaddress
from datetime import timedelta

import pytest

from netrecon.collector.ingest import Observation, ingest
from netrecon.inventory.merge import auto_merge_hostkeys, merge_devices, split_interface, suggest_merges
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, SharedMac
from netrecon.inventory.shared import can_unmark, session_gap, unmark_shared
from netrecon.inventory.shared_hints import shared_mac_hints
from netrecon.inventory.shared_repair import mark_shared, plan_sharing
from tests.inventory.factories import T0, make_fact, make_interface

pytestmark = pytest.mark.django_db

DONGLE = "02:00:5e:00:00:d1"
WIFI_A = "02:00:5e:00:00:a1"
WIFI_B = "02:00:5e:00:00:b1"
KEY_A = "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
KEY_B = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
HOUR = timedelta(hours=1)


def seen_at(
    when: object, *, address: str | None = "192.0.2.50", source: str = "neigh", facts: tuple[tuple[str, str], ...] = ()
) -> Observation:
    assert isinstance(when, type(T0))
    return Observation(
        mac=DONGLE,
        source=source,
        seen=when,
        address=ipaddress.ip_address(address) if address is not None else None,
        facts=facts,
    )


def laptop(mac: str, hostname: str) -> Device:
    interface = make_interface(mac)
    make_fact(interface, "mdns", "hostname", f"{hostname}.local")
    return interface.device


def shared_dongle() -> SharedMac:
    """A dongle seen once with no evidence, then marked as shared."""
    ingest([seen_at(T0 - 10 * HOUR)], gap=session_gap())
    interface = Interface.objects.get(mac=DONGLE)
    plan = plan_sharing(interface)
    return mark_shared(interface, list(plan.defaults), session_keys=plan.session_keys()).shared


def active() -> Interface:
    interface = SharedMac.objects.get().active
    assert interface is not None
    return interface


def appearance(device: Device) -> Interface:
    return Interface.objects.get(mac=DONGLE, device=device)


def ingest_one(observation: Observation) -> None:
    ingest([observation], gap=session_gap())


def test_sessions_move_to_the_laptop_the_evidence_names() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared = shared_dongle()
    home = shared.home_device

    for start, name in ((T0, "a-mbp"), (T0 + 2 * HOUR, "b-mbp"), (T0 + 4 * HOUR, "a-mbp")):
        ingest_one(seen_at(start))
        assert active().device_id == home.pk
        ingest_one(
            seen_at(start + timedelta(seconds=30), source="mdns", address=None, facts=(("hostname", f"{name}.local"),))
        )
        ingest_one(seen_at(start + timedelta(minutes=1)))

    assert AddressSighting.objects.filter(interface=appearance(a)).count() == 2
    assert AddressSighting.objects.filter(interface=appearance(b)).count() == 1
    assert not AddressSighting.objects.filter(interface=appearance(home), first_seen__gte=T0).exists()
    assert SharedMac.objects.get().active == appearance(a)
    # No new_interface event for a new appearance of a known shared MAC.
    assert not Event.objects.filter(kind=Event.Kind.NEW_INTERFACE, interface__device__in=[a, b]).exists()


def test_other_device_mid_session_splits_the_sighting_there() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    ingest_one(seen_at(T0 + timedelta(minutes=1)))
    swap = T0 + timedelta(minutes=2)
    ingest_one(seen_at(swap, source="mdns", facts=(("hostname", "b-mbp.local"),)))
    ingest_one(seen_at(swap + timedelta(minutes=1)))

    on_a = AddressSighting.objects.get(interface=appearance(a), address="192.0.2.50")
    on_b = AddressSighting.objects.get(interface=appearance(b), address="192.0.2.50")
    assert on_a.last_seen < swap
    assert on_b.first_seen == swap


def test_unknown_evidence_at_a_later_point_in_an_attributed_session_stays() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    ingest_one(seen_at(T0 + timedelta(minutes=1), source="ssh", facts=(("hostkey_ed25519", KEY_A),)))

    assert SharedMac.objects.get().active == appearance(a)
    assert Fact.objects.filter(interface=appearance(a), value=KEY_A).exists()
    # The laptop and the dongle's home device: no new device for the new evidence.
    assert Device.objects.count() == 2


def test_unmatched_evidence_makes_a_new_device_and_later_sessions_find_it() -> None:
    shared = shared_dongle()
    ingest_one(seen_at(T0, source="dhcp", address=None, facts=(("hostname", "c-mbp"),)))
    made = active().device
    assert made.pk != shared.home_device_id
    assert "c-mbp" in made.notes

    ingest_one(seen_at(T0 + 2 * HOUR, source="dhcp", address=None, facts=(("hostname", "c-mbp"),)))
    assert active().device == made


def test_a_dhcp_request_from_no_address_starts_a_session() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared = shared_dongle()
    ingest_one(seen_at(T0, source="dhcp", address=None, facts=(("hostname", "a-mbp"),)))
    ingest_one(seen_at(T0 + timedelta(seconds=30), source="dhcp", address=None, facts=(("vendor_class", "x"),)))
    assert SharedMac.objects.get().active == appearance(shared.home_device)
    ingest_one(seen_at(T0 + timedelta(seconds=40), source="mdns", facts=(("hostname", "b-mbp.local"),)))
    assert SharedMac.objects.get().active == appearance(b)
    assert a.pk != b.pk


def test_evidence_matching_two_devices_stays_on_the_home_device() -> None:
    laptop(WIFI_A, "twin")
    laptop(WIFI_B, "twin")
    shared = shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "twin.local"),)))

    assert SharedMac.objects.get().active == appearance(shared.home_device)
    assert Device.objects.count() == 3


def test_supporting_evidence_breaks_a_tie() -> None:
    a = laptop(WIFI_A, "twin")
    make_fact(a.interfaces.get(), "mdns", "model", "Model-A")
    laptop(WIFI_B, "twin")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "twin.local"), ("model", "Model-A"))))

    assert SharedMac.objects.get().active == appearance(a)


def test_merge_folds_two_appearances_of_one_shared_mac() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    ingest_one(seen_at(T0 + 2 * HOUR, source="mdns", facts=(("hostname", "b-mbp.local"),)))

    merge_devices(a, [b])

    kept = appearance(a)
    assert Interface.objects.filter(mac=DONGLE).count() == 2
    assert AddressSighting.objects.filter(interface=kept).count() == 2
    assert SharedMac.objects.get().active == kept


def test_home_device_can_be_neither_merged_nor_split_off() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared = shared_dongle()
    with pytest.raises(ValueError, match="home device"):
        merge_devices(a, [shared.home_device])
    with pytest.raises(ValueError, match="home device"):
        merge_devices(shared.home_device, [a])
    make_interface(WIFI_B, device=shared.home_device)
    with pytest.raises(ValueError, match="home device"):
        split_interface(appearance(shared.home_device))


def test_home_device_facts_make_no_merge_suggestion_or_auto_merge() -> None:
    a = laptop(WIFI_A, "twin")
    make_fact(a.interfaces.get(), "ssh", "hostkey_ed25519", KEY_A)
    laptop(WIFI_B, "twin")
    shared = shared_dongle()
    home = appearance(shared.home_device)
    make_fact(home, "mdns", "hostname", "a-mbp.local")
    make_fact(home, "ssh", "hostkey_ed25519", KEY_A)
    laptop("02:00:5e:00:00:c1", "a-mbp")

    assert [s.hostname for s in suggest_merges()] == ["twin"]
    auto_merge_hostkeys({shared.home_device_id: {KEY_A}})
    assert Device.objects.filter(pk=shared.home_device_id).exists()


def test_ssh_host_key_on_a_shared_mac_attributes_instead_of_merging(settings: object) -> None:
    a = laptop(WIFI_A, "a-mbp")
    make_fact(a.interfaces.get(), "ssh", "hostkey_ed25519", KEY_A)
    shared_dongle()
    ingest_one(seen_at(T0, source="ssh", facts=(("hostkey_ed25519", KEY_A),)))

    assert SharedMac.objects.get().active == appearance(a)
    assert Device.objects.filter(pk=a.pk).exists()
    assert not Event.objects.filter(kind=Event.Kind.AUTO_MERGED).exists()


def test_unmark_folds_the_home_appearance_into_the_only_laptop() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared = shared_dongle()
    home_id = shared.home_device_id
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    assert can_unmark(SharedMac.objects.get())

    kept = unmark_shared(SharedMac.objects.get(), actor="admin")

    assert kept.device == a
    assert kept.shared_mac_id is None
    assert not SharedMac.objects.exists()
    assert Interface.objects.filter(mac=DONGLE).count() == 1
    assert AddressSighting.objects.filter(interface=kept).count() == 2
    # The home device was only the dongle's, and is gone.
    assert not Device.objects.filter(pk=home_id).exists()


def test_unmark_refused_with_two_laptops() -> None:
    laptop(WIFI_A, "a-mbp")
    laptop(WIFI_B, "b-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    ingest_one(seen_at(T0 + 2 * HOUR, source="mdns", facts=(("hostname", "b-mbp.local"),)))
    shared = SharedMac.objects.get()

    assert not can_unmark(shared)
    with pytest.raises(ValueError, match="2 devices"):
        unmark_shared(shared)


def _hint_interface() -> Interface:
    return make_interface(DONGLE, vendor="Realtek Semiconductor Corp.")


def _fact(interface: Interface, source: str, key: str, value: str, hours: float) -> None:
    make_fact(interface, source, key, value, first_seen=T0 + timedelta(hours=hours))


def test_hint_on_two_host_keys_at_different_times() -> None:
    interface = _hint_interface()
    _fact(interface, "ssh", "hostkey_ed25519", KEY_A, 0)
    _fact(interface, "ssh", "hostkey_ed25519", KEY_B, 2)

    [hint] = shared_mac_hints()
    assert hint.interface == interface
    assert hint.usb_vendor
    assert hint.signals == (f"SSH host keys (ed25519) {KEY_A}, {KEY_B}",)


def test_no_hint_on_hostnames_alone_or_throwaway_names() -> None:
    interface = _hint_interface()
    _fact(interface, "mdns", "hostname", "a-mbp.local", 0)
    _fact(interface, "mdns", "hostname", "b-mbp.local", 2)
    _fact(interface, "mdns", "hostname", "0f8fad5b-d9cb-469f-a165-70867728950e.local", 3)
    _fact(interface, "dhcp", "hostname", "MacBook-Pro", 4)
    assert shared_mac_hints() == []


def test_hint_on_hostnames_with_paired_dhcp_fingerprints() -> None:
    interface = _hint_interface()
    for hours, name, fingerprint in ((0, "a-mbp", "1,3,6,15,108,114"), (2, "b-mbp", "1,3,6,15,114,119,162")):
        _fact(interface, "dhcp", "hostname", name, hours)
        _fact(interface, "dhcp", "dhcp_fingerprint", fingerprint, hours)

    [hint] = shared_mac_hints()
    assert hint.signals == (
        "hostnames a-mbp, b-mbp",
        "DHCP fingerprints 1,3,6,15,108,114 (a-mbp), 1,3,6,15,114,119,162 (b-mbp)",
    )


def test_no_hint_for_a_shared_mac() -> None:
    shared_dongle()
    interface = Interface.objects.get(mac=DONGLE)
    _fact(interface, "ssh", "hostkey_ed25519", KEY_A, 0)
    _fact(interface, "ssh", "hostkey_ed25519", KEY_B, 2)
    assert shared_mac_hints() == []


def test_a_netbios_name_cut_short_finds_the_laptop() -> None:
    laptop(WIFI_A, "alex-macbook-pro-m3")
    shared = shared_dongle()
    ingest_one(seen_at(T0, source="netbios", facts=(("hostname", "ALEX-MACBOOK-PR"),)))

    assert active().device_id != shared.home_device_id
    assert Device.objects.count() == 2


def test_a_laptop_found_by_its_netbios_name() -> None:
    interface = make_interface(WIFI_A)
    make_fact(interface, "netbios", "hostname", "ALEX-MACBOOK-PR")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "alex-macbook-pro-m3.local"),)))

    assert active().device == interface.device


def test_no_hint_for_one_name_and_its_netbios_form() -> None:
    interface = _hint_interface()
    _fact(interface, "mdns", "hostname", "alex-macbook-pro-m3.local", 0)
    _fact(interface, "netbios", "hostname", "ALEX-MACBOOK-PR", 2)
    _fact(interface, "dhcp", "hostname", "alex-macbook-pro-m3", 0)
    _fact(interface, "dhcp", "dhcp_fingerprint", "1,3,6", 0)
    _fact(interface, "dhcp", "hostname", "ALEX-MACBOOK-PR", 4)
    _fact(interface, "dhcp", "dhcp_fingerprint", "1,3,15", 4)
    assert shared_mac_hints() == []
