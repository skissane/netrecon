"""Edge cases of shared MACs (#315): row cuts, scan run links, folds, unmark
and the helpers. Made-up MACs, documentation addresses and invented names only."""

from datetime import timedelta

import pytest
from django.test import Client
from django.urls import reverse

from netrecon.inventory.identity import describe, full_hostnames, normalize_hostname, same_hostname
from netrecon.inventory.merge import merge_devices
from netrecon.inventory.models import (
    AddressSighting,
    CastStatus,
    Device,
    Event,
    Interface,
    ScanRequest,
    ScanRun,
    SharedMac,
)
from netrecon.inventory.shared import Attribution, attribute, devices_with, interfaces_by_mac, unmark_shared
from netrecon.inventory.shared_hints import shared_mac_hints
from netrecon.inventory.shared_repair import HOME, mark_shared, plan_sharing
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_sighting
from tests.inventory.test_shared import (
    DONGLE,
    HOUR,
    KEY_A,
    KEY_B,
    WIFI_A,
    WIFI_B,
    active,
    appearance,
    ingest_one,
    laptop,
    seen_at,
    shared_dongle,
)

pytestmark = pytest.mark.django_db

SECOND = timedelta(seconds=1)


def test_helpers() -> None:
    assert normalize_hostname("192.0.2.5") == ""
    assert same_hostname("a-mbp", "a-mbp")
    assert not same_hostname("a-mbp", "b-mbp")
    assert (
        full_hostnames(
            [("hostname", "alex-macbook-pr"), ("hostname", "alex-macbook-pro"), ("hostname", "alex-macbook-pro-2")]
        )
        == {}
    )
    assert describe(("dhcp_fingerprint", "1,3,6")) == "DHCP fingerprint 1,3,6"
    assert describe(("model", "Model-A")) == "model Model-A"
    assert attribute({("model", "Model-A")}) == Attribution(None)


def test_interfaces_by_mac_returns_the_active_appearance() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))

    found = interfaces_by_mac([DONGLE, WIFI_A])

    assert found[DONGLE] == appearance(a)
    assert found[WIFI_A].device == a


def test_evidence_after_a_dhcp_start_cuts_the_home_row_and_moves_scan_runs() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared = shared_dongle()
    ingest_one(seen_at(T0))
    restart = T0 + 30 * SECOND
    ingest_one(seen_at(restart, source="dhcp", address=None, facts=(("vendor_class", "x"),)))
    ingest_one(seen_at(T0 + 40 * SECOND))
    home = appearance(shared.home_device)
    run = ScanRun.objects.create(source="neigh", started=T0 + 40 * SECOND)
    run.interfaces.add(home)
    Event.objects.create(kind=Event.Kind.IPV6_ONLY, interface=home, device=shared.home_device, created=restart)
    ScanRequest.objects.create(source="nmap", interface=home, device=shared.home_device, created=restart)

    ingest_one(seen_at(T0 + 50 * SECOND, source="mdns", facts=(("hostname", "a-mbp.local"),)))

    on_home = AddressSighting.objects.get(interface=home, first_seen=T0)
    assert on_home.last_seen < restart
    assert AddressSighting.objects.get(interface=appearance(a)).first_seen == restart
    assert list(run.interfaces.all()) == [appearance(a)]
    assert Event.objects.get(kind=Event.Kind.IPV6_ONLY).device == a
    assert ScanRequest.objects.get().device == a


def test_merge_keeps_the_target_appearance_and_its_cast_status() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "b-mbp.local"),)))
    ingest_one(seen_at(T0 + 2 * HOUR, source="mdns", facts=(("hostname", "a-mbp.local"),)))
    for interface in (appearance(a), appearance(b)):
        CastStatus.objects.create(interface=interface, polled_at=T0)
    run = ScanRun.objects.create(source="neigh", started=T0)
    run.interfaces.add(appearance(b))
    merge_devices(a, [b])

    kept = appearance(a)
    assert active() == kept
    assert CastStatus.objects.get().interface == kept
    assert list(run.interfaces.all()) == [kept]


def test_merge_with_one_appearance_moves_it() -> None:
    a, b = laptop(WIFI_A, "a-mbp"), laptop(WIFI_B, "b-mbp")
    shared_dongle()
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "b-mbp.local"),)))
    merge_devices(a, [b])
    assert active().device == a


def test_unmark_keeps_a_home_device_that_holds_more() -> None:
    a = laptop(WIFI_A, "a-mbp")
    shared = shared_dongle()
    make_activity(shared.home_device)
    ingest_one(seen_at(T0, source="mdns", facts=(("hostname", "a-mbp.local"),)))

    unmark_shared(SharedMac.objects.get(), actor="admin")

    home = Device.objects.get(pk=shared.home_device_id)
    assert f"it's on Device {a.pk}" in home.notes


def test_unmark_with_only_the_home_appearance() -> None:
    shared = shared_dongle()
    kept = unmark_shared(shared)
    assert kept.device_id == shared.home_device_id
    assert kept.shared_mac_id is None


def test_preview_keeps_a_row_whole_across_sessions_on_one_device_and_labels_host_keys() -> None:
    dongle = make_interface(DONGLE)
    make_sighting(dongle, "192.0.2.50", first_seen=T0, duration=3 * HOUR)
    for hours, key in ((0, KEY_A), (1, KEY_B), (2, KEY_A)):
        make_fact(dongle, "ssh", "hostkey_ed25519", key, first_seen=T0 + hours * HOUR)
    make_fact(dongle, "ssh", "hassh", "0123abcd", first_seen=T0)
    make_fact(dongle, "ssh", "banner", "SSH-2.0-OpenSSH_10.2", first_seen=T0)
    ScanRequest.objects.create(source="nmap", interface=dongle, device=dongle.device, created=T0 + 90 * 60 * SECOND)
    plan = plan_sharing(dongle)
    assert [identity.label() for identity in plan.identities] == [f"host key {KEY_A}", f"host key {KEY_B}"]
    assert ("hassh", "0123abcd") in plan.sessions[0].evidence

    mark_shared(dongle, ["new:0", "new:0", "new:0"], session_keys=plan.session_keys())

    [sighting] = AddressSighting.objects.all()
    assert (sighting.first_seen, sighting.last_seen) == (T0, T0 + 3 * HOUR)
    assert sighting.interface.device_id != dongle.device_id
    assert ScanRequest.objects.get().device_id == sighting.interface.device_id


def test_mark_refuses_a_shared_mac_and_an_unknown_choice() -> None:
    dongle = make_interface(DONGLE)
    make_sighting(dongle, "192.0.2.50", first_seen=T0)
    plan = plan_sharing(dongle)
    with pytest.raises(ValueError, match="Unknown"):
        mark_shared(dongle, ["device:999999"], session_keys=plan.session_keys())
    mark_shared(dongle, [HOME], session_keys=plan.session_keys())
    with pytest.raises(ValueError, match="Cannot mark"):
        mark_shared(dongle, [HOME], session_keys=plan.session_keys())


def test_hint_on_two_mdns_models_and_not_on_one_host_key() -> None:
    interface = make_interface(DONGLE)
    make_fact(interface, "ssh", "hostkey_ed25519", KEY_A, first_seen=T0)
    make_fact(interface, "mdns", "model", "Model-A", first_seen=T0)
    make_fact(interface, "mdns", "model", "Model-B", first_seen=T0 + 2 * HOUR)

    [hint] = shared_mac_hints()
    assert hint.signals == ("mDNS models Model-A, Model-B",)
    assert not hint.usb_vendor


def test_interface_admin_page_of_this_machines_interface_offers_nothing(admin_client: Client) -> None:
    interface = make_interface(WIFI_A, is_self=True)
    page = admin_client.get(reverse("admin:inventory_interface_change", args=[interface.pk]))
    assert reverse("interface_share", args=[interface.pk]).encode() not in page.content
    assert Interface.objects.count() == 1


def test_devices_with_skips_ignored_names() -> None:
    interface = make_interface(WIFI_A)
    make_fact(interface, "mdns", "hostname", "iPhone.local")
    assert devices_with({("hostname", "iphone")}) == {}


def test_no_hint_for_overlapping_models() -> None:
    interface = make_interface(DONGLE)
    make_fact(interface, "mdns", "model", "Model-A", first_seen=T0)
    make_fact(interface, "mdns", "model", "Model-B", first_seen=T0)
    assert shared_mac_hints() == []
