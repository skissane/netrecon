"""Marking a MAC as shared splits its past between devices (#315).
Made-up MACs, documentation addresses and invented hostnames only."""

import ipaddress
from datetime import timedelta

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse

from netrecon.collector.ingest import Observation, ingest
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, ScanRun, SharedMac
from netrecon.inventory.shared import session_gap
from netrecon.inventory.shared_repair import HOME, mark_shared, plan_sharing
from tests.inventory.factories import T0, make_fact, make_interface, make_sighting

pytestmark = pytest.mark.django_db

DONGLE = "02:00:5e:00:00:d1"
HOUR = timedelta(hours=1)


def laptop(mac: str, hostname: str) -> Device:
    interface = make_interface(mac)
    make_fact(interface, "mdns", "hostname", f"{hostname}.local")
    return interface.device


def merged_history() -> tuple[Interface, Device, Device]:
    """The dongle merged into the personal laptop's device after the work
    laptop, then the personal one, then the work one again used it."""
    personal = laptop("02:00:5e:00:00:b1", "b-mbp")
    work = laptop("02:00:5e:00:00:a1", "a-mbp")
    dongle = make_interface(DONGLE, device=personal, first_seen=T0, last_seen=T0 + 4 * HOUR + timedelta(minutes=5))
    # One DHCP address all along, with the neighbour table seeing it every minute.
    make_sighting(dongle, "192.0.2.50", first_seen=T0, duration=4 * HOUR + timedelta(minutes=5))
    for hours, name in ((0, "a-mbp"), (2, "b-mbp"), (4, "a-mbp")):
        fact = make_fact(dongle, "dhcp", "hostname", name, first_seen=T0 + hours * HOUR)
        fact.last_seen = fact.first_seen + timedelta(minutes=5)
        fact.save()
    run = ScanRun.objects.create(source="neigh", started=T0 + 2 * HOUR + timedelta(minutes=1))
    run.interfaces.add(dongle)
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, interface=dongle, device=personal, created=T0)
    return dongle, personal, work


def test_preview_has_one_row_per_session_with_its_device() -> None:
    dongle, personal, work = merged_history()
    plan = plan_sharing(dongle)

    assert [s.start for s in plan.sessions] == [T0, T0 + 2 * HOUR, T0 + 4 * HOUR]
    assert plan.defaults == (f"device:{work.pk}", f"device:{personal.pk}", f"device:{work.pk}")
    assert all(s.addresses == ("192.0.2.50",) for s in plan.sessions)
    assert not plan.reuse_device_as_home
    values = [value for value, _label in plan.choices]
    assert values[0] == HOME
    assert f"device:{personal.pk}" in values


def test_apply_splits_rows_at_session_boundaries() -> None:
    dongle, personal, work = merged_history()
    plan = plan_sharing(dongle)

    result = mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys(), actor="admin")

    shared = SharedMac.objects.get()
    assert result.shared == shared
    home = shared.home_device
    assert home.friendly_name == f"Shared MAC {DONGLE}"
    on_work = Interface.objects.get(mac=DONGLE, device=work)
    on_personal = Interface.objects.get(mac=DONGLE, device=personal)
    assert on_personal.pk == dongle.pk
    assert Interface.objects.filter(mac=DONGLE, device=home).exists()

    work_sightings = AddressSighting.objects.filter(interface=on_work).order_by("first_seen")
    assert [(s.first_seen, s.last_seen) for s in work_sightings][0] == (T0, T0 + 2 * HOUR - timedelta(microseconds=1))
    assert work_sightings.count() == 2
    personal_sighting = AddressSighting.objects.get(interface=on_personal)
    assert personal_sighting.first_seen == T0 + 2 * HOUR
    assert set(Fact.objects.filter(interface=on_work, source="dhcp").values_list("value", flat=True)) == {"a-mbp"}
    assert set(Fact.objects.filter(interface=on_personal, source="dhcp").values_list("value", flat=True)) == {"b-mbp"}
    assert list(ScanRun.objects.get().interfaces.all()) == [on_personal]
    assert Event.objects.get().device == work
    assert shared.active == on_work
    assert "Marked 02:00:5e:00:00:d1 as shared by admin: sessions" in Device.objects.get(pk=work.pk).notes
    assert not AddressSighting.objects.filter(interface__device=home).exists()


def test_override_sends_a_session_elsewhere_and_unused_original_goes() -> None:
    dongle, _personal, work = merged_history()
    plan = plan_sharing(dongle)

    mark_shared(dongle, [f"device:{work.pk}", HOME, f"device:{work.pk}"], session_keys=plan.session_keys())

    home = SharedMac.objects.get().home_device
    assert not Interface.objects.filter(pk=dongle.pk).exists()
    assert AddressSighting.objects.filter(interface__device=home).count() == 1
    assert AddressSighting.objects.filter(interface__device=work, interface__mac=DONGLE).count() == 2


def test_apply_refuses_a_stale_preview() -> None:
    dongle, _personal, _work = merged_history()
    plan = plan_sharing(dongle)
    make_fact(dongle, "dhcp", "hostname", "b-mbp", first_seen=T0 + 6 * HOUR)

    with pytest.raises(ValueError, match="changed"):
        mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())
    assert not SharedMac.objects.exists()


def test_unknown_laptops_get_one_new_device_each_and_silence_stays_home() -> None:
    dongle = make_interface(DONGLE)
    for hours, name in ((0, "c-mbp"), (2, "d-mbp"), (4, "c-mbp")):
        make_fact(dongle, "dhcp", "hostname", name, first_seen=T0 + hours * HOUR)
    make_sighting(dongle, "192.0.2.51", first_seen=T0 + 6 * HOUR)
    plan = plan_sharing(dongle)
    assert plan.reuse_device_as_home
    assert plan.defaults == ("new:0", "new:1", "new:0", HOME)

    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())

    shared = SharedMac.objects.get()
    assert shared.home_device_id == dongle.device_id
    assert Interface.objects.filter(mac=DONGLE).count() == 3
    assert shared.active is not None
    assert shared.active.device_id == shared.home_device_id


def test_marked_mac_keeps_attributing_at_ingest() -> None:
    dongle, personal, work = merged_history()
    plan = plan_sharing(dongle)
    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())

    later = T0 + 8 * HOUR
    neigh = Observation(
        mac=DONGLE, source="neigh", seen=later + timedelta(seconds=5), address=ipaddress.ip_address("192.0.2.52")
    )
    dhcp = Observation(mac=DONGLE, source="dhcp", seen=later, facts=(("hostname", "b-mbp"),))
    ingest([dhcp, neigh], gap=session_gap())
    assert AddressSighting.objects.get(address="192.0.2.52").interface.device == personal
    assert work.pk != personal.pk


def test_share_page_previews_and_applies(admin_client: Client) -> None:
    dongle, personal, work = merged_history()
    url = reverse("interface_share", args=[dongle.pk])

    page = admin_client.get(url)
    assert page.status_code == 200
    assert b"a-mbp" in page.content

    plan = plan_sharing(dongle)
    form: dict[str, str | list[str]] = {"session-key": plan.session_keys()}
    form |= {f"session-{n}": choice for n, choice in enumerate(plan.defaults)}
    response = admin_client.post(url, form)

    shared = SharedMac.objects.get()
    assert response.status_code == 302
    assert response["Location"] == shared.home_device.get_absolute_url()
    assert Interface.objects.filter(mac=DONGLE, device=work).exists()
    detail = admin_client.get(personal.get_absolute_url())
    assert b"Shared" in detail.content


def test_device_page_offers_mark_and_unmark(admin_client: Client) -> None:
    dongle = make_interface(DONGLE)
    page = admin_client.get(dongle.device.get_absolute_url())
    assert reverse("interface_share", args=[dongle.pk]).encode() in page.content

    plan = plan_sharing(dongle)
    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())
    shared = SharedMac.objects.get()
    page = admin_client.get(dongle.device.get_absolute_url())
    unmark = reverse("shared_mac_unmark", args=[shared.pk])
    assert unmark.encode() in page.content

    assert admin_client.post(unmark).status_code == 302
    assert not SharedMac.objects.exists()


def test_merge_suggestions_page_shows_the_hint(admin_client: Client) -> None:
    dongle = make_interface(DONGLE)
    make_fact(dongle, "ssh", "hostkey_ed25519", "SHA256:aaaa", first_seen=T0)
    make_fact(dongle, "ssh", "hostkey_ed25519", "SHA256:bbbb", first_seen=T0 + 2 * HOUR)

    page = admin_client.get(reverse("admin:inventory_device_merge_suggestions"))

    assert b"Possibly shared MACs" in page.content
    assert reverse("interface_share", args=[dongle.pk]).encode() in page.content
    changelist = admin_client.get(reverse("admin:inventory_device_changelist"))
    assert b"Merge suggestions (1)" in changelist.content


def test_share_page_refuses_a_shared_mac_and_a_stale_post(admin_client: Client) -> None:
    dongle, _personal, _work = merged_history()
    url = reverse("interface_share", args=[dongle.pk])
    stale = admin_client.post(url, {"session-key": ["x"], "session-0": HOME})
    assert stale["Location"] == url
    assert not SharedMac.objects.exists()

    plan = plan_sharing(dongle)
    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())
    again = admin_client.get(url)
    assert again.status_code == 302


def test_share_pages_need_device_permissions(client: Client) -> None:
    dongle = make_interface(DONGLE)
    User.objects.create_user("viewer", password="pw", is_staff=True)
    client.login(username="viewer", password="pw")
    assert client.get(reverse("interface_share", args=[dongle.pk])).status_code == 403


def test_unmark_refused_on_two_laptops_redirects(admin_client: Client) -> None:
    dongle, _personal, _work = merged_history()
    plan = plan_sharing(dongle)
    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())
    shared = SharedMac.objects.get()

    response = admin_client.post(reverse("shared_mac_unmark", args=[shared.pk]))

    assert response["Location"] == shared.home_device.get_absolute_url()
    assert SharedMac.objects.exists()


def test_interface_admin_page_shows_shared_state(admin_client: Client) -> None:
    dongle, _personal, _work = merged_history()
    change = reverse("admin:inventory_interface_change", args=[dongle.pk])
    assert reverse("interface_share", args=[dongle.pk]).encode() in admin_client.get(change).content

    plan = plan_sharing(dongle)
    mark_shared(dongle, list(plan.defaults), session_keys=plan.session_keys())
    assert b"yes (shared)" in admin_client.get(change).content
    home = Interface.objects.get(mac=DONGLE, device=SharedMac.objects.get().home_device)
    home_change = reverse("admin:inventory_interface_change", args=[home.pk])
    assert b"yes (home device)" in admin_client.get(home_change).content


def test_a_netbios_name_cut_short_keeps_one_session() -> None:
    work = laptop("02:00:5e:00:00:a1", "alex-macbook-pro-m3")
    dongle = make_interface(DONGLE)
    make_sighting(dongle, "192.0.2.50", first_seen=T0, duration=HOUR)
    make_fact(dongle, "mdns", "hostname", "alex-macbook-pro-m3.local", first_seen=T0)
    make_fact(dongle, "netbios", "hostname", "ALEX-MACBOOK-PR", first_seen=T0 + timedelta(minutes=30))
    make_fact(dongle, "mdns", "hostname", "alex-macbook-pro-m3.local", first_seen=T0 + timedelta(minutes=50))

    plan = plan_sharing(dongle)

    assert plan.defaults == (f"device:{work.pk}",)
