from datetime import timedelta

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from netrecon.inventory.admin import DatalistTextInput
from netrecon.inventory.models import CollectorHeartbeat, Device, Event, Interface, ScanRun
from tests.inventory.factories import T0, make_fact, make_interface, make_sighting

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin_client(client: Client) -> Client:
    client.force_login(User.objects.create_superuser(username="admin", password="x"))
    return client


@pytest.fixture
def interface() -> Interface:
    """An online interface on an unnamed device, with an IPv4 and an IPv6
    address and an mDNS hostname, and an older IPv6 address."""
    now = timezone.now()
    interface = make_interface("02:00:5e:00:00:01", first_seen=now - timedelta(days=2), last_seen=now, vendor="Example")
    make_sighting(interface, "2001:db8::99", first_seen=now - timedelta(days=2))
    make_sighting(interface, "2001:db8::10", first_seen=now - timedelta(minutes=5), duration=timedelta(minutes=5))
    make_sighting(interface, "192.0.2.10", first_seen=now - timedelta(minutes=5), duration=timedelta(minutes=5))
    make_fact(interface, "mdns", "hostname", "printer.local", first_seen=now)
    return interface


def test_every_page(admin_client: Client, interface: Interface) -> None:
    run = ScanRun.objects.create(source="arp_scan", started=T0, status=ScanRun.Status.OK)
    run.set_raw_output("192.0.2.10\t02:00:5e:00:00:01\n")
    run.save()
    ScanRun.objects.create(source="neigh", started=T0)
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, interface=interface, device=interface.device, created=T0)
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=T0)
    objects = [
        interface.device,
        interface,
        interface.address_sightings.first(),
        interface.facts.get(),
        run,
        Event.objects.get(),
        beat,
    ]
    for obj in objects:
        assert obj is not None
        opts = obj._meta
        changelist = reverse(f"admin:{opts.app_label}_{opts.model_name}_changelist")
        assert admin_client.get(changelist).status_code == 200, changelist
        assert admin_client.get(changelist, {"q": "02:00:5e"}).status_code == 200, changelist
        change = reverse(f"admin:{opts.app_label}_{opts.model_name}_change", args=[obj.pk])
        assert admin_client.get(change).status_code == 200, change
    assert admin_client.get(reverse("admin:inventory_device_add")).status_code == 200
    assert (
        "192.0.2.10\t02:00:5e:00:00:01"
        in admin_client.get(reverse("admin:inventory_scanrun_change", args=[run.pk])).content.decode()
    )


def test_collected_data_is_read_only(admin_client: Client, interface: Interface) -> None:
    assert admin_client.get(reverse("admin:inventory_interface_add")).status_code == 403
    response = admin_client.post(
        reverse("admin:inventory_interface_change", args=[interface.pk]), {"mac": "02:00:5e:00:00:09"}
    )
    assert response.status_code == 403
    interface.refresh_from_db()
    assert interface.mac == "02:00:5e:00:00:01"


def test_device_list(admin_client: Client, interface: Interface) -> None:
    make_interface("00:00:5e:00:00:02", first_seen=T0, vendor="Other").device
    content = admin_client.get(reverse("admin:inventory_device_changelist")).content.decode()
    assert "(unnamed) 02:00:5e:00:00:01" in content
    assert f'href="{reverse("device_detail", args=[interface.device.pk])}"' in content
    assert "Example" in content
    # The addresses from the interface's latest online period, IPv4 first,
    # and not the one from two days ago.
    assert "192.0.2.10<br>2001:db8::10" in content
    assert "2001:db8::99" not in content


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({}, {"02:00:5e:00:00:01", "00:00:5e:00:00:02"}),
        ({"online": "yes"}, {"02:00:5e:00:00:01"}),
        ({"online": "no"}, {"00:00:5e:00:00:02"}),
        ({"interfaces__locally_administered__exact": "1"}, {"02:00:5e:00:00:01"}),
        ({"interfaces__vendor": "Other"}, {"00:00:5e:00:00:02"}),
        ({"q": "192.0.2.10"}, {"02:00:5e:00:00:01"}),
        ({"q": "printer.local"}, {"02:00:5e:00:00:01"}),
        ({"q": "00:00:5e"}, {"00:00:5e:00:00:02"}),
    ],
)
def test_device_filters_and_search(
    admin_client: Client, interface: Interface, params: dict[str, str], expected: set[str]
) -> None:
    make_interface("00:00:5e:00:00:02", first_seen=T0, vendor="Other")
    response = admin_client.get(reverse("admin:inventory_device_changelist"), params)
    assert response.status_code == 200
    shown = {i.mac for device in response.context["cl"].result_list for i in device.interfaces.all()}
    assert shown == expected


def test_device_list_editing(admin_client: Client, interface: Interface) -> None:
    device = interface.device
    response = admin_client.post(
        reverse("admin:inventory_device_changelist"),
        {
            "form-TOTAL_FORMS": "1",
            "form-INITIAL_FORMS": "1",
            "form-0-id": str(device.pk),
            "form-0-friendly_name": "Printer",
            "form-0-owner": "Household",
            "form-0-category": "infrastructure",
            "_save": "Save",
        },
    )
    assert response.status_code == 302
    device.refresh_from_db()
    assert (device.friendly_name, device.owner, device.category) == ("Printer", "Household", "infrastructure")


def test_device_page(admin_client: Client, interface: Interface) -> None:
    Device.objects.filter(pk=interface.device.pk).update(owner="Household", category="tablet")
    content = admin_client.get(reverse("admin:inventory_device_change", args=[interface.device.pk])).content.decode()
    assert "printer.local" in content
    assert "2001:db8::99" in content
    # Owner and category suggest the values in use, and the stock categories.
    assert '<option value="Household">' in content
    assert '<option value="tablet">' in content
    assert '<option value="phone">' in content
    assert 'list="owner_suggestions"' in content


def test_device_page_without_sightings(admin_client: Client) -> None:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    content = admin_client.get(reverse("admin:inventory_device_change", args=[device.pk])).content.decode()
    assert "None yet." in content


def test_device_edit(admin_client: Client, interface: Interface) -> None:
    device = interface.device
    response = admin_client.post(
        reverse("admin:inventory_device_change", args=[device.pk]),
        {
            "friendly_name": "Printer",
            "owner": "Household",
            "category": "printer",
            "notes": "",
            "interfaces-TOTAL_FORMS": "1",
            "interfaces-INITIAL_FORMS": "1",
            "interfaces-0-id": str(interface.pk),
            "interfaces-0-device": str(device.pk),
        },
    )
    assert response.status_code == 302
    device.refresh_from_db()
    assert device.friendly_name == "Printer"
    assert device.last_seen == interface.last_seen


def test_datalist_widget_escapes() -> None:
    html = DatalistTextInput(['"><script>']).render("owner", "")
    assert "<script>" not in html
    assert '<datalist id="owner_suggestions">' in html


def test_device_list_shows_friendly_name(admin_client: Client, interface: Interface) -> None:
    Device.objects.filter(pk=interface.device.pk).update(friendly_name="Printer")
    content = admin_client.get(reverse("admin:inventory_device_changelist")).content.decode()
    assert "(unnamed)" not in content
    assert ">Printer</a>" in content
