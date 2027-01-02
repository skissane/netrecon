import ipaddress
import json
import re
from datetime import timedelta

import pytest
from django.contrib.admin.models import ADDITION, CHANGE, DELETION, LogEntry
from django.contrib.auth.models import Permission, User
from django.contrib.contenttypes.models import ContentType
from django.contrib.messages import get_messages
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.inventory.activity_export import default_date_range
from netrecon.inventory.activity_import import MAX_UPLOAD_BYTES
from netrecon.inventory.admin import ActivityAdmin, DatalistTextInput
from netrecon.inventory.models import (
    Activity,
    ActivityWatchTarget,
    AdbTarget,
    CollectorHeartbeat,
    Device,
    Event,
    Interface,
    MergeDismissal,
    Owner,
    ScanRequest,
    ScanRun,
    SourceSchedule,
)
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_owner, make_sighting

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
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    device = interface.device
    response = admin_client.post(
        reverse("admin:inventory_device_changelist"),
        {
            "form-TOTAL_FORMS": "1",
            "form-INITIAL_FORMS": "1",
            "form-0-id": str(device.pk),
            "form-0-friendly_name": "Printer",
            "form-0-owner": str(household.pk),
            "form-0-category": "infrastructure",
            "_save": "Save",
        },
    )
    assert response.status_code == 302
    device.refresh_from_db()
    assert (device.friendly_name, device.owner, device.category) == ("Printer", household, "infrastructure")

    # Clearing owner sets it back to None.
    clear_response = admin_client.post(
        reverse("admin:inventory_device_changelist"),
        {
            "form-TOTAL_FORMS": "1",
            "form-INITIAL_FORMS": "1",
            "form-0-id": str(device.pk),
            "form-0-friendly_name": "Printer",
            "form-0-owner": "",
            "form-0-category": "infrastructure",
            "_save": "Save",
        },
    )
    assert clear_response.status_code == 302
    device.refresh_from_db()
    assert device.owner is None


def test_device_filter_and_search_by_owner(admin_client: Client, interface: Interface) -> None:
    alice = make_owner("Alice")
    other = make_interface("00:00:5e:00:00:02", first_seen=T0)
    Device.objects.filter(pk=interface.device.pk).update(owner=alice)
    changelist = reverse("admin:inventory_device_changelist")

    by_owner = admin_client.get(changelist, {"owner__id__exact": str(alice.pk)})
    assert [d.pk for d in by_owner.context["cl"].result_list] == [interface.device.pk]

    unassigned = admin_client.get(changelist, {"owner__isnull": "True"})
    assert [d.pk for d in unassigned.context["cl"].result_list] == [other.device.pk]

    searched = admin_client.get(changelist, {"q": "Alice"})
    assert [d.pk for d in searched.context["cl"].result_list] == [interface.device.pk]


def test_device_page(admin_client: Client, interface: Interface) -> None:
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    Device.objects.filter(pk=interface.device.pk).update(owner=household, category="tablet")
    content = admin_client.get(reverse("admin:inventory_device_change", args=[interface.device.pk])).content.decode()
    assert "printer.local" in content
    assert "2001:db8::99" in content
    # Owner uses a select widget; category suggests values in use and stock categories.
    assert '<select name="owner"' in content
    assert f'<option value="{household.pk}" selected>Household</option>' in content
    assert 'list="owner_suggestions"' not in content
    assert '<option value="tablet">' in content
    assert '<option value="phone">' in content


def test_device_page_without_sightings(admin_client: Client) -> None:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    content = admin_client.get(reverse("admin:inventory_device_change", args=[device.pk])).content.decode()
    assert "None yet." in content


def test_device_edit(admin_client: Client, interface: Interface) -> None:
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    device = interface.device
    response = admin_client.post(
        reverse("admin:inventory_device_change", args=[device.pk]),
        {
            "friendly_name": "Printer",
            "owner": str(household.pk),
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
    assert device.owner == household
    assert device.last_seen == interface.last_seen


def test_datalist_widget_escapes() -> None:
    html = DatalistTextInput(['"><script>']).render("category", "")
    assert "<script>" not in html
    assert '<datalist id="category_suggestions">' in html


def test_device_list_shows_friendly_name(admin_client: Client, interface: Interface) -> None:
    Device.objects.filter(pk=interface.device.pk).update(friendly_name="Printer")
    content = admin_client.get(reverse("admin:inventory_device_changelist")).content.decode()
    assert "(unnamed)" not in content
    assert ">Printer</a>" in content


def test_merge_action_requires_two_devices(admin_client: Client, interface: Interface) -> None:
    changelist = reverse("admin:inventory_device_changelist")
    response = admin_client.post(
        changelist,
        {
            "action": "merge_devices_action",
            "_selected_action": [str(interface.device.pk)],
        },
        follow=True,
    )
    assert response.status_code == 200
    assert "Select at least two devices to merge." in response.content.decode()
    assert Device.objects.count() == 1


def test_merge_flow_end_to_end(admin_client: Client) -> None:
    alex = make_owner("Alex")
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0, vendor="VendorA")
    iface_a.device.friendly_name = "Desktop"
    iface_a.device.owner = alex
    iface_a.device.save()
    iface_b = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1), vendor="VendorB")
    source_pk = iface_b.device.pk

    # Step 1: Changelist action redirects to merge confirmation page.
    action_response = admin_client.post(
        reverse("admin:inventory_device_changelist"),
        {
            "action": "merge_devices_action",
            "_selected_action": [str(iface_a.device.pk), str(source_pk)],
        },
    )
    assert action_response.status_code == 302
    assert action_response["Location"].startswith(reverse("admin:inventory_device_merge"))

    # Step 2: GET confirmation page lists both devices.
    confirm = admin_client.get(action_response["Location"])
    assert confirm.status_code == 200
    body = confirm.content.decode()
    assert "Desktop" in body
    assert "Alex" in body
    assert "<td>None</td>" not in body
    assert "02:00:5e:00:00:01" in body
    assert "02:00:5e:00:00:02" in body

    # Step 3: POST merges into Desktop and redirects to its detail page.
    post_response = admin_client.post(
        reverse("admin:inventory_device_merge"),
        {
            "device_ids": f"{iface_a.device.pk},{source_pk}",
            "target": str(iface_a.device.pk),
        },
    )
    assert post_response.status_code == 302
    assert post_response["Location"] == reverse("device_detail", args=[iface_a.device.pk])

    assert not Device.objects.filter(pk=source_pk).exists()
    iface_b.refresh_from_db()
    assert iface_b.device_id == iface_a.device.pk

    entries = list(LogEntry.objects.order_by("pk"))
    assert any(entry.action_flag == DELETION and entry.object_id == str(source_pk) for entry in entries)
    assert any(entry.action_flag == CHANGE and entry.object_id == str(iface_a.device.pk) for entry in entries)


def test_merge_view_redirects_with_fewer_than_two_devices(admin_client: Client, interface: Interface) -> None:
    response = admin_client.get(f"{reverse('admin:inventory_device_merge')}?ids={interface.device.pk}", follow=True)
    assert response.status_code == 200
    assert "Select at least two existing devices to merge." in response.content.decode()


def test_split_flow_end_to_end(admin_client: Client) -> None:
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0, vendor="VendorA")
    device = iface_a.device
    device.friendly_name = "Laptop"
    device.save()

    # Single-interface device does not show a split link.
    single_html = admin_client.get(reverse("admin:inventory_device_change", args=[device.pk])).content.decode()
    assert reverse("admin:inventory_device_split", args=[iface_a.pk]) not in single_html
    single_detail = admin_client.get(reverse("device_detail", args=[device.pk])).content.decode()
    assert reverse("admin:inventory_device_split", args=[iface_a.pk]) not in single_detail

    # Adding a second interface exposes split links on both device and interface pages.
    iface_b = make_interface("02:00:5e:00:00:02", device=device, first_seen=T0 + timedelta(hours=1), vendor="VendorB")
    split_url = reverse("admin:inventory_device_split", args=[iface_b.pk])
    multi_html = admin_client.get(reverse("admin:inventory_device_change", args=[device.pk])).content.decode()
    assert split_url in multi_html
    iface_html = admin_client.get(reverse("admin:inventory_interface_change", args=[iface_b.pk])).content.decode()
    assert split_url in iface_html
    assert split_url in admin_client.get(reverse("device_detail", args=[device.pk])).content.decode()

    # GET confirmation page.
    confirm = admin_client.get(split_url)
    assert confirm.status_code == 200
    assert "02:00:5e:00:00:02" in confirm.content.decode()
    assert "Laptop" in confirm.content.decode()

    # POST executes the split and redirects to the new device.
    post_response = admin_client.post(split_url)
    assert post_response.status_code == 302
    iface_b.refresh_from_db()
    new_device = iface_b.device
    assert new_device.pk != device.pk
    assert post_response["Location"] == reverse("device_detail", args=[new_device.pk])

    entries = list(LogEntry.objects.order_by("pk"))
    assert any(entry.action_flag == CHANGE and entry.object_id == str(device.pk) for entry in entries)
    assert any(entry.action_flag == ADDITION and entry.object_id == str(new_device.pk) for entry in entries)


def test_split_view_rejects_single_interface_device(admin_client: Client, interface: Interface) -> None:
    split_url = reverse("admin:inventory_device_split", args=[interface.pk])
    for method in (admin_client.get, admin_client.post):
        response = method(split_url)
        assert response.status_code == 302
        assert response["Location"] == reverse("device_detail", args=[interface.device.pk])
    assert Device.objects.count() == 1


def test_merge_suggestions_page_and_changelist_button(admin_client: Client) -> None:
    changelist_url = reverse("admin:inventory_device_changelist")
    suggestions_url = reverse("admin:inventory_device_merge_suggestions")

    # Without suggestions, changelist omits the button and suggestions page shows empty state.
    assert "Merge suggestions (" not in admin_client.get(changelist_url).content.decode()
    empty_page = admin_client.get(suggestions_url)
    assert empty_page.status_code == 200
    assert "No suggestions." in empty_page.content.decode()

    # Create two devices sharing an mDNS hostname.
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0)
    iface_b = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    for iface in (iface_a, iface_b):
        make_fact(iface, "ssh", "hassh", "example")
    assert "No suggestions." in admin_client.get(suggestions_url).content.decode()
    make_fact(iface_a, "netbios", "hostname", "tablet")
    make_fact(iface_b, "mdns", "hostname", "TABLET.LOCAL.")

    changelist_html = admin_client.get(changelist_url).content.decode()
    assert suggestions_url in changelist_html
    assert "Merge suggestions (1)" in changelist_html

    suggestions_html = admin_client.get(suggestions_url).content.decode()
    assert "<h2>tablet</h2>" in suggestions_html
    expected_merge_link = f"{reverse('admin:inventory_device_merge')}?ids={iface_a.device.pk},{iface_b.device.pk}"
    assert expected_merge_link in suggestions_html
    assert admin_client.get(expected_merge_link).status_code == 200
    assert "hostname from mdns" in suggestions_html
    assert "hostname from netbios" in suggestions_html
    assert "hassh from ssh (supporting only): example" in suggestions_html
    assert "hostname from mdns: TABLET.LOCAL." in suggestions_html
    [digest] = re.findall('name="dismiss" value="([a-f0-9]+)"', suggestions_html)
    dismissed_html = admin_client.post(suggestions_url, {"dismiss": digest}, follow=True).content.decode()
    assert "Dismissed tablet." in dismissed_html
    assert "No suggestions." in dismissed_html
    assert "Dismissed (1)" in dismissed_html
    assert f'name="restore" value="{digest}"' in dismissed_html
    assert "Merge suggestions (0)" in admin_client.get(changelist_url).content.decode()
    restored_html = admin_client.post(suggestions_url, {"restore": digest}, follow=True).content.decode()
    assert "Restored tablet." in restored_html
    assert f'name="dismiss" value="{digest}"' in restored_html
    assert not MergeDismissal.objects.exists()
    admin_client.post(suggestions_url, {"dismiss": digest})
    for iface in (iface_a, iface_b):
        make_fact(iface, "tuya", "device_id", "example-id")
    assert "device_id from tuya" in admin_client.get(suggestions_url).content.decode()
    make_fact(make_interface("02:00:5e:00:00:03", first_seen=T0), "mdns", "hostname", "tablet.local")
    assert "Merge suggestions (2)" in admin_client.get(changelist_url).content.decode()


def test_stale_and_invalid_dismissals_leave_current_suggestions_intact(admin_client: Client) -> None:
    url = reverse("admin:inventory_device_merge_suggestions")
    for mac in ("02:00:5e:00:00:01", "02:00:5e:00:00:02"):
        make_fact(make_interface(mac, first_seen=T0), "mdns", "hostname", "tablet.local")
    [digest] = re.findall('name="dismiss" value="([a-f0-9]+)"', admin_client.get(url).content.decode())

    make_fact(make_interface("02:00:5e:00:00:03", first_seen=T0), "mdns", "hostname", "tablet.local")
    for token in (digest, "invalid"):
        assert admin_client.post(url, {"dismiss": token}).status_code == 302
    assert not MergeDismissal.objects.exists()
    assert "<h2>tablet</h2>" in admin_client.get(url).content.decode()


def test_merge_and_split_permissions(client: Client) -> None:
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0)
    iface_b = make_interface("02:00:5e:00:00:02", device=iface_a.device, first_seen=T0)
    other = make_interface("02:00:5e:00:00:03", first_seen=T0)
    make_fact(iface_a, "mdns", "hostname", "shared.local")
    make_fact(other, "mdns", "hostname", "shared.local")

    merge_url = f"{reverse('admin:inventory_device_merge')}?ids={iface_a.device.pk},{other.device.pk}"
    split_url = reverse("admin:inventory_device_split", args=[iface_b.pk])
    suggestions_url = reverse("admin:inventory_device_merge_suggestions")

    # Anonymous user is redirected to login.
    for url in (merge_url, split_url, suggestions_url):
        response = client.get(url)
        assert response.status_code == 302
        assert "/login/" in response["Location"]

    # Staff user with only view_device permission gets 403 on merge/split but can view suggestions.
    viewer = User.objects.create_user(username="viewer", password="x", is_staff=True)
    device_ct = ContentType.objects.get_for_model(Device)
    viewer.user_permissions.add(Permission.objects.get(content_type=device_ct, codename="view_device"))
    client.force_login(viewer)

    assert client.get(merge_url).status_code == 403
    assert client.post(merge_url, {"device_ids": f"{iface_a.device.pk},{other.device.pk}"}).status_code == 403
    assert client.get(split_url).status_code == 403
    assert client.post(split_url).status_code == 403
    assert (
        client.post(
            reverse("admin:inventory_device_changelist"),
            {
                "action": "merge_devices_action",
                "_selected_action": [str(iface_a.device.pk), str(other.device.pk)],
            },
        ).status_code
        == 403
    )

    assert client.post(suggestions_url, {"dismiss": "fake"}).status_code == 403
    suggestions_resp = client.get(suggestions_url)
    assert suggestions_resp.status_code == 200
    assert "Review and merge" not in suggestions_resp.content.decode()
    assert "Merge suggestions (" not in client.get(reverse("admin:inventory_device_changelist")).content.decode()
    assert split_url not in client.get(reverse("device_detail", args=[iface_a.device.pk])).content.decode()


def test_merge_split_and_suggestions_escape_untrusted_text(admin_client: Client) -> None:
    xss = '<script>alert("xss")</script>'
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0)
    iface_a.device.friendly_name = xss
    iface_a.device.save()
    iface_b = make_interface("02:00:5e:00:00:02", device=iface_a.device, first_seen=T0)
    iface_c = make_interface("02:00:5e:00:00:03", first_seen=T0)
    make_fact(iface_a, "mdns", "hostname", f"{xss}.local")
    make_fact(iface_c, "mdns", "hostname", f"{xss}.local")

    for url in (
        f"{reverse('admin:inventory_device_merge')}?ids={iface_a.device.pk},{iface_c.device.pk}",
        reverse("admin:inventory_device_split", args=[iface_b.pk]),
        reverse("admin:inventory_device_merge_suggestions"),
    ):
        html = admin_client.get(url).content.decode()
        assert xss not in html
        assert "&lt;script&gt;" in html


def test_host_device_in_device_list_and_online_filter(admin_client: Client, settings: Settings) -> None:
    now = timezone.now()
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    host_iface = make_interface(host_mac, is_self=True, first_seen=T0, last_seen=T0)
    other_iface = make_interface("02:00:5e:00:00:02", first_seen=now, last_seen=now)

    # Fresh heartbeat: host appears as "This machine", is online, and matches online=yes.
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    changelist = reverse("admin:inventory_device_changelist")
    content = admin_client.get(changelist).content.decode()
    assert "This machine" in content
    assert "192.0.2.10" in content
    online_resp = admin_client.get(changelist, {"online": "yes"})
    assert {d.pk for d in online_resp.context["cl"].result_list} == {host_iface.device.pk, other_iface.device.pk}
    offline_resp = admin_client.get(changelist, {"online": "no"})
    assert list(offline_resp.context["cl"].result_list) == []

    # Friendly name keeps the "(this machine)" suffix.
    host_iface.device.friendly_name = "Home Server"
    host_iface.device.save(update_fields=["friendly_name"])
    assert "Home Server (this machine)" in admin_client.get(changelist).content.decode()

    # Stale heartbeat flips the host offline in OnlineFilter.
    beat.last_alive = now - timedelta(minutes=5)
    beat.save(update_fields=["last_alive"])
    online_resp = admin_client.get(changelist, {"online": "yes"})
    assert [d.pk for d in online_resp.context["cl"].result_list] == [other_iface.device.pk]
    offline_resp = admin_client.get(changelist, {"online": "no"})
    assert [d.pk for d in offline_resp.context["cl"].result_list] == [host_iface.device.pk]


def test_scan_run_admin_duration_and_sorting(admin_client: Client) -> None:
    now = timezone.now()
    fast = ScanRun.objects.create(
        source="neigh",
        started=now - timedelta(minutes=10),
        finished=now - timedelta(minutes=10) + timedelta(seconds=2),
        status=ScanRun.Status.OK,
    )
    slow = ScanRun.objects.create(
        source="arp-scan",
        started=now - timedelta(minutes=5),
        finished=now - timedelta(minutes=5) + timedelta(seconds=45),
        status=ScanRun.Status.OK,
    )
    running = ScanRun.objects.create(
        source="mdns", started=now - timedelta(seconds=15), finished=None, status=ScanRun.Status.RUNNING
    )
    legacy = ScanRun.objects.create(
        source="ssdp", started=now - timedelta(minutes=2), finished=None, status=ScanRun.Status.FAILED
    )

    changelist = reverse("admin:inventory_scanrun_changelist")
    content = admin_client.get(changelist).content.decode()
    assert ">2s<" in content
    assert "45s" in content
    assert "(running)" in content

    # Duration is the 4th column in list_display (0-indexed with no action checkbox on ReadOnlyAdmin).
    asc = admin_client.get(changelist, {"o": "3"})
    assert asc.status_code == 200
    asc_ids = [run.pk for run in asc.context["cl"].result_list]
    assert asc_ids.index(fast.pk) < asc_ids.index(running.pk) < asc_ids.index(slow.pk)

    desc = admin_client.get(changelist, {"o": "-3"})
    assert desc.status_code == 200
    desc_ids = [run.pk for run in desc.context["cl"].result_list]
    assert desc_ids.index(slow.pk) < desc_ids.index(running.pk) < desc_ids.index(fast.pk)

    detail = admin_client.get(reverse("admin:inventory_scanrun_change", args=[slow.pk])).content.decode()
    assert "45s" in detail
    legacy_detail = admin_client.get(reverse("admin:inventory_scanrun_change", args=[legacy.pk])).content.decode()
    assert "—" in legacy_detail


def test_schedule_and_request_admins_are_read_only(admin_client: Client) -> None:
    sched = SourceSchedule.objects.create(
        source="arp-scan", interval=timedelta(minutes=5), updated_at=T0, next_due=T0 + timedelta(minutes=5)
    )
    req = ScanRequest.objects.create(source="arp-scan", requested_by="admin", created=T0)
    for model_name, obj in (("sourceschedule", sched), ("scanrequest", req)):
        assert admin_client.get(reverse(f"admin:inventory_{model_name}_changelist")).status_code == 200
        assert admin_client.get(reverse(f"admin:inventory_{model_name}_change", args=[obj.pk])).status_code == 200
        assert admin_client.get(reverse(f"admin:inventory_{model_name}_add")).status_code == 403
        assert admin_client.post(reverse(f"admin:inventory_{model_name}_change", args=[obj.pk]), {}).status_code == 403
        assert admin_client.post(reverse(f"admin:inventory_{model_name}_delete", args=[obj.pk]), {}).status_code == 403


@pytest.mark.django_db
def test_activitywatch_target_admin(admin_client: Client) -> None:
    device = make_interface().device
    response = admin_client.post(
        reverse("admin:inventory_activitywatchtarget_add"),
        {
            "device": device.pk,
            "os_user": "alice",
            "port": "5601",
            "ssh_user": "netrecon-aw",
            "api_key": "secret-key",
            "enabled": "on",
        },
    )
    assert response.status_code == 302
    target = ActivityWatchTarget.objects.get()
    assert (target.os_user, target.port, target.api_key) == ("alice", 5601, "secret-key")
    page = admin_client.get(reverse("admin:inventory_activitywatchtarget_change", args=[target.pk])).content.decode()
    assert 'type="password"' in page
    assert "Last success at" in page
    listing = admin_client.get(reverse("admin:inventory_activitywatchtarget_changelist")).content.decode()
    assert "alice" in listing


def test_adb_target_admin(admin_client: Client) -> None:
    device = make_interface().device
    response = admin_client.post(
        reverse("admin:inventory_adbtarget_add"), {"device": device.pk, "transport": "tcp", "enabled": "on"}
    )
    assert response.status_code == 302
    target = AdbTarget.objects.get()
    assert (target.device, target.transport, target.serial) == (device, "tcp", "")
    page = admin_client.get(reverse("admin:inventory_adbtarget_change", args=[target.pk])).content.decode()
    assert "Consecutive failures" in page
    assert admin_client.get(reverse("admin:inventory_adbtarget_changelist")).status_code == 200


def test_activity_admin_shows_state_and_links(admin_client: Client) -> None:
    device = make_interface().device
    device.friendly_name = "tv"
    device.save()
    playing = make_activity(device, start=T0, end=T0 + timedelta(minutes=5), data={"player_state": "PLAYING"})
    paused = make_activity(
        device, start=T0 + timedelta(minutes=5), data={"player_state": "PAUSED", "title": "Some video"}
    )
    afk = make_activity(device, source=Activity.Source.AW, subject="alice/afk", data={"status": "afk"})
    window = make_activity(
        device, source=Activity.Source.AW, subject="alice/window", data={"app": "firefox", "title": "Example"}
    )
    url = reverse("admin:inventory_activity_changelist")
    listing = admin_client.get(url).content.decode()
    assert f'href="{device.get_absolute_url()}">tv</a>' in listing
    for activity in (playing, paused, afk, window):
        assert reverse("admin:inventory_activity_change", args=[activity.pk]) in listing
    assert "Paused" in listing
    assert "Some video" in listing
    assert "firefox: Example" in listing

    def ids(query: str) -> set[int]:
        response = admin_client.get(f"{url}?{query}")
        return {obj.pk for obj in response.context["cl"].result_list}

    assert ids("state=PLAYING") == {playing.pk}
    assert ids("state=PAUSED") == {paused.pk}
    assert ids("state=afk") == {afk.pk}


def test_activity_admin_links_youtube_videos(admin_client: Client) -> None:
    device = make_interface().device
    video = make_activity(device, data={"app_name": "SmartTube", "content_id": "aBc_-123XyZ", "title": "Bridges"})
    untitled = make_activity(device, data={"app_name": "YouTube", "content_id": "aBc_-123XyZ", "title": ""})
    other_app = make_activity(device, data={"app_name": "Example TV+", "content_id": "aBc_-123XyZ", "title": "Show"})
    bad_id = make_activity(device, data={"app_name": "YouTube", "content_id": "too-short", "title": "Short"})
    link = '<a href="https://www.youtube.com/watch?v=aBc_-123XyZ" target="_blank" rel="noopener noreferrer">'
    listing = admin_client.get(reverse("admin:inventory_activity_changelist")).content.decode()
    assert f"{link}Bridges</a>" in listing
    assert f"{link}https://www.youtube.com/watch?v=aBc_-123XyZ</a>" in listing
    assert listing.count(link) == 2

    def change_page(activity: Activity) -> str:
        return admin_client.get(reverse("admin:inventory_activity_change", args=[activity.pk])).content.decode()

    assert link in change_page(video)
    assert "YouTube video" in change_page(untitled)
    for activity in (other_app, bad_id):
        page = change_page(activity)
        assert "youtube.com" not in page
        assert "YouTube video" not in page


def test_owner_admin_crud_and_validation(admin_client: Client) -> None:
    add_url = reverse("admin:inventory_owner_add")
    changelist_url = reverse("admin:inventory_owner_changelist")

    # Create a person, a household, and a room with usual_people.
    assert (
        admin_client.post(add_url, {"name": "  Alice  ", "kind": Owner.Kind.PERSON, "notes": "Early riser"}).status_code
        == 302
    )
    assert (
        admin_client.post(add_url, {"name": "Household", "kind": Owner.Kind.HOUSEHOLD, "notes": ""}).status_code == 302
    )
    alice = Owner.objects.get(name="Alice")
    household = Owner.objects.get(name="Household")

    # usual_people choices on the add form only include person owners.
    add_page = admin_client.get(add_url)
    assert add_page.status_code == 200
    usual_qs = add_page.context["adminform"].form.fields["usual_people"].queryset
    assert list(usual_qs) == [alice]

    assert (
        admin_client.post(
            add_url,
            {
                "name": "Living Room",
                "kind": Owner.Kind.ROOM,
                "usual_people": [str(alice.pk)],
                "notes": "Shared TV",
            },
        ).status_code
        == 302
    )
    room = Owner.objects.get(name="Living Room")
    assert list(room.usual_people.all()) == [alice]

    # Setting usual_people on a non-room owner is rejected.
    bad_person = admin_client.post(
        add_url,
        {"name": "Bob", "kind": Owner.Kind.PERSON, "usual_people": [str(alice.pk)], "notes": ""},
    )
    assert bad_person.status_code == 200
    assert "Usual people can only be set on room owners." in bad_person.content.decode()
    assert not Owner.objects.filter(name="Bob").exists()

    bad_household = admin_client.post(
        reverse("admin:inventory_owner_change", args=[household.pk]),
        {"name": "Household", "kind": Owner.Kind.HOUSEHOLD, "usual_people": [str(alice.pk)], "notes": ""},
    )
    assert bad_household.status_code == 200
    assert "Usual people can only be set on room owners." in bad_household.content.decode()

    # Changing a person referenced by a room's usual_people to another kind is rejected.
    bad_kind_change = admin_client.post(
        reverse("admin:inventory_owner_change", args=[alice.pk]),
        {"name": "Alice", "kind": Owner.Kind.ROOM, "notes": ""},
    )
    assert bad_kind_change.status_code == 200
    assert "Remove this person from rooms" in bad_kind_change.content.decode()

    # Blank/whitespace name is rejected.
    blank_name = admin_client.post(add_url, {"name": "   ", "kind": Owner.Kind.PERSON, "notes": ""})
    assert blank_name.status_code == 200
    assert blank_name.context["adminform"].form.errors["name"]

    # Changelist renders device counts and usual people.
    Device.objects.create(owner=alice, first_seen=T0, last_seen=T0)
    listing = admin_client.get(changelist_url).content.decode()
    assert "Living Room" in listing
    assert "Alice" in listing
    assert "Household" in listing
    assert admin_client.get(changelist_url, {"kind__exact": Owner.Kind.ROOM}).status_code == 200
    assert admin_client.get(changelist_url, {"q": "Early riser"}).status_code == 200


def test_device_list_owner_choices_queried_once(admin_client: Client) -> None:
    make_owner("Alice")
    bob = make_owner("Bob")
    make_interface("02:00:5e:00:01:ff", device=Device.objects.create(first_seen=T0, last_seen=T0, owner=bob))
    url = reverse("admin:inventory_device_changelist")

    def owner_queries(device_count: int) -> int:
        for n in range(Device.objects.count(), device_count):
            make_interface(f"02:00:5e:00:01:{n:02x}")
        with CaptureQueriesContext(connection) as ctx:
            response = admin_client.get(url)
        assert response.status_code == 200
        assert response.content.count(b">Bob</option>") == device_count
        assert response.content.count(b" selected>Bob</option>") == 1
        return sum('FROM "inventory_owner"' in q["sql"] and "ORDER BY" in q["sql"] for q in ctx.captured_queries)

    # One for the list filter, one shared by every row's select.
    assert owner_queries(2) == owner_queries(5) == 2


def test_activity_admin_search_matches_detail(admin_client: Client) -> None:
    device = make_interface().device
    cast = make_activity(device, data={"title": "Gott erhalte, Gott beschütze"})
    window = make_activity(
        device, source=Activity.Source.AW, subject="alice/window", data={"app": "firefox", "title": "Example"}
    )
    make_activity(device, start=T0 + timedelta(minutes=5), data={"title": "Something else"})
    url = reverse("admin:inventory_activity_changelist")

    def ids(term: str) -> set[int]:
        response = admin_client.get(url, {"q": term})
        return {obj.pk for obj in response.context["cl"].result_list}

    assert ids("gott") == {cast.pk}
    assert ids("beschütze") == {cast.pk}
    assert ids("firefox") == {window.pk}
    assert ids("example") == {window.pk}


def test_activity_admin_attribution_display_and_filters(admin_client: Client) -> None:
    device = make_interface().device
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    living_room = make_owner("Living Room", kind=Owner.Kind.ROOM)

    unattributed = make_activity(device, start=T0)
    alice_human = make_activity(
        device,
        start=T0 + timedelta(minutes=1),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )
    household_rule = make_activity(
        device,
        start=T0 + timedelta(minutes=2),
        attributed_to=household,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=T0,
    )
    unknown_ai = make_activity(
        device,
        start=T0 + timedelta(minutes=3),
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0,
        attribution_note={"confidence": 0.4, "reason": "ambiguous"},
    )

    url = reverse("admin:inventory_activity_changelist")
    with CaptureQueriesContext(connection) as ctx:
        response = admin_client.get(url)
    assert response.status_code == 200
    html = response.content.decode()
    assert "Alice (Human)" in html
    assert "Household (Rule)" in html
    assert "Unknown (AI)" in html
    assert "—" in html
    # Room owners are excluded from the attributed_to filter choices.
    assert f"attributed_to__id__exact={alice.pk}" in html
    assert f"attributed_to__id__exact={household.pk}" in html
    assert f"attributed_to__id__exact={living_room.pk}" not in html
    # Owner is fetched via select_related, not N+1 per row.
    owner_selects = sum('FROM "inventory_owner"' in q["sql"] for q in ctx.captured_queries)
    assert owner_selects <= 1

    def ids(params: dict[str, str]) -> set[int]:
        resp = admin_client.get(url, params)
        assert resp.status_code == 200
        return {obj.pk for obj in resp.context["cl"].result_list}

    assert ids({"attribution": "attributed"}) == {alice_human.pk, household_rule.pk, unknown_ai.pk}
    assert ids({"attribution": "unattributed"}) == {unattributed.pk}
    assert ids({"attribution": "owner"}) == {alice_human.pk, household_rule.pk}
    assert ids({"attribution": "unknown"}) == {unknown_ai.pk}
    assert ids({"attributed_to__id__exact": str(alice.pk)}) == {alice_human.pk}
    assert ids({"attributed_by__exact": Activity.AttributedBy.HUMAN}) == {alice_human.pk}
    assert ids({"attributed_by__exact": Activity.AttributedBy.RULE}) == {household_rule.pk}
    assert ids({"attributed_by__exact": Activity.AttributedBy.AI}) == {unknown_ai.pk}
    assert ids({"q": "Alice"}) == {alice_human.pk}


def test_activity_admin_orders_by_attribution(admin_client: Client) -> None:
    device = make_interface().device
    zoe = make_owner("Zoe")
    alice = make_owner("Alice")

    def attributed(minutes: int, owner: Owner | None) -> Activity:
        return make_activity(
            device,
            start=T0 + timedelta(minutes=minutes),
            attributed_to=owner,
            attribution=Activity.Attribution.OWNER if owner else Activity.Attribution.UNKNOWN,
            attributed_by=Activity.AttributedBy.HUMAN,
            attributed_at=T0,
        )

    unknown = attributed(0, None)
    to_zoe = attributed(1, zoe)
    unattributed = make_activity(device, start=T0 + timedelta(minutes=2))
    to_alice = attributed(3, alice)
    column = ["action_checkbox", *ActivityAdmin.list_display].index("attribution_display")
    resp = admin_client.get(reverse("admin:inventory_activity_changelist"), {"o": str(column)})
    assert list(resp.context["cl"].result_list) == [unattributed, to_alice, to_zoe, unknown]


def test_activity_admin_bulk_attribution_action(admin_client: Client) -> None:
    device = make_interface().device
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    living_room = make_owner("Living Room", kind=Owner.Kind.ROOM)

    first = make_activity(device, start=T0, subject="YouTube")
    second = make_activity(
        device,
        start=T0 + timedelta(minutes=5),
        subject="Netflix",
        attributed_to=household,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0,
        attribution_note={"confidence": 0.7, "reason": "ai guess"},
    )
    untouched = make_activity(device, start=T0 + timedelta(minutes=10), subject="Spotify")

    changelist = reverse("admin:inventory_activity_changelist")

    # Step 1: Initial POST shows intermediate confirmation page without room owners.
    preview = admin_client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "_selected_action": [str(first.pk), str(second.pk)],
        },
    )
    assert preview.status_code == 200
    preview_html = preview.content.decode()
    assert "YouTube" in preview_html
    assert "Netflix" in preview_html
    assert "Alice (Person)" in preview_html
    assert "Household (Household)" in preview_html
    assert "Living Room" not in preview_html

    # Step 2: Apply attribution to Alice with a reason.
    apply_owner = admin_client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(first.pk), str(second.pk)],
            "target": str(alice.pk),
            "reason": "  Watched together  ",
        },
    )
    assert apply_owner.status_code == 302
    assert [str(m) for m in get_messages(apply_owner.wsgi_request)] == ["attributed 2 activities to Alice"]
    for row in (first, second):
        row.refresh_from_db()
        assert row.attribution == Activity.Attribution.OWNER
        assert row.attributed_to == alice
        assert row.attributed_by == Activity.AttributedBy.HUMAN
        assert row.attributed_at is not None
        assert row.attribution_note == {"reason": "Watched together"}
    untouched.refresh_from_db()
    assert untouched.attribution is None

    # Step 3: Overwrite with unknown and blank reason clears stale attribution_note.
    apply_unknown = admin_client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(second.pk)],
            "target": "unknown",
            "reason": "",
        },
    )
    assert apply_unknown.status_code == 302
    assert "marked 1 activity unknown" in [str(m) for m in get_messages(apply_unknown.wsgi_request)]
    second.refresh_from_db()
    assert second.attribution == Activity.Attribution.UNKNOWN
    assert second.attributed_to is None
    assert second.attributed_by == Activity.AttributedBy.HUMAN
    assert second.attributed_at is not None
    assert second.attribution_note is None

    # Step 4: Clear attribution resets all five columns to None.
    apply_clear = admin_client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(first.pk), str(second.pk)],
            "target": "clear",
            "reason": "ignored",
        },
    )
    assert apply_clear.status_code == 302
    for row in (first, second):
        row.refresh_from_db()
        assert (
            row.attributed_to,
            row.attribution,
            row.attributed_by,
            row.attributed_at,
            row.attribution_note,
        ) == (None, None, None, None, None)

    # Step 5: Submitting a room owner PK is rejected by form validation.
    bad_room = admin_client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(first.pk)],
            "target": str(living_room.pk),
            "reason": "",
        },
    )
    assert bad_room.status_code == 200
    first.refresh_from_db()
    assert first.attribution is None


def test_activity_admin_attribution_permissions(client: Client) -> None:
    device = make_interface().device
    alice = make_owner("Alice")
    activity = make_activity(device, start=T0)
    changelist = reverse("admin:inventory_activity_changelist")

    viewer = User.objects.create_user(username="activity_viewer", password="x", is_staff=True)
    activity_ct = ContentType.objects.get_for_model(Activity)
    viewer.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="view_activity"))
    client.force_login(viewer)

    listing = client.get(changelist)
    assert listing.status_code == 200
    assert "attribute_activities_action" not in listing.content.decode()

    denied = client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(activity.pk)],
            "target": str(alice.pk),
            "reason": "",
        },
    )
    assert denied.status_code == 200
    activity.refresh_from_db()
    assert activity.attribution is None

    # Granting change_activity enables the action while keeping Activity read-only.
    viewer.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="change_activity"))
    viewer = User.objects.get(pk=viewer.pk)
    client.force_login(viewer)
    assert "attribute_activities_action" in client.get(changelist).content.decode()
    allowed = client.post(
        changelist,
        {
            "action": "attribute_activities_action",
            "apply": "1",
            "_selected_action": [str(activity.pk)],
            "target": str(alice.pk),
            "reason": "",
        },
    )
    assert allowed.status_code == 302
    activity.refresh_from_db()
    assert activity.attributed_to == alice
    assert activity.attributed_by == Activity.AttributedBy.HUMAN


def test_owner_admin_blocks_room_kind_when_activities_attributed(admin_client: Client) -> None:
    device = make_interface().device
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    make_activity(
        device,
        start=T0,
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )
    response = admin_client.post(
        reverse("admin:inventory_owner_change", args=[alice.pk]),
        {"name": "Alice", "kind": Owner.Kind.ROOM, "notes": ""},
    )
    assert response.status_code == 200
    assert "Clear activities attributed to this owner before changing kind to room." in response.content.decode()
    alice.refresh_from_db()
    assert alice.kind == Owner.Kind.PERSON


def test_activity_export_link_form_and_download(admin_client: Client) -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON, notes="Likes nature docs")
    device = make_interface().device
    device.friendly_name = "Living Room TV"
    device.save()

    kept = make_activity(
        device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=T0 + timedelta(minutes=5),
        data={"player_state": "PLAYING", "title": "Birds"},
    )
    # Paused row should be skipped.
    make_activity(
        device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0 + timedelta(minutes=5),
        end=T0 + timedelta(minutes=10),
        data={"player_state": "PAUSED", "title": "Birds"},
    )
    # Attributed row should be excluded when filtering for unattributed.
    make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice/window",
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=15),
        data={"app": "firefox", "title": "News"},
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0 + timedelta(hours=1),
    )

    changelist_url = reverse("admin:inventory_activity_changelist")
    export_url = reverse("admin:inventory_activity_export")

    # Activity changelist links to the JSONL export page.
    changelist_html = admin_client.get(changelist_url).content.decode()
    assert f'href="{export_url}"' in changelist_html
    assert "Download JSONL" in changelist_html

    # Initial GET renders the form with default 7-day range and unattributed selected.
    form_resp = admin_client.get(export_url)
    assert form_resp.status_code == 200
    start_default, end_default = default_date_range()
    form_html = form_resp.content.decode()
    assert 'value="unattributed" selected' in form_html
    assert f'value="{start_default.isoformat()}"' in form_html
    assert f'value="{end_default.isoformat()}"' in form_html

    # Invalid date range re-renders the form with errors instead of downloading.
    invalid_resp = admin_client.get(
        export_url,
        {
            "download": "1",
            "attribution": "both",
            "start_date": "2026-01-10",
            "end_date": "2026-01-01",
            "source": "",
        },
    )
    assert invalid_resp.status_code == 200
    assert not invalid_resp.streaming
    assert "from date after to date" in invalid_resp.content.decode()

    # Valid download streams JSONL with expected headers and filtered content.
    download_resp = admin_client.get(
        export_url,
        {
            "download": "1",
            "attribution": "unattributed",
            "start_date": "2026-01-01",
            "end_date": "2026-01-01",
            "source": "cast",
        },
    )
    assert download_resp.status_code == 200
    assert download_resp.streaming
    assert download_resp["Content-Type"] == "application/x-ndjson; charset=utf-8"
    assert download_resp["Content-Disposition"] == 'attachment; filename="activities-2026-01-01-to-2026-01-01.jsonl"'
    assert "no-store" in download_resp["Cache-Control"]

    body = download_resp.getvalue().decode("utf-8")
    records = [json.loads(line) for line in body.splitlines()]
    assert len(records) == 2
    assert records[0]["type"] == "header"
    assert records[0]["people"] == [{"id": alice.pk, "name": "Alice", "notes": "Likes nature docs"}]
    assert records[1]["type"] == "activity"
    assert records[1]["id"] == kept.pk
    assert records[1]["detail"] == "Birds"


def test_activity_export_permissions(client: Client) -> None:
    export_url = reverse("admin:inventory_activity_export")

    # Anonymous user redirects to login.
    anon_resp = client.get(export_url)
    assert anon_resp.status_code == 302
    assert "/login/" in anon_resp["Location"]

    # Staff user without view_activity gets 403.
    staff = User.objects.create_user(username="no_perm_staff", password="x", is_staff=True)
    client.force_login(staff)
    assert client.get(export_url).status_code == 403
    assert client.get(export_url, {"download": "1", "attribution": "both"}).status_code == 403

    # Staff user with read-only view_activity can view the form and download.
    activity_ct = ContentType.objects.get_for_model(Activity)
    staff.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="view_activity"))
    staff = User.objects.get(pk=staff.pk)
    client.force_login(staff)

    assert client.get(export_url).status_code == 200
    download = client.get(export_url, {"download": "1", "attribution": "both"})
    assert download.status_code == 200
    assert download.streaming
    lines = download.getvalue().decode("utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["type"] == "header"


def test_activity_upload_preview_apply_and_replay(admin_client: Client) -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    device = make_interface().device
    device.friendly_name = "Living Room TV"
    device.save()

    to_update = make_activity(device, start=T0, end=T0 + timedelta(minutes=5), subject="YouTube")
    unchanged = make_activity(
        device,
        start=T0 + timedelta(minutes=5),
        end=T0 + timedelta(minutes=10),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0,
    )
    human_row = make_activity(
        device,
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=15),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )

    changelist_url = reverse("admin:inventory_activity_changelist")
    upload_url = reverse("admin:inventory_activity_upload")

    changelist_html = admin_client.get(changelist_url).content.decode()
    assert f'href="{upload_url}"' in changelist_html
    assert "Upload JSONL" in changelist_html

    get_resp = admin_client.get(upload_url)
    assert get_resp.status_code == 200
    assert "Upload attribution (JSONL)" in get_resp.content.decode()

    jsonl = "\n".join(
        [
            json.dumps({"type": "header", "version": 1}),
            json.dumps({"id": to_update.pk, "owner": bob.name, "note": "AI guess"}),
            json.dumps({"id": unchanged.pk, "owner": alice.name, "by": "ai"}),
            json.dumps({"id": human_row.pk, "owner": bob.name, "by": "ai"}),
        ]
    ).encode("utf-8")
    upload_file = SimpleUploadedFile("attribution.jsonl", jsonl, content_type="application/x-ndjson")

    preview_resp = admin_client.post(upload_url, {"file": upload_file})
    assert preview_resp.status_code == 200
    preview_html = preview_resp.content.decode()
    assert "Preview" in preview_html
    assert "Apply attribution" in preview_html
    assert "Bob (AI)" in preview_html
    # DB must not have changed during preview.
    to_update.refresh_from_db()
    assert to_update.attribution is None

    token_match = re.search(r'name="token" value="([^"]+)"', preview_html)
    assert token_match is not None
    token = token_match.group(1)

    apply_resp = admin_client.post(upload_url, {"apply": "1", "token": token})
    assert apply_resp.status_code == 302
    assert apply_resp["Location"] == changelist_url
    assert [str(m) for m in get_messages(apply_resp.wsgi_request)] == ["updated 1, unchanged 1, skipped 1 human"]

    to_update.refresh_from_db()
    assert to_update.attributed_to == bob
    assert to_update.attributed_by == Activity.AttributedBy.AI
    assert to_update.attribution_note == {"reason": "AI guess"}
    human_row.refresh_from_db()
    assert human_row.attributed_to == alice
    assert human_row.attributed_by == Activity.AttributedBy.HUMAN

    # Replaying the same apply token is rejected without mutating anything.
    replay_resp = admin_client.post(upload_url, {"apply": "1", "token": token})
    assert replay_resp.status_code == 302
    assert replay_resp["Location"] == upload_url
    assert "expired" in " ".join(str(m) for m in get_messages(replay_resp.wsgi_request)).lower()


def test_activity_upload_validation_and_errors(admin_client: Client) -> None:
    upload_url = reverse("admin:inventory_activity_upload")
    device = make_interface().device
    activity = make_activity(device, start=T0, end=T0 + timedelta(minutes=5))

    # Invalid UTF-8 rejected at form level.
    bad_utf8 = SimpleUploadedFile("bad.jsonl", b"\xff\xfe", content_type="application/octet-stream")
    resp = admin_client.post(upload_url, {"file": bad_utf8})
    assert resp.status_code == 200
    assert "not valid UTF-8" in resp.content.decode()

    # Oversized file rejected at form level.
    too_big = SimpleUploadedFile("big.jsonl", b"a" * (MAX_UPLOAD_BYTES + 1), content_type="application/x-ndjson")
    big_resp = admin_client.post(upload_url, {"file": too_big})
    assert big_resp.status_code == 200
    assert "too large" in big_resp.content.decode()

    # JSONL with errors renders error table and omits Apply button.
    bad_jsonl = SimpleUploadedFile(
        "errors.jsonl",
        (json.dumps({"id": activity.pk, "owner": "Missing"}) + "\n").encode("utf-8"),
        content_type="application/x-ndjson",
    )
    err_resp = admin_client.post(upload_url, {"file": bad_jsonl})
    assert err_resp.status_code == 200
    err_html = err_resp.content.decode()
    assert "unknown owner" in err_html
    assert "Apply attribution" not in err_html
    activity.refresh_from_db()
    assert activity.attribution is None


def test_activity_upload_permissions(client: Client) -> None:
    upload_url = reverse("admin:inventory_activity_upload")
    changelist_url = reverse("admin:inventory_activity_changelist")

    # Anonymous redirects to login.
    anon = client.get(upload_url)
    assert anon.status_code == 302
    assert "/login/" in anon["Location"]

    # Staff with view_activity only gets 403 and does not see Upload JSONL link.
    staff = User.objects.create_user(username="upload_viewer", password="x", is_staff=True)
    activity_ct = ContentType.objects.get_for_model(Activity)
    staff.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="view_activity"))
    client.force_login(staff)

    changelist_html = client.get(changelist_url).content.decode()
    assert "Upload JSONL" not in changelist_html
    assert client.get(upload_url).status_code == 403
    assert client.post(upload_url, {"apply": "1", "token": "x"}).status_code == 403

    # Granting change_activity enables upload access and shows the changelist button.
    staff.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="change_activity"))
    staff = User.objects.get(pk=staff.pk)
    client.force_login(staff)

    assert "Upload JSONL" in client.get(changelist_url).content.decode()
    assert client.get(upload_url).status_code == 200


def test_activitywatch_target_admin_owner_and_backfill(admin_client: Client) -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    room = make_owner("Living Room", kind=Owner.Kind.ROOM)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    device = make_interface().device
    t1 = T0 + timedelta(minutes=10)

    closed_aw = make_activity(
        device, source=Activity.Source.AW, subject="alice/aw-watcher-window_desk", start=T0, end=t1, source_key="1"
    )
    other_aw = make_activity(
        device, source=Activity.Source.AW, subject="bob/aw-watcher-window_desk", start=T0, end=t1, source_key="2"
    )
    human_aw = make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice/aw-watcher-window_desk",
        start=t1,
        end=t1 + timedelta(minutes=5),
        source_key="3",
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=t1,
    )

    add_url = reverse("admin:inventory_activitywatchtarget_add")
    add_html = admin_client.get(add_url).content.decode()
    assert alice.name in add_html
    assert room.name not in add_html
    assert household.name not in add_html

    resp = admin_client.post(
        add_url,
        {
            "device": str(device.pk),
            "os_user": "alice",
            "owner": str(alice.pk),
            "port": "5601",
            "ssh_user": "netrecon-aw",
            "api_key": "secret-key",
            "enabled": "on",
        },
    )
    assert resp.status_code == 302
    target = ActivityWatchTarget.objects.get(device=device, os_user="alice")
    assert target.owner == alice

    closed_aw.refresh_from_db()
    other_aw.refresh_from_db()
    human_aw.refresh_from_db()
    assert (closed_aw.attributed_to, closed_aw.attributed_by) == (alice, Activity.AttributedBy.RULE)
    assert other_aw.attribution is None
    assert (human_aw.attributed_to, human_aw.attributed_by) == (bob, Activity.AttributedBy.HUMAN)

    changelist_html = admin_client.get(reverse("admin:inventory_activitywatchtarget_changelist")).content.decode()
    assert alice.name in changelist_html

    # OwnerAdminForm blocks changing a person's kind while referenced by an ActivityWatchTarget.
    kind_resp = admin_client.post(
        reverse("admin:inventory_owner_change", args=[alice.pk]),
        {"name": "Alice", "kind": Owner.Kind.HOUSEHOLD, "notes": ""},
    )
    assert kind_resp.status_code == 200
    assert "Clear this person from ActivityWatch targets before changing kind." in kind_resp.content.decode()
    alice.refresh_from_db()
    assert alice.kind == Owner.Kind.PERSON


def test_device_admin_save_backfills_owner_rules(admin_client: Client) -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    device = make_interface().device
    t1 = T0 + timedelta(minutes=10)

    closed_cast = make_activity(device, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
    open_cast = make_activity(device, source=Activity.Source.CAST, subject="Netflix", start=t1, end=None)
    ai_cast = make_activity(
        device,
        source=Activity.Source.CAST,
        subject="Spotify",
        start=T0 + timedelta(minutes=2),
        end=t1,
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=t1,
    )

    def post_owner(owner: Owner) -> int:
        resp = admin_client.post(
            reverse("admin:inventory_device_change", args=[device.pk]),
            {
                "friendly_name": "Alice TV",
                "owner": str(owner.pk),
                "category": "TV",
                "notes": "",
                "interfaces-TOTAL_FORMS": "1",
                "interfaces-INITIAL_FORMS": "1",
                "interfaces-MIN_NUM_FORMS": "0",
                "interfaces-MAX_NUM_FORMS": "1000",
                "interfaces-0-id": str(device.interfaces.get().pk),
                "interfaces-0-device": str(device.pk),
            },
        )
        return resp.status_code

    assert post_owner(alice) == 302

    closed_cast.refresh_from_db()
    open_cast.refresh_from_db()
    ai_cast.refresh_from_db()
    assert (closed_cast.attributed_to, closed_cast.attributed_by) == (alice, Activity.AttributedBy.RULE)
    assert open_cast.attribution is None
    assert (ai_cast.attributed_to, ai_cast.attributed_by) == (bob, Activity.AttributedBy.AI)

    # A room owner matches no rule, so the rule attribution is cleared.
    assert post_owner(make_owner("Lounge", kind=Owner.Kind.ROOM)) == 302
    closed_cast.refresh_from_db()
    ai_cast.refresh_from_db()
    assert closed_cast.attribution is None
    assert (ai_cast.attributed_to, ai_cast.attributed_by) == (bob, Activity.AttributedBy.AI)


def test_activity_admin_apply_rules_view_and_permissions(client: Client) -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    device = make_interface().device
    device.owner = alice
    device.save(update_fields=["owner"])
    activity = make_activity(device, start=T0, end=T0 + timedelta(minutes=5))

    changelist_url = reverse("admin:inventory_activity_changelist")
    apply_url = reverse("admin:inventory_activity_apply_rules")

    # Anonymous user redirects to login.
    anon = client.post(apply_url)
    assert anon.status_code == 302
    assert "/login/" in anon["Location"]

    # Staff user with only view_activity gets 403 and does not see the button.
    staff = User.objects.create_user(username="rules_viewer", password="x", is_staff=True)
    activity_ct = ContentType.objects.get_for_model(Activity)
    staff.user_permissions.add(Permission.objects.get(content_type=activity_ct, codename="view_activity"))
    client.force_login(staff)
    assert "Apply owner rules" not in client.get(changelist_url).content.decode()
    assert client.post(apply_url).status_code == 403
    assert client.get(apply_url).status_code == 403

    # Superuser sees the button, GET is rejected with 405, POST applies rules and flashes summary.
    client.force_login(User.objects.create_superuser(username="rules_admin", password="x"))
    changelist_html = client.get(changelist_url).content.decode()
    assert apply_url in changelist_html
    assert "Apply owner rules" in changelist_html
    assert client.get(apply_url).status_code == 405

    post_resp = client.post(apply_url)
    assert post_resp.status_code == 302
    assert post_resp["Location"] == changelist_url
    assert [str(m) for m in get_messages(post_resp.wsgi_request)] == [
        "attributed 1 activity by rule (from device owner)"
    ]
    activity.refresh_from_db()
    assert (activity.attributed_to, activity.attributed_by) == (alice, Activity.AttributedBy.RULE)
