from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from pytest_django import DjangoAssertNumQueries
from pytest_django.fixtures import Settings

from netrecon.collector import health
from netrecon.inventory.models import CollectorHeartbeat, Device, Event
from netrecon.inventory.views import (
    DeviceRow,
    format_utc_iso,
    group_devices,
)
from tests.inventory.factories import T0, make_fact, make_interface, make_sighting

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin_client(client: Client) -> Client:
    client.force_login(User.objects.create_superuser(username="admin", password="x"))
    return client


def _make_row(
    device_id: int,
    *,
    name: str = "",
    owner: str = "",
    category: str = "",
    last_seen_offset: timedelta = timedelta(0),
) -> DeviceRow:
    seen = T0 + last_seen_offset
    return DeviceRow(
        device_id=device_id,
        name=name,
        is_unnamed=not name,
        owner=owner,
        category=category,
        macs=(f"02:00:5e:00:00:{device_id:02x}",),
        vendors=(),
        has_randomised_mac=True,
        addresses=("192.0.2.10",),
        hints=(),
        last_seen=seen,
        last_seen_iso=format_utc_iso(seen),
    )


def test_group_devices_by_owner_puts_unnamed_first_and_unassigned_last() -> None:
    rows = [
        _make_row(1, name="Zebra", owner="bob"),
        _make_row(2, name="Alpha", owner="Alice "),
        _make_row(3, name="Beta", owner="Alice"),
        _make_row(4, name="Router", owner=""),
        _make_row(5, name="", owner="Alice", last_seen_offset=timedelta(minutes=-2)),
        _make_row(6, name="", owner="", last_seen_offset=timedelta(minutes=-1)),
    ]
    groups = group_devices(rows, "owner")
    assert [(g.heading, g.is_unnamed, [d.device_id for d in g.devices]) for g in groups] == [
        ("Unnamed", True, [6, 5]),
        ("Alice", False, [2, 3]),
        ("bob", False, [1]),
        ("Unassigned", False, [4]),
    ]


def test_group_devices_by_category_and_omits_empty_groups() -> None:
    rows = [
        _make_row(1, name="Phone", category="phone"),
        _make_row(2, name="Switch", category="Infrastructure"),
        _make_row(3, name="Mystery", category=""),
    ]
    groups = group_devices(rows, "category")
    assert [(g.heading, [d.device_id for d in g.devices]) for g in groups] == [
        ("Infrastructure", [2]),
        ("phone", [1]),
        ("Uncategorised", [3]),
    ]


def test_now_page_requires_login(client: Client) -> None:
    response = client.get("/admin/now/")
    assert response.status_code == 302
    assert response["Location"] == "/admin/login/?next=/admin/now/"


def test_now_link_in_admin_top_bar(admin_client: Client) -> None:
    assert 'href="/admin/now/"' in admin_client.get("/admin/").content.decode()
    assert 'href="/admin/now/"' in admin_client.get("/admin/now/").content.decode()


def test_now_page_empty_state_and_chrome(admin_client: Client) -> None:
    response = admin_client.get("/admin/now/")
    assert response.status_code == 200
    content = response.content.decode()
    assert '<meta http-equiv="refresh" content="60">' in content
    assert "core/local_times.js" in content
    assert "data-lt-local-only" in content
    assert "data-lt-time-zone" in content
    assert "0 devices online" in content
    assert "No devices online" in content
    assert "Collector: not started yet." in content
    assert "unacknowledged event" not in content


def test_now_page_filters_online_ignored_and_old_sightings(admin_client: Client) -> None:
    now = timezone.now()
    online_iface = make_interface("02:00:5e:00:00:01", first_seen=now - timedelta(days=1), last_seen=now, vendor="")
    make_sighting(online_iface, "2001:db8::99", first_seen=now - timedelta(days=1))
    make_sighting(online_iface, "2001:db8::10", first_seen=now - timedelta(minutes=2), duration=timedelta(minutes=2))
    make_sighting(online_iface, "192.0.2.10", first_seen=now - timedelta(minutes=2), duration=timedelta(minutes=2))
    make_fact(online_iface, "mdns", "hostname", "lamp.local", first_seen=now)
    make_fact(online_iface, "mdns", "model", "Bulb-1", first_seen=now)

    # Offline device should not appear.
    offline_iface = make_interface("02:00:5e:00:00:02", first_seen=now - timedelta(hours=2), vendor="OfflineVendor")
    Device.objects.filter(pk=offline_iface.device.pk).update(friendly_name="Old Laptop")

    # Ignored online device should be hidden from the table and counted.
    ignored_iface = make_interface("02:00:5e:00:00:03", first_seen=now, last_seen=now)
    Device.objects.filter(pk=ignored_iface.device.pk).update(friendly_name="Hidden Box", ignored=True)

    content = admin_client.get("/admin/now/").content.decode()
    assert "1 device online" in content
    assert "1 ignored online" in content
    assert "02:00:5e:00:00:01" in content
    assert "Randomised MAC" in content
    assert "lamp.local" in content
    assert "Bulb-1" in content
    # IPv4 sorts before IPv6; old sighting excluded.
    assert content.index("192.0.2.10") < content.index("2001:db8::10")
    assert "2001:db8::99" not in content
    assert "Old Laptop" not in content
    assert "Hidden Box" not in content


def test_now_page_grouping_modes_and_fallback(admin_client: Client) -> None:
    now = timezone.now()
    unnamed = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=unnamed.device.pk).update(owner="Bob", category="phone")

    named_a = make_interface("02:00:5e:00:00:02", first_seen=now, last_seen=now)
    Device.objects.filter(pk=named_a.device.pk).update(friendly_name="Laptop", owner="Alice", category="computer")

    named_b = make_interface("02:00:5e:00:00:03", first_seen=now, last_seen=now)
    Device.objects.filter(pk=named_b.device.pk).update(friendly_name="Hub", owner="", category="")

    # Default: group by owner.
    owner_content = admin_client.get("/admin/now/").content.decode()
    assert owner_content.index("Unnamed (1)") < owner_content.index("Alice (1)") < owner_content.index("Unassigned (1)")

    # Group by category.
    cat_content = admin_client.get("/admin/now/", {"group": "category"}).content.decode()
    assert cat_content.index("Unnamed (1)") < cat_content.index("computer (1)") < cat_content.index("Uncategorised (1)")

    # Invalid group falls back to owner.
    fallback_response = admin_client.get("/admin/now/", {"group": "bogus"})
    assert fallback_response.status_code == 200
    assert fallback_response.context["group_by"] == "owner"


def test_now_page_events_and_heartbeat_banners(admin_client: Client) -> None:
    now = timezone.now()
    # Acknowledged events alone should not trigger the banner.
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=now, acknowledged=True)
    CollectorHeartbeat.objects.create(pk=1, last_alive=now - timedelta(seconds=15))

    content = admin_client.get("/admin/now/").content.decode()
    assert "unacknowledged event" not in content
    assert "now-banner-ok" in content
    assert "Collector: last heartbeat 15s ago." in content

    # Add unacknowledged events and make heartbeat stale.
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=now, acknowledged=False)
    Event.objects.create(kind=Event.Kind.IPV6_ONLY, created=now, acknowledged=False)
    CollectorHeartbeat.objects.filter(pk=1).update(last_alive=now - health.HEARTBEAT_MAX_AGE - timedelta(minutes=2))

    content = admin_client.get("/admin/now/").content.decode()
    assert "2 unacknowledged events" in content
    assert "New interface: 1, IPv6-only interface: 1" in content
    events_url = reverse("events")
    assert f'href="{events_url}"' in content
    assert "now-banner-failed" in content
    assert "Collector: last heartbeat 4 min ago." in content


def test_now_page_refreshes_as_often_as_the_neighbour_table(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_NEIGH_INTERVAL = timedelta(seconds=30)
    assert '<meta http-equiv="refresh" content="30">' in admin_client.get("/admin/now/").content.decode()


def test_now_page_fallback_times_are_utc(admin_client: Client, settings: Settings) -> None:
    settings.TIME_ZONE = "Australia/Sydney"
    seen = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    make_interface("02:00:5e:00:00:01", first_seen=seen, last_seen=seen)
    with patch("django.utils.timezone.now", return_value=seen + timedelta(minutes=1)):
        content = admin_client.get("/admin/now/").content.decode()
    assert ">2026-01-01 12:00 UTC</time>" in content
    assert ">2026-01-01 12:01 UTC</time>" in content


def test_now_page_escapes_untrusted_text(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=iface.device.pk).update(friendly_name="<script>bad</script>", owner="<b>Owner</b>")
    make_fact(iface, "mdns", "hostname", "<img src=x>.local", first_seen=now)

    content = admin_client.get("/admin/now/").content.decode()
    assert "<script>bad</script>" not in content
    assert "&lt;script&gt;bad&lt;/script&gt;" in content
    assert "&lt;b&gt;Owner&lt;/b&gt;" in content
    assert "&lt;img src=x&gt;.local" in content


def test_now_page_bounded_queries(admin_client: Client, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    for i in range(1, 11):
        iface = make_interface(f"02:00:5e:00:00:{i:02x}", first_seen=now, last_seen=now, vendor=f"Vendor {i}")
        Device.objects.filter(pk=iface.device.pk).update(friendly_name=f"Device {i}", owner=f"Owner {i % 3}")
        make_sighting(iface, f"192.0.2.{i}", first_seen=now)
        make_sighting(iface, f"2001:db8::{i}", first_seen=now)
        make_fact(iface, "mdns", "hostname", f"host-{i}.local", first_seen=now)

    # Constant query count: session/user + devices + 3 prefetches + ignored count + events + heartbeat.
    with django_assert_num_queries(9):
        response = admin_client.get("/admin/now/")
    assert response.status_code == 200


def test_events_page_requires_login(client: Client) -> None:
    response = client.get("/admin/events/")
    assert response.status_code == 302
    assert response["Location"] == "/admin/login/?next=/admin/events/"


def test_events_link_in_admin_top_bar(admin_client: Client) -> None:
    assert 'href="/admin/events/"' in admin_client.get("/admin/").content.decode()
    assert 'href="/admin/events/"' in admin_client.get("/admin/events/").content.decode()


def test_events_page_filtering_and_fallback(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=iface.device.pk).update(friendly_name="Laptop")
    Event.objects.create(
        kind=Event.Kind.NEW_INTERFACE,
        interface=iface,
        device=iface.device,
        detail="New iface detail",
        created=now - timedelta(minutes=2),
        acknowledged=False,
    )
    Event.objects.create(
        kind=Event.Kind.PREFIX_MISMATCH,
        detail="Prefix mismatch detail",
        created=now - timedelta(minutes=1),
        acknowledged=False,
    )
    Event.objects.create(
        kind=Event.Kind.COLLECTOR_ERROR,
        detail="Already acked detail",
        created=now,
        acknowledged=True,
    )

    # Default: unacknowledged only.
    content = admin_client.get("/admin/events/").content.decode()
    assert "New iface detail" in content
    assert "Prefix mismatch detail" in content
    assert "Already acked detail" not in content
    assert "Acknowledge all (2)" in content
    assert "Laptop" in content
    assert "02:00:5e:00:00:01" in content

    # Acknowledged filter.
    acked = admin_client.get("/admin/events/", {"status": "acknowledged"}).content.decode()
    assert "Already acked detail" in acked
    assert "New iface detail" not in acked

    # All filter.
    all_events = admin_client.get("/admin/events/", {"status": "all"}).content.decode()
    assert "New iface detail" in all_events
    assert "Prefix mismatch detail" in all_events
    assert "Already acked detail" in all_events

    # Kind filter.
    by_kind = admin_client.get("/admin/events/", {"kind": "prefix_mismatch"}).content.decode()
    assert "Prefix mismatch detail" in by_kind
    assert "New iface detail" not in by_kind
    assert "Acknowledge all (1)" in by_kind

    # Invalid params fall back to defaults.
    fallback = admin_client.get("/admin/events/", {"status": "bogus", "kind": "nope"})
    assert fallback.status_code == 200
    assert fallback.context["status_filter"] == "unacknowledged"
    assert fallback.context["kind_filter"] == ""


def test_acknowledge_one_event(admin_client: Client) -> None:
    now = timezone.now()
    first = Event.objects.create(kind=Event.Kind.NEW_INTERFACE, detail="first", created=now)
    second = Event.objects.create(kind=Event.Kind.IPV6_ONLY, detail="second", created=now)

    url = reverse("event_acknowledge", args=[first.pk])
    assert admin_client.get(url).status_code == 405

    response = admin_client.post(url, {"status": "all"})
    assert response.status_code == 302
    assert response["Location"] == "/admin/events/?status=all"

    first.refresh_from_db()
    second.refresh_from_db()
    assert first.acknowledged
    assert not second.acknowledged

    missing_url = reverse("event_acknowledge", args=[999999])
    assert admin_client.post(missing_url).status_code == 404


def test_acknowledge_all_events_and_kind_scope(admin_client: Client) -> None:
    now = timezone.now()
    e1 = Event.objects.create(kind=Event.Kind.NEW_INTERFACE, detail="one", created=now)
    e2 = Event.objects.create(kind=Event.Kind.NEW_INTERFACE, detail="two", created=now)
    e3 = Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, detail="three", created=now)

    url = reverse("events_acknowledge_all")
    assert admin_client.get(url).status_code == 405

    # Scoped to kind=new_interface.
    response = admin_client.post(url, {"status": "unacknowledged", "kind": "new_interface"})
    assert response.status_code == 302
    assert response["Location"] == "/admin/events/?kind=new_interface"
    e1.refresh_from_db()
    e2.refresh_from_db()
    e3.refresh_from_db()
    assert e1.acknowledged and e2.acknowledged
    assert not e3.acknowledged

    # Acknowledge remaining unfiltered.
    response = admin_client.post(url, {"status": "unacknowledged", "kind": ""})
    assert response.status_code == 302
    assert response["Location"] == "/admin/events/"
    e3.refresh_from_db()
    assert e3.acknowledged


def test_events_page_escapes_untrusted_text(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=iface.device.pk).update(friendly_name="<script>dev</script>")
    Event.objects.create(
        kind=Event.Kind.NEW_INTERFACE,
        interface=iface,
        device=iface.device,
        detail="<img src=x onerror=alert(1)>",
        created=now,
    )

    content = admin_client.get("/admin/events/").content.decode()
    assert "<script>dev</script>" not in content
    assert "&lt;script&gt;dev&lt;/script&gt;" in content
    assert "<img src=x onerror=alert(1)>" not in content
    assert "&lt;img src=x onerror=alert(1)&gt;" in content


def test_events_page_bounded_queries(admin_client: Client, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    now = timezone.now()
    for i in range(1, 11):
        iface = make_interface(f"02:00:5e:00:00:{i:02x}", first_seen=now, last_seen=now)
        Device.objects.filter(pk=iface.device.pk).update(friendly_name=f"Device {i}")
        Event.objects.create(
            kind=Event.Kind.NEW_INTERFACE,
            interface=iface,
            device=iface.device,
            detail=f"Event {i}",
            created=now - timedelta(minutes=i),
        )

    # Constant query count: session/user + paginator count + events with select_related.
    with django_assert_num_queries(4):
        response = admin_client.get("/admin/events/")
    assert response.status_code == 200
