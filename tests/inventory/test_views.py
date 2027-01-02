import ipaddress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from django.contrib.auth.models import User
from django.contrib.staticfiles import finders
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from pytest_django import DjangoAssertNumQueries
from pytest_django.fixtures import Settings

from netrecon.inventory import views as inventory_views
from netrecon.inventory.models import (
    HEARTBEAT_MAX_AGE,
    Activity,
    AdbTarget,
    CastStatus,
    CollectorHeartbeat,
    Device,
    Event,
    ScanRequest,
    ScanRun,
)
from netrecon.inventory.views import (
    MIN_BAR_WIDTH_PCT,
    DeviceRow,
    TimelineSegment,
    build_address_timeline,
    format_utc_iso,
    group_devices,
    group_facts_by_source,
)
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_owner, make_sighting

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


def test_now_page_htmx_requires_login_redirects_full_window(client: Client) -> None:
    response = client.get("/admin/now/", {"group": "category"}, headers={"HX-Request": "true"})
    assert response.status_code == 204
    assert response["HX-Redirect"] == "/admin/login/?next=/admin/now/%3Fgroup%3Dcategory"


def test_now_link_in_admin_top_bar(admin_client: Client) -> None:
    assert 'href="/admin/now/"' in admin_client.get("/admin/").content.decode()
    assert 'href="/admin/now/"' in admin_client.get("/admin/now/").content.decode()


def test_now_page_empty_state_and_chrome(admin_client: Client) -> None:
    response = admin_client.get("/admin/now/")
    assert response.status_code == 200
    assert "HX-Request" in response["Vary"]
    content = response.content.decode()
    assert '<meta http-equiv="refresh"' not in content
    assert "core/vendor/htmx.min.js" in content
    assert "unpkg.com" not in content
    assert "jsdelivr.net" not in content
    assert 'hx-get="/admin/now/?group=owner"' in content
    assert 'hx-trigger="every 60s [!window.getSelection().toString()]"' in content
    assert 'hx-swap="innerHTML"' in content
    assert 'hx-on::send-error="if (navigator.onLine) location.reload()"' in content
    assert 'hx-on::response-error="location.reload()"' in content
    assert "core/local_times.js" in content
    assert "data-lt-local-only" in content
    assert "data-lt-time-zone" in content
    assert "0 devices online" in content
    assert "No devices online" in content
    assert "Collector: not started yet." in content
    assert "unacknowledged event" not in content


def test_vendored_htmx_static_file_exists() -> None:
    found = finders.find("core/vendor/htmx.min.js")
    assert isinstance(found, str)
    path = Path(found)
    assert path.is_file()
    assert path.stat().st_size > 0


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
    bob = make_owner("Bob")
    alice = make_owner("Alice")
    unnamed = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=unnamed.device.pk).update(owner=bob, category="phone")

    named_a = make_interface("02:00:5e:00:00:02", first_seen=now, last_seen=now)
    Device.objects.filter(pk=named_a.device.pk).update(friendly_name="Laptop", owner=alice, category="computer")

    named_b = make_interface("02:00:5e:00:00:03", first_seen=now, last_seen=now)
    Device.objects.filter(pk=named_b.device.pk).update(friendly_name="Hub", owner=None, category="")

    # Default: group by owner.
    owner_content = admin_client.get("/admin/now/").content.decode()
    assert owner_content.index("Unnamed (1)") < owner_content.index("Alice (1)") < owner_content.index("Unassigned (1)")

    # Group by category.
    cat_content = admin_client.get("/admin/now/", {"group": "category"}).content.decode()
    assert 'hx-get="/admin/now/?group=category"' in cat_content
    assert cat_content.index("Unnamed (1)") < cat_content.index("computer (1)") < cat_content.index("Uncategorised (1)")

    # htmx partial preserves category grouping.
    cat_partial = admin_client.get("/admin/now/", {"group": "category"}, headers={"HX-Request": "true"})
    assert cat_partial.status_code == 200
    cat_partial_content = cat_partial.content.decode()
    assert (
        cat_partial_content.index("Unnamed (1)")
        < cat_partial_content.index("computer (1)")
        < cat_partial_content.index("Uncategorised (1)")
    )

    # Invalid group falls back to owner for full and partial responses.
    fallback_response = admin_client.get("/admin/now/", {"group": "bogus"})
    assert fallback_response.status_code == 200
    assert fallback_response.context["group_by"] == "owner"
    assert 'hx-get="/admin/now/?group=owner"' in fallback_response.content.decode()

    fallback_partial = admin_client.get("/admin/now/", {"group": "bogus"}, headers={"HX-Request": "true"})
    assert fallback_partial.status_code == 200
    assert fallback_partial.context["group_by"] == "owner"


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
    CollectorHeartbeat.objects.filter(pk=1).update(last_alive=now - HEARTBEAT_MAX_AGE - timedelta(minutes=2))

    content = admin_client.get("/admin/now/").content.decode()
    assert "2 unacknowledged events" in content
    assert "New interface: 1, IPv6-only interface: 1" in content
    events_url = reverse("events")
    assert f'href="{events_url}"' in content
    assert "now-banner-failed" in content
    assert "Collector: last heartbeat 4m ago." in content


def test_now_page_refreshes_as_often_as_the_neighbour_table(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_NEIGH_INTERVAL = timedelta(seconds=30)
    content = admin_client.get("/admin/now/").content.decode()
    assert '<meta http-equiv="refresh"' not in content
    assert 'hx-trigger="every 30s [' in content


def test_now_page_htmx_partial_response(admin_client: Client) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now - timedelta(seconds=10))
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=now, acknowledged=False)
    iface = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=iface.device.pk).update(friendly_name="Printer", owner=make_owner("Alice"))

    response = admin_client.get("/admin/now/", headers={"HX-Request": "true"})
    assert response.status_code == 200
    assert "HX-Request" in response["Vary"]
    content = response.content.decode()
    assert "<!DOCTYPE" not in content
    assert "<html" not in content
    assert "breadcrumbs" not in content
    assert "htmx.min.js" not in content
    assert "1 unacknowledged event" in content
    assert "Collector: last heartbeat 10s ago." in content
    assert "1 device online" in content
    assert "Printer" in content
    assert "data-lt-local" in content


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
    Device.objects.filter(pk=iface.device.pk).update(
        friendly_name="<script>bad</script>", owner=make_owner("<b>Owner</b>")
    )
    make_fact(iface, "mdns", "hostname", "<img src=x>.local", first_seen=now)

    for headers in ({}, {"HX-Request": "true"}):
        content = admin_client.get("/admin/now/", headers=headers).content.decode()
        assert "<script>bad</script>" not in content
        assert "&lt;script&gt;bad&lt;/script&gt;" in content
        assert "&lt;b&gt;Owner&lt;/b&gt;" in content
        assert "&lt;img src=x&gt;.local" in content


def test_now_page_bounded_queries(admin_client: Client, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    owners = [make_owner(f"Owner {i}") for i in range(3)]
    for i in range(1, 11):
        iface = make_interface(f"02:00:5e:00:00:{i:02x}", first_seen=now, last_seen=now, vendor=f"Vendor {i}")
        Device.objects.filter(pk=iface.device.pk).update(friendly_name=f"Device {i}", owner=owners[i % 3])
        make_sighting(iface, f"192.0.2.{i}", first_seen=now)
        make_sighting(iface, f"2001:db8::{i}", first_seen=now)
        make_fact(iface, "mdns", "hostname", f"host-{i}.local", first_seen=now)

    # Constant query count: session/user + devices + 3 prefetches + ignored count + events + heartbeat.
    with django_assert_num_queries(9):
        response = admin_client.get("/admin/now/")
    assert response.status_code == 200

    with django_assert_num_queries(9):
        partial = admin_client.get("/admin/now/", headers={"HX-Request": "true"})
    assert partial.status_code == 200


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
    assert f'href="{reverse("device_detail", args=[iface.device.pk])}"' in content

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
    assert e1.acknowledged
    assert e2.acknowledged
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


def test_now_page_links_to_device_detail(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:01", first_seen=now, last_seen=now)
    Device.objects.filter(pk=iface.device.pk).update(friendly_name="Printer")
    content = admin_client.get("/admin/now/").content.decode()
    assert f'href="{reverse("device_detail", args=[iface.device.pk])}"' in content


def test_build_address_timeline_empty_and_single_point() -> None:
    empty = build_address_timeline([])
    assert empty.entries == ()
    assert empty.span_start is None
    assert empty.span_end is None
    assert not empty.truncated

    iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    point = make_sighting(iface, "192.0.2.10", first_seen=T0, duration=timedelta(0))
    timeline = build_address_timeline([point])
    assert timeline.span_start == T0
    assert timeline.span_end == T0
    assert len(timeline.entries) == 1
    entry = timeline.entries[0]
    assert entry.segments == (TimelineSegment(left_pct=0.0, width_pct=100.0),)
    assert entry.sighting_count == 1
    assert entry.duration_label == "0s"


def test_build_address_timeline_mixed_intervals_and_bounds() -> None:
    iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    s1 = make_sighting(iface, "192.0.2.10", first_seen=T0, duration=timedelta(hours=2))
    s2 = make_sighting(
        iface, "2001:db8::10", first_seen=T0 + timedelta(hours=1), duration=timedelta(hours=3, minutes=30)
    )
    # Point-in-time sighting at the very end of a multi-day span.
    s3 = make_sighting(iface, "fe80::10", first_seen=T0 + timedelta(days=2), duration=timedelta(0))
    s4 = make_sighting(iface, "198.51.100.5", first_seen=T0 + timedelta(minutes=10), duration=timedelta(minutes=5))
    s5 = make_sighting(iface, "198.51.100.6", first_seen=T0, duration=timedelta(days=1, hours=3))

    timeline = build_address_timeline([s3, s2, s1, s4, s5], truncated=True)
    assert timeline.truncated
    assert timeline.span_start == T0
    assert timeline.span_end == T0 + timedelta(days=2)
    for entry in timeline.entries:
        (segment,) = entry.segments
        assert 0.0 <= segment.left_pct <= 100.0
        assert segment.width_pct >= MIN_BAR_WIDTH_PCT
        assert segment.left_pct + segment.width_pct <= 100.0
    by_addr = {entry.address: entry for entry in timeline.entries}
    assert by_addr["192.0.2.10"].duration_label == "2h"
    assert by_addr["2001:db8::10"].duration_label == "3h 30m"
    assert by_addr["fe80::10"].duration_label == "0s"
    assert by_addr["fe80::10"].segments[0].left_pct == 100.0 - MIN_BAR_WIDTH_PCT
    assert by_addr["198.51.100.5"].duration_label == "5m"
    assert by_addr["198.51.100.6"].duration_label == "1d 3h"


def test_build_address_timeline_groups_sightings_of_one_address() -> None:
    iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    other = make_interface("02:00:5e:00:00:02", first_seen=T0)
    gaps = [
        make_sighting(iface, "2001:db8::10", first_seen=T0 + timedelta(hours=h), duration=timedelta(minutes=15))
        for h in (0, 1, 2)
    ]
    gaps[1].sources = ["mld", "ndp"]
    same_address_other_mac = make_sighting(other, "2001:db8::10", first_seen=T0, duration=timedelta(hours=4))
    latest = make_sighting(iface, "192.0.2.10", first_seen=T0 + timedelta(hours=3), duration=timedelta(hours=1))

    # The page passes sightings newest first.
    timeline = build_address_timeline([latest, same_address_other_mac, *reversed(gaps)])
    assert [(e.mac, e.address) for e in timeline.entries] == [
        ("02:00:5e:00:00:01", "192.0.2.10"),
        ("02:00:5e:00:00:02", "2001:db8::10"),
        ("02:00:5e:00:00:01", "2001:db8::10"),
    ]
    grouped = timeline.entries[2]
    assert grouped.sighting_count == 3
    assert grouped.first_seen == T0
    assert grouped.last_seen == T0 + timedelta(hours=2, minutes=15)
    assert grouped.duration_label == "45m"
    assert grouped.sources == ("mld", "ndp")
    assert [segment.left_pct for segment in grouped.segments] == [0.0, 25.0, 50.0]
    assert all(segment.width_pct == 6.25 for segment in grouped.segments)


def test_group_facts_by_source() -> None:
    assert group_facts_by_source([]) == []

    iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    f1 = make_fact(iface, "ssdp", "friendly_name", "TV", first_seen=T0)
    f2 = make_fact(iface, "mDNS", "hostname", "tv.local", first_seen=T0)
    f3 = make_fact(iface, "mDNS", "model", "Model-1", first_seen=T0 + timedelta(minutes=1))
    groups = group_facts_by_source([f1, f2, f3])
    assert [(g.source, [(f.key, f.value) for f in g.facts]) for g in groups] == [
        ("mDNS", [("hostname", "tv.local"), ("model", "Model-1")]),
        ("ssdp", [("friendly_name", "TV")]),
    ]


def test_device_detail_requires_login(client: Client) -> None:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    url = reverse("device_detail", args=[device.pk])
    response = client.get(url)
    assert response.status_code == 302
    assert response["Location"] == f"/admin/login/?next={url}"


def test_device_detail_not_found(admin_client: Client) -> None:
    assert admin_client.get(reverse("device_detail", args=[999999])).status_code == 404


def test_device_detail_empty_state(admin_client: Client) -> None:
    device = Device.objects.create(first_seen=T0, last_seen=T0, ignored=True)
    response = admin_client.get(reverse("device_detail", args=[device.pk]))
    assert response.status_code == 200
    content = response.content.decode()
    assert "(unnamed)" in content
    assert "Offline" in content
    assert "Ignored" in content
    assert "No interfaces." in content
    assert "No address sightings." in content
    assert "No facts." in content
    assert "No activity." in content
    assert "No scan runs." in content
    assert f'href="{reverse("admin:inventory_device_change", args=[device.pk])}"' in content


def test_device_detail_full_rendering_and_merged_interfaces(admin_client: Client) -> None:
    now = timezone.now()
    device = Device.objects.create(
        friendly_name="Workstation",
        owner=make_owner("Alice"),
        category="computer",
        notes="Desk ethernet + Wi-Fi",
        first_seen=now - timedelta(days=2),
        last_seen=now,
    )
    eth = make_interface(
        "00:00:5e:00:00:10",
        device=device,
        first_seen=now - timedelta(days=2),
        last_seen=now,
        vendor="Example NIC Corp",
        is_self=True,
    )
    wifi = make_interface(
        "02:00:5e:00:00:11",
        device=device,
        first_seen=now - timedelta(hours=3),
        last_seen=now - timedelta(minutes=1),
        vendor="",
    )
    s_v4 = make_sighting(eth, "192.0.2.10", first_seen=now - timedelta(hours=2), duration=timedelta(hours=2))
    s_v4.sources = ["arp-scan", "neigh"]
    s_v4.save(update_fields=["sources"])
    make_sighting(wifi, "2001:db8::11", first_seen=now - timedelta(hours=1), duration=timedelta(minutes=45))
    make_fact(eth, "mdns", "hostname", "workstation.local", first_seen=now)
    make_fact(wifi, "dhcp", "client_id", "ws-wifi", first_seen=now)

    # An older run from the same source is left out: only the latest per source is listed.
    old_run = ScanRun.objects.create(source="neigh", started=now - timedelta(minutes=5), status=ScanRun.Status.OK)
    old_run.interfaces.set([eth])

    # A scan run that saw BOTH interfaces of this device should appear only once.
    shared_run = ScanRun.objects.create(
        source="neigh",
        started=now - timedelta(minutes=2),
        finished=now - timedelta(minutes=1),
        status=ScanRun.Status.OK,
        observation_count=4,
        new_interface_count=0,
    )
    shared_run.interfaces.set([eth, wifi])

    running_run = ScanRun.objects.create(source="mdns", started=now, status=ScanRun.Status.RUNNING)
    running_run.interfaces.set([eth])

    # Unrelated scan run for another device should not appear.
    other_iface = make_interface("02:00:5e:00:00:99", first_seen=now, last_seen=now)
    other_run = ScanRun.objects.create(source="arp-scan", started=now, status=ScanRun.Status.OK)
    other_run.interfaces.set([other_iface])

    response = admin_client.get(reverse("device_detail", args=[device.pk]))
    assert response.status_code == 200
    content = response.content.decode()
    assert "Workstation" in content
    assert "Online" in content
    assert "Alice" in content
    assert "computer" in content
    assert "Desk ethernet + Wi-Fi" in content
    assert "00:00:5e:00:00:10" in content
    assert "02:00:5e:00:00:11" in content
    assert "Example NIC Corp" in content
    assert "Self" in content
    assert "192.0.2.10" in content
    assert "2001:db8::11" in content
    assert "arp-scan, neigh" in content
    assert "workstation.local" in content
    assert "ws-wifi" in content
    # Facts grouped alphabetically by source (dhcp before mdns).
    assert content.index("dhcp (1)") < content.index("mdns (1)")
    # Shared scan run deduplicated; unrelated run excluded.
    assert content.count(reverse("admin:inventory_scanrun_change", args=[shared_run.pk])) == 1
    assert reverse("admin:inventory_scanrun_change", args=[running_run.pk]) in content
    assert reverse("admin:inventory_scanrun_change", args=[other_run.pk]) not in content
    assert reverse("admin:inventory_scanrun_change", args=[old_run.pk]) not in content
    assert "core/local_times.js" in content
    assert '<meta http-equiv="refresh"' not in content


def test_device_detail_truncates_timeline(admin_client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inventory_views, "TIMELINE_LIMIT", 2)
    iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    for i in range(3):
        make_sighting(iface, f"192.0.2.{10 + i}", first_seen=T0 + timedelta(minutes=i))
    content = admin_client.get(reverse("device_detail", args=[iface.device.pk])).content.decode()
    assert "Latest 2 sightings shown." in content
    assert f"interface__device__id__exact={iface.device.pk}" in content


def test_device_detail_fallback_times_are_utc(admin_client: Client, settings: Settings) -> None:
    settings.TIME_ZONE = "Australia/Sydney"
    seen = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    iface = make_interface("02:00:5e:00:00:01", first_seen=seen, last_seen=seen)
    make_sighting(iface, "192.0.2.10", first_seen=seen, duration=timedelta(minutes=5))
    content = admin_client.get(reverse("device_detail", args=[iface.device.pk])).content.decode()
    assert ">2026-01-01 12:00 UTC</time>" in content
    assert ">2026-01-01 12:05 UTC</time>" in content


def test_device_detail_escapes_untrusted_text(admin_client: Client) -> None:
    iface = make_interface("00:00:5e:00:00:01", first_seen=T0, vendor="<script>v</script>")
    Device.objects.filter(pk=iface.device.pk).update(
        friendly_name="<script>name</script>",
        owner=make_owner("<b>owner</b>"),
        category="<i>cat</i>",
        notes="<img src=x>",
    )
    make_fact(iface, "mdns", "hostname", "<svg onload=1>.local", first_seen=T0)

    content = admin_client.get(reverse("device_detail", args=[iface.device.pk])).content.decode()
    assert "<script>name</script>" not in content
    assert "<script>v</script>" not in content
    assert "<svg onload=1>" not in content
    assert "&lt;script&gt;name&lt;/script&gt;" in content
    assert "&lt;script&gt;v&lt;/script&gt;" in content
    assert "&lt;b&gt;owner&lt;/b&gt;" in content
    assert "&lt;i&gt;cat&lt;/i&gt;" in content
    assert "&lt;img src=x&gt;" in content
    assert "&lt;svg onload=1&gt;.local" in content


def test_device_detail_bounded_queries(admin_client: Client, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    now = timezone.now()
    device = Device.objects.create(friendly_name="Router", first_seen=now, last_seen=now)
    for i in range(1, 5):
        iface = make_interface(f"02:00:5e:00:00:{i:02x}", device=device, first_seen=now, last_seen=now)
        make_sighting(iface, f"192.0.2.{i}", first_seen=now)
        make_sighting(iface, f"2001:db8::{i}", first_seen=now)
        make_fact(iface, "mdns", "hostname", f"r-{i}.local", first_seen=now)
        run = ScanRun.objects.create(source="neigh", started=now, finished=now, status=ScanRun.Status.OK)
        run.interfaces.add(iface)
        make_activity(
            device,
            subject="YouTube",
            start=now - timedelta(minutes=i * 10),
            end=now - timedelta(minutes=i * 10 - 5),
            data={"app_name": "YouTube", "title": f"Clip {i}", "player_state": "PLAYING"},
        )

    # Constant query count: session/user (2) + device + interfaces + sightings
    # + facts + shared MAC hints + activities + scan runs + heartbeat + nmap requests + ai usage targets.
    with django_assert_num_queries(12):
        response = admin_client.get(reverse("device_detail", args=[device.pk]))
    assert response.status_code == 200


def test_now_page_shows_host_device_while_heartbeat_is_fresh(admin_client: Client, settings: Settings) -> None:
    now = timezone.now()
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    settings.NETRECON_HOST_IPS = frozenset(
        {ipaddress.ip_address("192.0.2.10"), ipaddress.ip_address("2001:db8:0:1::10")}
    )
    # Even with an old last_seen, fresh heartbeat keeps the host online.
    host_iface = make_interface(host_mac, is_self=True, first_seen=T0, last_seen=T0)
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=now)

    response = admin_client.get("/admin/now/")
    assert response.status_code == 200
    content = response.content.decode()
    assert "1 device online" in content
    assert "This machine" in content
    assert "192.0.2.10" in content
    assert "2001:db8:0:1::10" in content
    # Not in the Unnamed triage group.
    assert [g.heading for g in response.context["groups"]] == ["Unassigned"]
    assert not response.context["groups"][0].devices[0].is_unnamed

    # When named, show the custom name with a "This machine" badge.
    host_iface.device.friendly_name = "Home Server"
    host_iface.device.save(update_fields=["friendly_name"])
    named_content = admin_client.get("/admin/now/").content.decode()
    assert "Home Server" in named_content
    assert 'class="now-badge-host">This machine<' in named_content

    # Ignored host is counted as ignored online rather than shown in groups.
    host_iface.device.ignored = True
    host_iface.device.save(update_fields=["ignored"])
    ignored_resp = admin_client.get("/admin/now/")
    assert ignored_resp.context["device_count"] == 0
    assert ignored_resp.context["ignored_online_count"] == 1

    # Un-ignore, then make the heartbeat stale: host disappears from Now.
    host_iface.device.ignored = False
    host_iface.device.last_seen = now
    host_iface.device.save(update_fields=["ignored", "last_seen"])
    beat.last_alive = now - timedelta(minutes=5)
    beat.save(update_fields=["last_alive"])
    stale_resp = admin_client.get("/admin/now/")
    assert stale_resp.context["device_count"] == 0
    assert "Home Server" not in stale_resp.content.decode()


def test_device_detail_page_for_host_device(admin_client: Client, settings: Settings) -> None:
    now = timezone.now()
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    host_iface = make_interface(host_mac, is_self=True, first_seen=T0, last_seen=T0)
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=now)

    url = reverse("device_detail", args=[host_iface.device.pk])
    response = admin_client.get(url)
    assert response.status_code == 200
    assert response.context["display_name"] == "This machine"
    assert not response.context["is_unnamed"]
    assert response.context["is_host"]
    assert response.context["is_online"]
    content = response.content.decode()
    assert "This machine" in content
    assert "dd-badge-online" in content

    # Stale heartbeat flips the host detail page to Offline.
    beat.last_alive = now - timedelta(minutes=5)
    beat.save(update_fields=["last_alive"])
    stale = admin_client.get(url)
    assert not stale.context["is_online"]
    assert "dd-badge-offline" in stale.content.decode()

    # Only interfaces that aren't the host's own can be split off.
    phone = make_interface("02:00:5e:00:00:33", device=host_iface.device)
    rows = {row.mac: row.can_split for row in admin_client.get(url).context["interfaces"]}
    assert rows == {host_mac: False, phone.mac: True}
    assert admin_client.get(url).context["can_split"]


def test_cast_page_requires_login(client: Client) -> None:
    response = client.get("/admin/cast/")
    assert response.status_code == 302
    assert response["Location"] == "/admin/login/?next=/admin/cast/"


def test_cast_page_htmx_requires_login_redirects_full_window(client: Client) -> None:
    response = client.get("/admin/cast/", headers={"HX-Request": "true"})
    assert response.status_code == 204
    assert response["HX-Redirect"] == "/admin/login/?next=/admin/cast/"


def test_cast_page_htmx_partial_response(admin_client: Client) -> None:
    response = admin_client.get("/admin/cast/", headers={"HX-Request": "true"})
    assert response.status_code == 200
    content = response.content.decode()
    assert "<html" not in content
    assert "breadcrumbs" not in content
    assert "htmx.min.js" not in content
    assert "0 Cast devices" in content
    assert "Collector: not started yet." in content


def test_cast_links_in_top_bar_and_now_page(admin_client: Client) -> None:
    assert 'href="/admin/cast/"' in admin_client.get("/admin/").content.decode()
    assert 'href="/admin/cast/"' in admin_client.get("/admin/now/").content.decode()


def test_cast_page_empty_state_and_chrome(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_CAST_INTERVAL = timedelta(seconds=45)
    response = admin_client.get("/admin/cast/")
    assert response.status_code == 200
    content = response.content.decode()
    assert '<meta http-equiv="refresh"' not in content
    assert "core/vendor/htmx.min.js" in content
    assert 'hx-get="/admin/cast/"' in content
    assert 'hx-trigger="every 45s [' in content
    assert "HX-Request" in response["Vary"]
    assert "core/local_times.js" in content
    assert "0 Cast devices" in content
    assert "No Google Cast devices discovered yet." in content
    assert "Collector: not started yet." in content


def test_cast_page_ordering_rendering_fallback_and_ignored(
    admin_client: Client,
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)

    # Active device (named via Device.friendly_name).
    active_iface = make_interface("02:00:5e:00:00:51", first_seen=now, last_seen=now)
    Device.objects.filter(pk=active_iface.device.pk).update(friendly_name="Living Room TV")
    CastStatus.objects.create(
        interface=active_iface,
        reachable=True,
        app_id="233637DE",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Space Documentary",
        subtitle="Science Channel",
        polled_at=now - timedelta(seconds=20),
        last_reachable_at=now - timedelta(seconds=20),
    )

    # Quiet/idle device (named via mDNS friendly_name fact fallback).
    idle_iface = make_interface("02:00:5e:00:00:52", first_seen=now, last_seen=now)
    make_fact(idle_iface, "mdns", "friendly_name", "Kitchen Display", first_seen=now)
    CastStatus.objects.create(
        interface=idle_iface,
        reachable=True,
        app_id="E8C28D3C",
        app_name="Backdrop",
        player_state=CastStatus.PlayerState.IDLE,
        polled_at=now - timedelta(minutes=2),
        last_reachable_at=now - timedelta(minutes=2),
    )

    # Unreachable unnamed device.
    offline_iface = make_interface("02:00:5e:00:00:53", first_seen=now, last_seen=now)
    CastStatus.objects.create(
        interface=offline_iface,
        reachable=False,
        player_state=CastStatus.PlayerState.UNKNOWN,
        polled_at=now - timedelta(seconds=30),
        last_reachable_at=now - timedelta(hours=1),
        last_error="no response",
    )

    # Ignored Cast device should be excluded from the table and counted.
    ignored_iface = make_interface("02:00:5e:00:00:54", first_seen=now, last_seen=now)
    Device.objects.filter(pk=ignored_iface.device.pk).update(friendly_name="Ignored Speaker", ignored=True)
    CastStatus.objects.create(
        interface=ignored_iface,
        reachable=True,
        app_id="CC32E753",
        app_name="Spotify",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Hidden Song",
        polled_at=now,
        last_reachable_at=now,
    )

    # Session + user + heartbeat + statuses + prefetched facts + ignored count + cast history = 7 queries.
    with django_assert_num_queries(7):
        response = admin_client.get("/admin/cast/")

    assert response.status_code == 200
    rows = response.context["rows"]
    assert [(row.name, row.is_unnamed, row.is_active, row.reachable) for row in rows] == [
        ("Living Room TV", False, True, True),
        ("Kitchen Display", False, False, True),
        ("", True, False, False),
    ]
    content = response.content.decode()
    assert "3 Cast devices" in content
    assert "(1 active)" in content
    assert "1 unreachable" in content
    assert "1 ignored" in content
    assert "cast-row-active" in content
    assert "cast-row-quiet" in content
    assert "cast-row-unreachable" in content
    assert "Space Documentary" in content
    assert "Science Channel" in content
    assert "Backdrop" in content
    assert "Unreachable" in content
    assert "no response" in content
    assert "(unnamed)" in content
    assert reverse("device_detail", args=[active_iface.device.pk]) in content
    assert reverse("device_detail", args=[idle_iface.device.pk]) in content
    assert reverse("device_detail", args=[offline_iface.device.pk]) in content
    assert "Ignored Speaker" not in content
    assert "Hidden Song" not in content
    # Active sorts before quiet, which sorts before unreachable.
    assert content.index("Living Room TV") < content.index("Kitchen Display") < content.index("02:00:5e:00:00:53")


def test_device_detail_shows_scan_run_durations(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:77", first_seen=now, last_seen=now)
    finished_run = ScanRun.objects.create(
        source="arp-scan",
        started=now - timedelta(minutes=2),
        finished=now - timedelta(minutes=2) + timedelta(seconds=4.5),
        status=ScanRun.Status.OK,
        observation_count=3,
    )
    finished_run.interfaces.add(iface)
    running_run = ScanRun.objects.create(
        source="mdns",
        started=now - timedelta(seconds=20),
        finished=None,
        status=ScanRun.Status.RUNNING,
    )
    running_run.interfaces.add(iface)

    response = admin_client.get(reverse("device_detail", args=[iface.device.pk]))
    assert response.status_code == 200
    rows = {row.source: row for row in response.context["scan_runs"]}
    assert rows["arp-scan"].duration_label == "4.5s"
    assert rows["mdns"].duration_label.endswith("(running)")
    content = response.content.decode()
    assert "4.5s" in content
    assert "(running)" in content


def test_device_scan_button_and_post_queues_request(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("2001:db8:0:1::/64"),
    ]
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    iface = make_interface("02:00:5e:00:00:14", first_seen=now, last_seen=now)
    make_sighting(iface, "192.0.2.20", first_seen=now)
    make_sighting(iface, "2001:db8:0:1::20", first_seen=now)

    detail_url = reverse("device_detail", args=[iface.device.pk])
    scan_url = reverse("device_scan", args=[iface.device.pk])

    response = admin_client.get(detail_url)
    assert response.status_code == 200
    assert response.context["can_scan_device"] is True
    assert [t.address for t in response.context["nmap_targets"]] == ["192.0.2.20", "2001:db8:0:1::20"]
    assert response.context["has_active_nmap_scan"] is False
    content = response.content.decode()
    assert "Scan this device" in content
    assert '<select name="target"' in content
    assert "hx-get" not in content

    # GET is not allowed on the scan endpoint.
    assert admin_client.get(scan_url).status_code == 405

    # POST queues a ScanRequest and redirects to device detail.
    post_resp = admin_client.post(scan_url, {"target": "192.0.2.20", "profile": "standard"})
    assert post_resp.status_code == 302
    assert post_resp["Location"] == detail_url

    req = ScanRequest.objects.get()
    assert (req.source, req.target, req.profile, req.status) == ("nmap", "192.0.2.20", "standard", "pending")
    assert req.device_id == iface.device.pk
    assert req.interface_id == iface.pk
    assert req.requested_by == "admin"

    # Repeat POST for the same target is deduplicated.
    dup_resp = admin_client.post(scan_url, {"target": "192.0.2.20", "profile": "standard"})
    assert dup_resp.status_code == 302
    assert ScanRequest.objects.count() == 1

    # Detail page now shows auto-refresh and the pending request row.
    active_resp = admin_client.get(detail_url)
    assert active_resp.context["has_active_nmap_scan"] is True
    active_html = active_resp.content.decode()
    scans_url = reverse("device_scans", args=[iface.device.pk])
    assert f'hx-get="{scans_url}"' in active_html
    assert 'hx-trigger="every 5s' in active_html
    assert "On-demand nmap scans" in active_html
    assert "Pending" in active_html

    # The polled table, while the scan is still going.
    partial = admin_client.get(scans_url, headers={"HX-Request": "true"})
    assert partial.status_code == 200
    partial_html = partial.content.decode()
    assert f'hx-get="{scans_url}"' in partial_html
    assert "Pending" in partial_html
    assert "<html" not in partial_html

    # Once finished with a ScanRun, auto-refresh stops and the result + ScanRun link are shown.
    run = ScanRun.objects.create(
        source="nmap",
        started=now,
        finished=now + timedelta(seconds=8),
        status=ScanRun.Status.OK,
        observation_count=1,
    )
    req.status = ScanRequest.Status.OK
    req.started = now
    req.finished = now + timedelta(seconds=8)
    req.scan_run = run
    req.result_summary = "1 open port (22/tcp); OS: Linux 5.4 (96%)"
    req.save()

    done_resp = admin_client.get(detail_url)
    assert done_resp.context["has_active_nmap_scan"] is False
    done_html = done_resp.content.decode()
    assert "hx-get" not in done_html
    assert "1 open port (22/tcp); OS: Linux 5.4 (96%)" in done_html
    assert reverse("admin:inventory_scanrun_change", args=[run.pk]) in done_html

    # Once nothing is queued or running, the poll reloads the whole page.
    done_partial = admin_client.get(scans_url, headers={"HX-Request": "true"})
    assert done_partial.status_code == 204
    assert done_partial["HX-Refresh"] == "true"


def test_device_scan_rejects_invalid_target_host_and_down_collector(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    now = timezone.now()

    host_iface = make_interface("02:00:5e:00:00:01", is_self=True, first_seen=now, last_seen=now)
    make_sighting(host_iface, "192.0.2.10", first_seen=now)

    lan_iface = make_interface("02:00:5e:00:00:14", first_seen=now, last_seen=now)
    make_sighting(lan_iface, "192.0.2.20", first_seen=now)

    scan_url = reverse("device_scan", args=[lan_iface.device.pk])

    # Unauthenticated POST redirects to admin login.
    anon_resp = Client().post(scan_url, {"target": "192.0.2.20"})
    assert anon_resp.status_code == 302
    assert "/admin/login/" in anon_resp["Location"]

    # Collector down -> rejected.
    down_resp = admin_client.post(scan_url, {"target": "192.0.2.20"})
    assert down_resp.status_code == 302
    assert not ScanRequest.objects.exists()

    CollectorHeartbeat.objects.create(pk=1, last_alive=now)

    # Host device -> rejected.
    host_resp = admin_client.post(reverse("device_scan", args=[host_iface.device.pk]), {"target": "192.0.2.10"})
    assert host_resp.status_code == 302
    assert not ScanRequest.objects.exists()

    # Address not belonging to this device -> rejected.
    other_resp = admin_client.post(scan_url, {"target": "192.0.2.99"})
    assert other_resp.status_code == 302
    assert not ScanRequest.objects.exists()

    # Unknown profile -> rejected.
    bad_profile_resp = admin_client.post(scan_url, {"target": "192.0.2.20", "profile": "bogus"})
    assert bad_profile_resp.status_code == 302
    assert not ScanRequest.objects.exists()

    # Single-target device can omit target field and uses hidden input on detail page.
    detail_html = admin_client.get(reverse("device_detail", args=[lan_iface.device.pk])).content.decode()
    assert '<input type="hidden" name="target" value="192.0.2.20">' in detail_html
    ok_resp = admin_client.post(scan_url, {})
    assert ok_resp.status_code == 302
    assert ScanRequest.objects.filter(source="nmap", target="192.0.2.20").count() == 1


def test_cast_page_play_history(
    admin_client: Client,
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
) -> None:
    settings.TIME_ZONE = "Australia/Sydney"
    monkeypatch.setattr(inventory_views, "CAST_HISTORY_PER_DEVICE", 2)
    now = datetime(2026, 1, 1, 13, 0, tzinfo=UTC)
    monkeypatch.setattr(timezone, "now", lambda: now)

    tv_iface = make_interface("02:00:5e:00:00:81", first_seen=now, last_seen=now)
    Device.objects.filter(pk=tv_iface.device.pk).update(friendly_name="Living Room TV")
    CastStatus.objects.create(
        interface=tv_iface,
        reachable=True,
        app_id="233637DE",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Current Video",
        polled_at=now,
        last_reachable_at=now,
    )
    # Three intervals for TV: only the latest 2 should be shown (cap = 2).
    make_activity(
        tv_iface.device,
        subject="OldApp",
        start=now - timedelta(hours=3),
        end=now - timedelta(hours=2, minutes=40),
        data={"app_name": "OldApp", "title": "Truncated Old Title", "player_state": "PLAYING"},
    )
    make_activity(
        tv_iface.device,
        subject="Netflix",
        start=now - timedelta(hours=1),
        end=now - timedelta(minutes=30),
        data={
            "app_name": "Netflix",
            "title": "Previous Episode",
            "subtitle": "Series S01E01",
            "player_state": "PLAYING",
        },
    )
    make_activity(
        tv_iface.device,
        subject="<script>app</script>",
        start=now - timedelta(minutes=10),
        end=None,
        data={
            "app_name": "<script>app</script>",
            "title": "<b>Current</b>",
            "subtitle": "<i>Sub</i>",
            "player_state": "PLAYING",
        },
    )
    # Non-Cast activity on the same device must not appear on the Cast page.
    make_activity(
        tv_iface.device,
        source=Activity.Source.AW,
        subject="alice:aw-watcher-window",
        start=now - timedelta(minutes=5),
        end=now,
        data={"app": "Firefox", "title": "AW Only Title"},
    )

    # Ignored device's history must not appear.
    ignored_iface = make_interface("02:00:5e:00:00:82", first_seen=now, last_seen=now)
    Device.objects.filter(pk=ignored_iface.device.pk).update(friendly_name="Ignored TV", ignored=True)
    CastStatus.objects.create(
        interface=ignored_iface,
        reachable=True,
        app_id="233637DE",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.IDLE,
        polled_at=now,
        last_reachable_at=now,
    )
    make_activity(
        ignored_iface.device,
        subject="YouTube",
        start=now - timedelta(minutes=20),
        end=now - timedelta(minutes=15),
        data={"app_name": "YouTube", "title": "Ignored History Title", "player_state": "PLAYING"},
    )

    response = admin_client.get("/admin/cast/")
    assert response.status_code == 200
    history = response.context["history"]
    assert len(history) == 1
    assert history[0].name == "Living Room TV"
    assert len(history[0].entries) == 2
    assert history[0].entries[0].is_ongoing
    assert history[0].entries[0].duration_label == "10m"
    assert history[0].entries[1].duration_label == "30m"

    content = response.content.decode()
    assert "Recent play history" in content
    assert "Previous Episode" in content
    assert "Series S01E01" in content
    assert "Ongoing" in content
    assert ">2026-01-01 12:00 UTC</time>" in content
    assert ">2026-01-01 12:50 UTC</time>" in content
    assert "Truncated Old Title" not in content
    assert "AW Only Title" not in content
    assert "Ignored History Title" not in content
    assert "<script>app</script>" not in content
    assert "&lt;script&gt;app&lt;/script&gt;" in content
    assert "&lt;b&gt;Current&lt;/b&gt;" in content
    assert "&lt;i&gt;Sub&lt;/i&gt;" in content


def test_device_detail_recent_activity_truncation_and_escaping(
    admin_client: Client,
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
) -> None:
    settings.TIME_ZONE = "Australia/Sydney"
    monkeypatch.setattr(inventory_views, "ACTIVITY_LIMIT", 2)
    now = datetime(2026, 1, 1, 13, 0, tzinfo=UTC)
    monkeypatch.setattr(timezone, "now", lambda: now)

    iface = make_interface("02:00:5e:00:00:83", first_seen=now, last_seen=now)
    device = iface.device

    make_activity(
        device,
        source=Activity.Source.CAST,
        subject="OldApp",
        start=now - timedelta(hours=3),
        end=now - timedelta(hours=2),
        data={"app_name": "OldApp", "title": "Dropped Old Activity", "player_state": "PLAYING"},
    )
    make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice:aw-watcher-window",
        start=now - timedelta(minutes=30),
        end=now - timedelta(minutes=15),
        data={"app": "Editor", "title": "main.py"},
    )
    make_activity(
        device,
        source=Activity.Source.CAST,
        subject="<script>subj</script>",
        start=now - timedelta(minutes=5),
        end=None,
        data={
            "app_name": "YouTube",
            "title": "<img src=x>",
            "subtitle": "<b>Sub</b>",
            "player_state": "PAUSED",
        },
    )

    response = admin_client.get(reverse("device_detail", args=[device.pk]))
    assert response.status_code == 200
    assert response.context["activities_truncated"] is True
    assert len(response.context["activities"]) == 2

    content = response.content.decode()
    assert "Recent activity (2+)" in content
    assert "ActivityWatch" in content
    assert "alice:aw-watcher-window" in content
    assert "Editor: main.py" in content
    assert "Ongoing" in content
    assert "Paused" in content
    assert ">2026-01-01 12:30 UTC</time>" in content
    assert ">2026-01-01 12:45 UTC</time>" in content
    assert ">2026-01-01 12:55 UTC</time>" in content
    assert "Latest 2 activities shown." in content
    assert f"{reverse('admin:inventory_activity_changelist')}?device__id__exact={device.pk}" in content
    assert "Dropped Old Activity" not in content
    assert "<script>subj</script>" not in content
    assert "<img src=x>" not in content
    assert "&lt;script&gt;subj&lt;/script&gt;" in content
    assert "&lt;img src=x&gt;" in content
    assert "&lt;b&gt;Sub&lt;/b&gt;" in content


def test_cast_page_history_is_per_device(admin_client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inventory_views, "CAST_HISTORY_PER_DEVICE", 2)
    now = datetime(2026, 1, 1, 13, 0, tzinfo=UTC)
    monkeypatch.setattr(timezone, "now", lambda: now)

    busy = make_interface("02:00:5e:00:00:91", first_seen=now, last_seen=now)
    quiet = make_interface("02:00:5e:00:00:92", first_seen=now, last_seen=now)
    for iface in (busy, quiet):
        CastStatus.objects.create(interface=iface, reachable=True, polled_at=now, last_reachable_at=now)
    Activity.objects.bulk_create(
        Activity(
            device=busy.device,
            source=Activity.Source.CAST,
            subject="YouTube",
            start=now - timedelta(minutes=i + 1),
            end=now - timedelta(minutes=i),
        )
        for i in range(300)
    )
    make_activity(quiet.device, subject="Netflix", start=now - timedelta(days=1), end=now - timedelta(hours=23))

    response = admin_client.get("/admin/cast/")
    assert response.status_code == 200
    entries = {group.device_id: group.entries for group in response.context["history"]}
    assert len(entries[busy.device.pk]) == 2
    assert [entry.app_name for entry in entries[quiet.device.pk]] == ["Netflix"]


def test_device_scan_offers_only_recent_addresses(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::/64")]
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    iface = make_interface("02:00:5e:00:00:15", first_seen=now - timedelta(days=2), last_seen=now)
    make_sighting(iface, "2001:db8::15", first_seen=now - timedelta(days=2))

    detail_url = reverse("device_detail", args=[iface.device.pk])
    response = admin_client.get(detail_url)
    assert response.context["nmap_targets"] == []
    assert response.context["can_scan_device"] is False
    assert "No recent LAN address" in response.content.decode()

    admin_client.post(reverse("device_scan", args=[iface.device.pk]), {"target": "2001:db8::15"})
    assert not ScanRequest.objects.exists()

    make_sighting(iface, "192.0.2.15", first_seen=now)
    response = admin_client.get(detail_url)
    assert [t.address for t in response.context["nmap_targets"]] == ["192.0.2.15"]


def test_device_scans_poll_requires_login(client: Client) -> None:
    iface = make_interface("02:00:5e:00:00:16")
    url = reverse("device_scans", args=[iface.device.pk])
    response = client.get(url, headers={"HX-Request": "true"})
    assert response.status_code == 204
    assert response["HX-Redirect"].startswith("/admin/login/")


def test_device_scan_host_queues_bridge_target(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    host_iface = make_interface("02:00:5e:00:00:01", is_self=True, first_seen=now, last_seen=now)
    make_sighting(host_iface, "192.0.2.10", first_seen=now)

    detail_url = reverse("device_detail", args=[host_iface.device.pk])
    scan_url = reverse("device_scan", args=[host_iface.device.pk])

    html = admin_client.get(detail_url).content.decode()
    assert "Scan this machine" in html
    assert '<input type="hidden" name="target" value="host">' in html

    # Posting the host sentinel queues one ScanRequest.
    resp = admin_client.post(scan_url, {"target": "host"})
    assert resp.status_code == 302
    req = ScanRequest.objects.get()
    assert (req.source, req.target, req.device_id, req.interface_id) == (
        "nmap",
        "host",
        host_iface.device.pk,
        host_iface.pk,
    )

    # Duplicate pending request is rejected.
    dup_resp = admin_client.post(scan_url, {"target": "host"})
    assert dup_resp.status_code == 302
    assert ScanRequest.objects.count() == 1

    # Request table displays "this machine" rather than the raw sentinel.
    html_after = admin_client.get(detail_url).content.decode()
    assert ">this machine<" in html_after


@pytest.mark.django_db
def test_device_detail_adb_status(admin_client: Client) -> None:
    device = make_interface().device
    url = reverse("device_detail", args=[device.pk])

    def status() -> str:
        content = admin_client.get(url).content.decode()
        return content.partition("<dt>adb</dt>")[2].partition("</dl>")[0]

    assert status() == ""
    target = AdbTarget.objects.create(device=device, transport=AdbTarget.Transport.TCP)
    assert "Not checked yet" in status()
    target.last_attempt_at = target.last_success_at = T0
    target.save()
    assert "Connected" in status()
    assert "2026-01-01 12:00 UTC" in status()
    target.last_error = "adb timed out after 5s"
    target.save()
    assert "adb timed out after 5s" in status()
    target.enabled = False
    target.save()
    assert "Disabled" in status()
