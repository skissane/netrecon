import ipaddress
from datetime import timedelta

import pytest
from pytest_django.fixtures import Settings

from netrecon.collector import events, ingest
from netrecon.inventory.models import Event, ScanRun
from tests.inventory.factories import T0, make_interface, make_sighting

CONFIGURED_V6 = ipaddress.IPv6Network("2001:db8:0:1::/64")


def test_mismatched_prefixes_ignores_matching_and_non_global() -> None:
    addresses = [
        ipaddress.ip_address("192.0.2.10"),
        ipaddress.ip_address("fe80::1"),
        ipaddress.ip_address("fd00:db8::1"),
        ipaddress.ip_address("::1"),
        ipaddress.ip_address("::"),
        ipaddress.ip_address("ff02::1"),
        ipaddress.ip_address("2001:db8:0:1::10"),
        ipaddress.ip_address("2001:db8:0:1::20"),
    ]
    assert events.mismatched_prefixes(CONFIGURED_V6, addresses) == []


def test_mismatched_prefixes_groups_and_sorts_by_configured_prefixlen() -> None:
    addresses = [
        ipaddress.ip_address("2001:db8:0:3::10"),
        ipaddress.ip_address("2001:db8:0:2::10"),
        ipaddress.ip_address("2001:db8:0:2::20"),
        ipaddress.ip_address("2001:db8:0:1::10"),
        ipaddress.ip_address("fe80::1"),
    ]
    assert events.mismatched_prefixes(CONFIGURED_V6, addresses) == [
        ipaddress.IPv6Network("2001:db8:0:2::/64"),
        ipaddress.IPv6Network("2001:db8:0:3::/64"),
    ]


@pytest.mark.django_db
def test_check_prefix_mismatch_skips_when_unconfigured() -> None:
    created = events.check_prefix_mismatch(None, [ipaddress.ip_address("2001:db8:0:2::10")], now=T0)
    assert created == []
    assert not Event.objects.exists()


@pytest.mark.django_db
def test_check_prefix_mismatch_raises_and_deduplicates_until_acknowledged() -> None:
    addresses = [
        ipaddress.ip_address("2001:db8:0:1::10"),
        ipaddress.ip_address("2001:db8:0:2::10"),
        ipaddress.ip_address("2001:db8:0:2::20"),
    ]
    created = events.check_prefix_mismatch(CONFIGURED_V6, addresses, now=T0)
    assert len(created) == 1
    event = created[0]
    assert event.kind == Event.Kind.PREFIX_MISMATCH
    assert event.created == T0
    assert "2001:db8:0:2::/64" in event.detail
    assert "2001:db8:0:1::/64" in event.detail
    assert "install.py --reconfigure" in event.detail

    # Unacknowledged event prevents duplicates.
    assert events.check_prefix_mismatch(CONFIGURED_V6, addresses, now=T0 + timedelta(minutes=1)) == []
    assert Event.objects.count() == 1

    # Once acknowledged, a still-present mismatch raises again.
    event.acknowledged = True
    event.save(update_fields=["acknowledged"])
    assert len(events.check_prefix_mismatch(CONFIGURED_V6, addresses, now=T0 + timedelta(minutes=2))) == 1
    assert Event.objects.count() == 2


@pytest.mark.django_db
def test_check_ipv6_only_raises_after_window_and_two_sightings() -> None:
    iface = make_interface("02:00:5e:00:00:10", first_seen=T0, last_seen=T0 + timedelta(hours=24))
    make_sighting(iface, "2001:db8:0:1::10", first_seen=T0, duration=timedelta(hours=24))

    created = events.check_ipv6_only(now=T0 + timedelta(hours=24))
    assert len(created) == 1
    event = created[0]
    assert event.kind == Event.Kind.IPV6_ONLY
    assert event.interface == iface
    assert event.device == iface.device
    assert event.created == T0 + timedelta(hours=24)
    assert "02:00:5e:00:00:10" in event.detail
    assert "2001:db8:0:1::10" in event.detail
    assert "24 hours" in event.detail


@pytest.mark.django_db
def test_check_ipv6_only_ignores_short_single_offline_ipv4_and_self() -> None:
    now = T0 + timedelta(hours=30)

    # Seen for less than 24h.
    short = make_interface("02:00:5e:00:00:11", first_seen=now - timedelta(hours=23), last_seen=now)
    make_sighting(short, "2001:db8:0:1::11", first_seen=now - timedelta(hours=23), duration=timedelta(hours=23))

    # Seen only at a single timestamp (even with two IPv6 addresses).
    single = make_interface("02:00:5e:00:00:12", first_seen=now, last_seen=now)
    make_sighting(single, "2001:db8:0:1::12", first_seen=now)
    make_sighting(single, "fe80::12", first_seen=now)

    # Seen twice briefly more than 24h ago, offline since.
    offline = make_interface("02:00:5e:00:00:13", first_seen=T0, last_seen=T0 + timedelta(minutes=5))
    make_sighting(offline, "2001:db8:0:1::13", first_seen=T0, duration=timedelta(minutes=5))

    # Has IPv4 within the window.
    dual = make_interface("02:00:5e:00:00:14", first_seen=T0, last_seen=now)
    make_sighting(dual, "2001:db8:0:1::14", first_seen=T0, duration=timedelta(hours=30))
    make_sighting(dual, "192.0.2.14", first_seen=now - timedelta(hours=12))

    # Self interface is excluded.
    own = make_interface("02:00:5e:00:00:15", first_seen=T0, last_seen=now, is_self=True)
    make_sighting(own, "2001:db8:0:1::15", first_seen=T0, duration=timedelta(hours=30))

    assert events.check_ipv6_only(now=now) == []
    assert not Event.objects.exists()


@pytest.mark.django_db
def test_check_ipv6_only_raises_when_ipv4_is_older_than_window() -> None:
    now = T0 + timedelta(hours=30)
    iface = make_interface("02:00:5e:00:00:16", first_seen=T0, last_seen=now)
    make_sighting(iface, "2001:db8:0:1::16", first_seen=T0, duration=timedelta(hours=30))
    # Last IPv4 sighting is 25h ago (outside 24h window).
    make_sighting(iface, "192.0.2.16", first_seen=T0 + timedelta(hours=5))

    created = events.check_ipv6_only(now=now)
    assert len(created) == 1
    assert created[0].interface == iface


@pytest.mark.django_db
def test_check_ipv6_only_deduplication_and_rearise_after_ipv4_return() -> None:
    t1 = T0 + timedelta(hours=24)
    iface = make_interface("02:00:5e:00:00:17", first_seen=T0, last_seen=t1)
    make_sighting(iface, "2001:db8:0:1::17", first_seen=T0, duration=timedelta(hours=24))

    first = events.check_ipv6_only(now=t1)
    assert len(first) == 1
    # Unacknowledged event prevents duplicate.
    assert events.check_ipv6_only(now=t1 + timedelta(hours=1)) == []

    # Acknowledging silences re-alerts while still IPv6-only.
    first[0].acknowledged = True
    first[0].save(update_fields=["acknowledged"])
    assert events.check_ipv6_only(now=t1 + timedelta(hours=2)) == []

    # Interface regains IPv4 at t2, then stays IPv6-only for another 24h+ until t3.
    t2 = t1 + timedelta(hours=3)
    t3 = t2 + timedelta(hours=25)
    make_sighting(iface, "192.0.2.17", first_seen=t2)
    make_sighting(iface, "2001:db8:0:1::17", first_seen=t2, duration=t3 - t2)

    second = events.check_ipv6_only(now=t3)
    assert len(second) == 1
    assert Event.objects.filter(kind=Event.Kind.IPV6_ONLY, interface=iface).count() == 2


@pytest.mark.django_db
def test_check_ipv6_only_ignores_device_back_from_away() -> None:
    # Away for two days, then back with IPv6 seen before IPv4.
    back = T0 + timedelta(hours=72)
    iface = make_interface("02:00:5e:00:00:19", first_seen=T0, last_seen=back)
    make_sighting(iface, "fe80::19", first_seen=T0, duration=timedelta(hours=24))
    make_sighting(iface, "192.0.2.19", first_seen=T0, duration=timedelta(hours=24))
    make_sighting(iface, "fe80::19", first_seen=back)

    assert events.check_ipv6_only(now=back) == []


@pytest.mark.django_db
def test_check_ipv6_only_ignores_device_gone_since_window_start() -> None:
    now = T0 + timedelta(hours=30)
    iface = make_interface("02:00:5e:00:00:1a", first_seen=T0, last_seen=T0 + timedelta(hours=7))
    make_sighting(iface, "2001:db8:0:1::1a", first_seen=T0, duration=timedelta(hours=7))

    assert events.check_ipv6_only(now=now) == []


@pytest.mark.django_db
def test_check_ipv6_only_respects_custom_window_setting(settings: Settings) -> None:
    settings.NETRECON_IPV6_ONLY_WINDOW = timedelta(hours=2)
    iface = make_interface("02:00:5e:00:00:18", first_seen=T0, last_seen=T0 + timedelta(hours=2))
    make_sighting(iface, "2001:db8:0:1::18", first_seen=T0, duration=timedelta(hours=2))

    created = events.check_ipv6_only(now=T0 + timedelta(hours=2))
    assert len(created) == 1
    assert "2 hours" in created[0].detail


@pytest.mark.django_db
def test_check_source_failures_threshold_dedup_and_reset() -> None:
    def add_run(offset_minutes: int, status: ScanRun.Status, error: str = "") -> None:
        started = T0 + timedelta(minutes=offset_minutes)
        finished = None if status == ScanRun.Status.RUNNING else started + timedelta(seconds=5)
        ScanRun.objects.create(source="arp-scan", started=started, finished=finished, status=status, error=error)

    # 1 and 2 failures do not raise an event.
    add_run(1, ScanRun.Status.FAILED, "err 1")
    assert events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=1)) is None
    add_run(2, ScanRun.Status.FAILED, "err 2")
    assert events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=2)) is None

    # Running scan does not break the streak; 3rd failure raises an event.
    add_run(3, ScanRun.Status.FAILED, "err 3")
    add_run(4, ScanRun.Status.RUNNING)
    event = events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=3))
    assert event is not None
    assert event.kind == Event.Kind.COLLECTOR_ERROR
    assert event.detail == "arp-scan: failed 3 times in a row: err 3"

    # 4th failure with a different error does not create a duplicate while unacknowledged.
    add_run(5, ScanRun.Status.FAILED, "err 4")
    assert events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=5)) is None
    assert Event.objects.count() == 1

    # Acknowledge, then an OK run resets the streak.
    event.acknowledged = True
    event.save(update_fields=["acknowledged"])
    add_run(6, ScanRun.Status.OK)
    add_run(7, ScanRun.Status.FAILED, "err 5")
    add_run(8, ScanRun.Status.FAILED, "err 6")
    assert events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=8)) is None
    add_run(9, ScanRun.Status.FAILED, "err 7")
    second = events.check_source_failures("arp-scan", now=T0 + timedelta(minutes=9))
    assert second is not None
    assert second.detail == "arp-scan: failed 3 times in a row: err 7"


@pytest.mark.django_db
def test_host_with_ipv6_only_ips_never_raises_new_interface_or_ipv6_only_events() -> None:
    host_ips = [ipaddress.ip_address("2001:db8:0:1::1")]
    ingest.sync_host(["02:00:5e:00:00:01"], host_ips, now=T0)
    later = T0 + timedelta(hours=30)
    ingest.sync_host(["02:00:5e:00:00:01"], host_ips, now=later, gap=timedelta(hours=36))
    assert events.check_ipv6_only(now=later) == []
    assert not Event.objects.exists()
