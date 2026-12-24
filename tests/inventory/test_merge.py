import ipaddress
from datetime import timedelta

import pytest
from pytest_django.fixtures import Settings

from netrecon.collector.ingest import Observation, ingest
from netrecon.inventory.merge import can_split, merge_devices, order_devices_for_merge, split_interface, suggest_merges
from netrecon.inventory.models import (
    Activity,
    ActivityWatchTarget,
    AdbTarget,
    AiUsageSample,
    AiUsageTarget,
    Device,
    Event,
    Interface,
    MergeDismissal,
    Owner,
    ScanRequest,
)
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_owner, make_sighting

pytestmark = pytest.mark.django_db


def test_merge_two_devices_moves_interfaces_events_and_keeps_target_metadata() -> None:
    alex = make_owner("Alex")
    someone_else = make_owner("Someone else")
    target_iface = make_interface(
        "02:00:5e:00:00:01", first_seen=T0 + timedelta(hours=2), last_seen=T0 + timedelta(hours=3)
    )
    target = target_iface.device
    target.friendly_name = "Phone"
    target.owner = alex
    target.category = "phone"
    target.notes = "Existing note."
    target.ignored = True
    target.save()

    source_iface = make_interface("02:00:5e:00:00:02", first_seen=T0, last_seen=T0 + timedelta(hours=5))
    source = source_iface.device
    source.friendly_name = "Old Phone"
    source.owner = someone_else
    source.category = "tablet"
    source.notes = "Source note."
    source.save()
    sighting = make_sighting(source_iface, "192.0.2.10", first_seen=T0)
    fact = make_fact(source_iface, "mdns", "hostname", "phone.local", first_seen=T0)
    iface_event = Event.objects.create(kind=Event.Kind.NEW_INTERFACE, interface=source_iface, device=source, created=T0)
    device_event = Event.objects.create(kind=Event.Kind.IPV6_ONLY, interface=None, device=source, created=T0)
    activity = make_activity(source, subject="YouTube", start=T0, end=T0 + timedelta(minutes=10))

    source_pk = source.pk
    merge_time = T0 + timedelta(days=1)
    result = merge_devices(target, [source], actor="admin", now=merge_time)

    assert result.target.pk == target.pk
    assert result.merged_device_ids == (source_pk,)
    assert result.moved_macs == ("02:00:5e:00:00:02",)
    assert result.moved_events == 2
    assert result.moved_activities == 1

    assert not Device.objects.filter(pk=source_pk).exists()
    target.refresh_from_db()
    assert target.friendly_name == "Phone"
    assert target.owner == alex
    assert target.category == "phone"
    assert target.ignored is True
    assert target.first_seen == T0
    assert target.last_seen == T0 + timedelta(hours=5)
    assert target.notes.startswith("Existing note.\n2026-01-02 12:00 UTC: Merged ")
    assert f'Device {source_pk} ("Old Phone")' in target.notes
    assert "02:00:5e:00:00:02" in target.notes
    assert "by admin." in target.notes

    source_iface.refresh_from_db()
    assert source_iface.device_id == target.pk
    sighting.refresh_from_db()
    assert sighting.interface.device_id == target.pk
    fact.refresh_from_db()
    assert fact.interface.device_id == target.pk

    iface_event.refresh_from_db()
    device_event.refresh_from_db()
    activity.refresh_from_db()
    assert iface_event.device_id == target.pk
    assert device_event.device_id == target.pk
    assert activity.device_id == target.pk
    assert activity.attributed_to == alex
    assert activity.attributed_by == Activity.AttributedBy.RULE
    assert activity.attributed_at == merge_time
    assert activity.attribution_note == {"rule": "device_owner"}


def test_merge_attributes_moved_closed_activities_and_preserves_open_and_human() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    target = make_interface("02:00:5e:00:00:11").device
    target.owner = alice
    target.save(update_fields=["owner"])

    source = make_interface("02:00:5e:00:00:12").device
    t1 = T0 + timedelta(minutes=10)
    closed = make_activity(source, subject="YouTube", start=T0, end=t1)
    ongoing = make_activity(source, subject="Netflix", start=t1, end=None)
    human = make_activity(
        source,
        subject="Spotify",
        start=T0 + timedelta(minutes=1),
        end=t1,
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=t1,
    )

    merge_time = T0 + timedelta(hours=1)
    merge_devices(target, [source], now=merge_time)

    closed.refresh_from_db()
    ongoing.refresh_from_db()
    human.refresh_from_db()
    assert (closed.attributed_to, closed.attributed_by, closed.attributed_at) == (
        alice,
        Activity.AttributedBy.RULE,
        merge_time,
    )
    assert ongoing.attribution is None
    assert (human.attributed_to, human.attributed_by) == (bob, Activity.AttributedBy.HUMAN)


def test_merge_three_devices_and_deduplicates_sources() -> None:
    d1 = make_interface("02:00:5e:00:00:01", first_seen=T0 + timedelta(hours=1)).device
    d2 = make_interface("02:00:5e:00:00:02", first_seen=T0).device
    d3 = make_interface("02:00:5e:00:00:03", first_seen=T0 + timedelta(hours=4)).device
    d2_pk, d3_pk = d2.pk, d3.pk

    result = merge_devices(d1, [d2, d3, d2], now=T0 + timedelta(days=1))

    assert result.merged_device_ids == (d2_pk, d3_pk)
    assert result.moved_macs == ("02:00:5e:00:00:02", "02:00:5e:00:00:03")
    assert set(d1.interfaces.values_list("mac", flat=True)) == {
        "02:00:5e:00:00:01",
        "02:00:5e:00:00:02",
        "02:00:5e:00:00:03",
    }
    assert not Device.objects.filter(pk__in=[d2_pk, d3_pk]).exists()
    d1.refresh_from_db()
    assert d1.first_seen == T0
    assert d1.last_seen == T0 + timedelta(hours=4)


def test_merge_empty_devices_recomputes_fallback_timestamps() -> None:
    empty_target = Device.objects.create(first_seen=T0 + timedelta(hours=2), last_seen=T0 + timedelta(hours=3))
    empty_source = Device.objects.create(first_seen=T0, last_seen=T0 + timedelta(hours=6))

    result = merge_devices(empty_target, [empty_source], now=T0 + timedelta(days=1))

    assert result.moved_macs == ()
    empty_target.refresh_from_db()
    assert empty_target.first_seen == T0
    assert empty_target.last_seen == T0 + timedelta(hours=6)


def test_merge_into_empty_target_uses_moved_interface_timestamps() -> None:
    empty_target = Device.objects.create(
        friendly_name="Named placeholder",
        first_seen=T0 + timedelta(days=10),
        last_seen=T0 + timedelta(days=10),
    )
    source_iface = make_interface("02:00:5e:00:00:01", first_seen=T0, last_seen=T0 + timedelta(hours=2))

    merge_devices(empty_target, [source_iface.device], now=T0 + timedelta(days=11))

    empty_target.refresh_from_db()
    assert empty_target.first_seen == T0
    assert empty_target.last_seen == T0 + timedelta(hours=2)
    assert list(empty_target.interfaces.values_list("mac", flat=True)) == ["02:00:5e:00:00:01"]


def test_merge_validation_errors() -> None:
    d1 = make_interface("02:00:5e:00:00:01").device
    d2 = make_interface("02:00:5e:00:00:02").device

    with pytest.raises(ValueError, match="At least one source"):
        merge_devices(d1, [])

    with pytest.raises(ValueError, match="Target device cannot also be in sources"):
        merge_devices(d1, [d1, d2])

    missing = Device(pk=999999, first_seen=T0, last_seen=T0)
    with pytest.raises(Device.DoesNotExist):
        merge_devices(d1, [missing])


def test_split_interface_creates_new_device_repoints_events_and_recomputes_timestamps() -> None:
    alex = make_owner("Alex")
    device = Device.objects.create(
        friendly_name="Laptop",
        owner=alex,
        category="computer",
        notes="Original note.",
        first_seen=T0,
        last_seen=T0 + timedelta(days=2),
    )
    old_iface = make_interface("02:00:5e:00:00:01", device=device, first_seen=T0, last_seen=T0 + timedelta(hours=1))
    online_iface = make_interface(
        "02:00:5e:00:00:02",
        device=device,
        first_seen=T0 + timedelta(days=1),
        last_seen=T0 + timedelta(days=2),
    )
    moved_event = Event.objects.create(
        kind=Event.Kind.NEW_INTERFACE, interface=online_iface, device=device, created=T0 + timedelta(days=1)
    )
    kept_iface_event = Event.objects.create(
        kind=Event.Kind.NEW_INTERFACE, interface=old_iface, device=device, created=T0
    )
    kept_device_event = Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, interface=None, device=device, created=T0)
    kept_activity = make_activity(device, subject="Netflix", start=T0, end=T0 + timedelta(minutes=30))

    split_time = T0 + timedelta(days=2, minutes=5)
    result = split_interface(online_iface, actor="admin", now=split_time)

    assert result.source_device.pk == device.pk
    assert result.new_device.pk != device.pk
    assert result.interface.pk == online_iface.pk
    assert result.moved_events == 1

    device.refresh_from_db()
    assert device.first_seen == T0
    assert device.last_seen == T0 + timedelta(hours=1)
    assert not device.is_online(now=split_time)
    assert device.notes.startswith("Original note.\n2026-01-03 12:05 UTC: Split interface 02:00:5e:00:00:02 into ")
    assert "by admin." in device.notes

    new_device = result.new_device
    new_device.refresh_from_db()
    assert new_device.friendly_name == ""
    assert new_device.owner is None
    assert new_device.first_seen == T0 + timedelta(days=1)
    assert new_device.last_seen == T0 + timedelta(days=2)
    assert new_device.is_online(now=split_time)
    assert f'Split interface 02:00:5e:00:00:02 from Device {device.pk} ("Laptop") by admin.' in new_device.notes

    online_iface.refresh_from_db()
    assert online_iface.device_id == new_device.pk
    moved_event.refresh_from_db()
    kept_iface_event.refresh_from_db()
    kept_device_event.refresh_from_db()
    kept_activity.refresh_from_db()
    assert moved_event.device_id == new_device.pk
    assert kept_iface_event.device_id == device.pk
    assert kept_device_event.device_id == device.pk
    assert kept_activity.device_id == device.pk


def test_split_single_interface_raises() -> None:
    iface = make_interface("02:00:5e:00:00:01")
    with pytest.raises(ValueError, match="Cannot split the only interface"):
        split_interface(iface)


def test_ingest_after_merge_and_split_updates_owning_device() -> None:
    iface_a = make_interface("02:00:5e:00:00:01", first_seen=T0)
    iface_b = make_interface("02:00:5e:00:00:02", first_seen=T0)
    target = iface_a.device

    merge_devices(target, [iface_b.device], now=T0 + timedelta(minutes=10))

    later = T0 + timedelta(hours=2)
    ingest(
        [
            Observation(
                mac="02:00:5e:00:00:02",
                source="arp_scan",
                seen=later,
                address=ipaddress.ip_address("192.0.2.20"),
            )
        ],
        gap=timedelta(minutes=30),
    )
    target.refresh_from_db()
    assert target.last_seen == later
    assert Device.objects.count() == 1

    split_result = split_interface(Interface.objects.get(mac="02:00:5e:00:00:02"), now=later + timedelta(minutes=1))
    even_later = later + timedelta(hours=3)
    ingest(
        [
            Observation(
                mac="02:00:5e:00:00:02",
                source="arp_scan",
                seen=even_later,
                address=ipaddress.ip_address("192.0.2.21"),
            )
        ],
        gap=timedelta(minutes=30),
    )

    target.refresh_from_db()
    split_result.new_device.refresh_from_db()
    assert target.last_seen == T0
    assert split_result.new_device.last_seen == even_later


def test_suggest_merges_groups_normalised_hostnames_and_filters_noise() -> None:
    # Matching pair with different casing and trailing dot; named device should be suggested_target.
    unnamed_early = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(unnamed_early, "mdns", "hostname", "Laptop.local.")
    named_later = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=2))
    named_later.device.friendly_name = "Work Laptop"
    named_later.device.save()
    make_fact(named_later, "mdns", "hostname", "  laptop.local  ")

    # Ignored device sharing the same hostname is excluded.
    ignored_iface = make_interface("02:00:5e:00:00:03", first_seen=T0)
    ignored_iface.device.ignored = True
    ignored_iface.device.save()
    make_fact(ignored_iface, "mdns", "hostname", "laptop.local")

    # Already merged multi-interface device should not produce a suggestion.
    already_merged = make_interface("02:00:5e:00:00:04", first_seen=T0).device
    already_merged_2 = make_interface("02:00:5e:00:00:05", device=already_merged, first_seen=T0)
    make_fact(already_merged.interfaces.get(mac="02:00:5e:00:00:04"), "mdns", "hostname", "printer.local")
    make_fact(already_merged_2, "mdns", "hostname", "printer.local")

    # Generic hostnames and non-hostname facts are ignored.
    for mac in ("02:00:5e:00:00:06", "02:00:5e:00:00:07"):
        iface = make_interface(mac, first_seen=T0)
        make_fact(iface, "mdns", "hostname", "localhost")
        make_fact(iface, "mdns", "hostname", "localhost.local.")
        make_fact(iface, "mdns", "model", "ExampleModel")
        make_fact(iface, "mdns", "service", "_hap._tcp")

    suggestions = suggest_merges()
    assert len(suggestions) == 1
    suggestion = suggestions[0]
    assert suggestion.hostname == "laptop"
    assert suggestion.suggested_target.pk == named_later.device.pk
    assert [device.pk for device in suggestion.devices] == [named_later.device.pk, unnamed_early.device.pk]


def test_this_machine_is_the_merge_target_and_keeps_its_own_macs(settings: Settings) -> None:
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    host = make_interface("02:00:5e:00:00:01", is_self=True, first_seen=T0 + timedelta(days=1))
    collector = make_interface("02:00:5e:00:00:f8", is_self=True, device=host.device)
    phone = make_interface("02:00:5e:00:00:33")
    phone.device.friendly_name = "Phone"
    phone.device.save()

    assert order_devices_for_merge([phone.device, host.device])[0] == host.device
    with pytest.raises(ValueError, match="Cannot merge this machine into another device"):
        merge_devices(phone.device, [host.device])
    assert not can_split(host)
    assert not can_split(collector)

    merge_devices(host.device, [phone.device])
    phone.refresh_from_db()
    assert can_split(phone)
    with pytest.raises(ValueError, match="Cannot split 02:00:5e:00:00:f8 from this machine"):
        split_interface(collector)
    split_interface(phone)


def test_suggest_merges_matches_mdns_and_wsd_hostnames() -> None:
    wired = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(wired, "wsd", "hostname", "DESK-PC")
    wireless = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(wireless, "mdns", "hostname", "desk-pc.local.")

    [suggestion] = suggest_merges()
    assert suggestion.hostname == "desk-pc"
    assert {device.pk for device in suggestion.devices} == {wired.device.pk, wireless.device.pk}


def test_unshared_tuya_id_and_blank_hassh_are_excluded_from_evidence() -> None:
    first = make_interface("02:00:5e:00:00:01", first_seen=T0)
    second = make_interface("02:00:5e:00:00:02", first_seen=T0)
    make_fact(first, "tuya", "device_id", "only-one")
    make_fact(first, "ssh", "hassh", "  ")
    for iface in (first, second):
        make_fact(iface, "mdns", "hostname", "example.local")

    [suggestion] = suggest_merges()
    assert suggestion.evidence[first.device_id] == ["hostname from mdns: example.local"]


def test_suggest_merges_leaves_out_dismissed_unless_asked() -> None:
    for mac in ("02:00:5e:00:00:01", "02:00:5e:00:00:02"):
        make_fact(make_interface(mac, first_seen=T0), "mdns", "hostname", "tablet.local")
    [suggestion] = suggest_merges()
    MergeDismissal.objects.create(digest=suggestion.digest)

    assert suggest_merges() == []
    [dismissed] = suggest_merges(include_dismissed=True)
    assert dismissed.digest == suggestion.digest
    assert dismissed.dismissed_at is not None


def test_suggest_merges_ignores_default_device_names() -> None:
    for index, (source, key, value) in enumerate(
        (
            ("lockdownd", "friendly_name", "iPhone"),
            ("lockdownd", "friendly_name", "iPhone"),
            ("mdns", "hostname", "Android.local"),
            ("netbios", "hostname", "ANDROID"),
            ("wsd", "hostname", "MacBook Air"),
            ("lockdownd", "friendly_name", "macbook_air"),
        )
    ):
        make_fact(make_interface(f"02:00:5e:00:00:{index + 1:02x}", first_seen=T0), source, key, value)

    assert suggest_merges() == []


def test_suggest_merges_matches_lockdownd_device_names() -> None:
    first = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(first, "lockdownd", "friendly_name", "Example iPhone")
    rotated = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(rotated, "lockdownd", "friendly_name", "example iphone")
    # Other sources' friendly names aren't unique enough to suggest merges.
    for mac in ("02:00:5e:00:00:03", "02:00:5e:00:00:04"):
        make_fact(make_interface(mac, first_seen=T0), "ssdp", "friendly_name", "Living Room TV")

    [suggestion] = suggest_merges()
    assert suggestion.hostname == "example iphone"
    assert {device.pk for device in suggestion.devices} == {first.device.pk, rotated.device.pk}


def test_suggest_merges_ignores_address_and_passive_hostnames() -> None:
    wired = make_interface("02:00:5e:00:00:01", first_seen=T0)
    for source in ("rdns", "passive", "nmap"):
        make_fact(wired, source, "hostname", "desk-pc.lan")
    wireless = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(wireless, "mdns", "hostname", "desk-pc.local.")
    for mac in ("02:00:5e:00:00:03", "02:00:5e:00:00:04"):
        make_fact(make_interface(mac, first_seen=T0), "rdns", "hostname", "192.0.2.30")

    assert suggest_merges() == []


def test_suggest_merges_matches_ssh_host_keys_and_deduplicates() -> None:
    fp_ed = "SHA256:WNMKg0xL3CHSLb/yLmBK0TGMvymMSKnixtAQ+rTLG54"
    fp_rsa = "SHA256:98kuxU4tQOT5yWNzCb8+7y/BTh2yGeSA8t1DKY/3N68"

    # Two interfaces on different devices sharing multiple SSH host keys -> one suggestion (ed25519 preferred).
    wired = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(wired, "ssh", "hostkey_ed25519", fp_ed)
    make_fact(wired, "ssh", "hostkey_rsa", fp_rsa)
    wireless = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(wireless, "ssh", "hostkey_ed25519", fp_ed)
    make_fact(wireless, "ssh", "hostkey_rsa", fp_rsa)

    # Ignored device sharing the same host key is excluded.
    ignored = make_interface("02:00:5e:00:00:03", first_seen=T0)
    ignored.device.ignored = True
    ignored.device.save()
    make_fact(ignored, "ssh", "hostkey_ed25519", fp_ed)

    # Already-merged device with two interfaces sharing a host key produces no suggestion.
    merged_a = make_interface("02:00:5e:00:00:04", first_seen=T0)
    merged_b = make_interface("02:00:5e:00:00:05", device=merged_a.device, first_seen=T0)
    make_fact(merged_a, "ssh", "hostkey_ed25519", "SHA256:C+9ABn9xP7o5Bn8SY/OT4bXbKrEzS/G+uW6ACtUjmWY")
    make_fact(merged_b, "ssh", "hostkey_ed25519", "SHA256:C+9ABn9xP7o5Bn8SY/OT4bXbKrEzS/G+uW6ACtUjmWY")

    # Devices sharing both a hostname and an SSH host key produce only the hostname suggestion.
    both_a = make_interface("02:00:5e:00:00:06", first_seen=T0)
    both_b = make_interface("02:00:5e:00:00:07", first_seen=T0 + timedelta(hours=1))
    make_fact(both_a, "mdns", "hostname", "server.local")
    make_fact(both_b, "mdns", "hostname", "server.local")
    make_fact(both_a, "ssh", "hostkey_ed25519", "SHA256:Ei4ouFnzux7NSEpVRaF7GuS41uGsXNlYGUCpa8yA/Mk")
    make_fact(both_b, "ssh", "hostkey_ed25519", "SHA256:Ei4ouFnzux7NSEpVRaF7GuS41uGsXNlYGUCpa8yA/Mk")

    suggestions = suggest_merges()
    assert [(s.hostname, {d.pk for d in s.devices}) for s in suggestions] == [
        ("server", {both_a.device.pk, both_b.device.pk}),
        (f"SSH host key {fp_ed}", {wired.device.pk, wireless.device.pk}),
    ]


def test_suggest_merges_matches_tuya_device_id_and_deduplicates() -> None:
    # Two devices sharing a Tuya device_id produce one suggestion.
    first = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(first, "tuya", "device_id", "bfexampledeviceid001")
    second = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(second, "tuya", "device_id", "bfexampledeviceid001")

    # Ignored device sharing the same device_id is excluded.
    ignored = make_interface("02:00:5e:00:00:03", first_seen=T0)
    ignored.device.ignored = True
    ignored.device.save()
    make_fact(ignored, "tuya", "device_id", "bfexampledeviceid001")

    # Empty/whitespace device_id is ignored.
    for mac in ("02:00:5e:00:00:04", "02:00:5e:00:00:05"):
        make_fact(make_interface(mac, first_seen=T0), "tuya", "device_id", "   ")

    # Devices already matched by hostname are not duplicated by Tuya device_id.
    both_a = make_interface("02:00:5e:00:00:06", first_seen=T0)
    both_b = make_interface("02:00:5e:00:00:07", first_seen=T0 + timedelta(hours=1))
    make_fact(both_a, "mdns", "hostname", "plug.local")
    make_fact(both_b, "mdns", "hostname", "plug.local")
    make_fact(both_a, "tuya", "device_id", "bfexampledeviceid002")
    make_fact(both_b, "tuya", "device_id", "bfexampledeviceid002")

    suggestions = suggest_merges()
    assert [(s.hostname, {d.pk for d in s.devices}) for s in suggestions] == [
        ("plug", {both_a.device.pk, both_b.device.pk}),
        ("Tuya device bfexampledeviceid001", {first.device.pk, second.device.pk}),
    ]


def test_suggest_merges_ignores_dhcp_option_81_hostname() -> None:
    wired = make_interface("02:00:5e:00:00:01", first_seen=T0)
    make_fact(wired, "dhcp", "hostname", "win-box")
    make_fact(wired, "dhcp", "fqdn", "win-box.home.lan")
    wireless = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    make_fact(wireless, "mdns", "hostname", "win-box.local")

    assert suggest_merges() == []


def test_merge_and_split_preserve_scan_requests() -> None:
    target_iface = make_interface("02:00:5e:00:00:01", first_seen=T0)
    source_iface = make_interface("02:00:5e:00:00:02", first_seen=T0 + timedelta(hours=1))
    req = ScanRequest.objects.create(
        source="nmap",
        target="192.0.2.20",
        device=source_iface.device,
        interface=source_iface,
        status=ScanRequest.Status.OK,
        created=T0,
    )

    merge_devices(target_iface.device, [source_iface.device], now=T0 + timedelta(hours=2))
    req.refresh_from_db()
    assert req.device_id == target_iface.device.pk
    assert req.interface_id == source_iface.pk

    split_result = split_interface(source_iface, now=T0 + timedelta(hours=3))
    req.refresh_from_db()
    assert req.device_id == split_result.new_device.pk
    assert req.interface_id == source_iface.pk


def test_merge_moves_activitywatch_targets() -> None:
    target = make_interface("02:00:5e:00:00:01").device
    source = make_interface("02:00:5e:00:00:02").device
    aw_target = ActivityWatchTarget.objects.create(device=source, os_user="alice", api_key="k")
    merge_devices(target, [source])
    aw_target.refresh_from_db()
    assert aw_target.device_id == target.pk


def test_merge_moves_ai_usage_targets() -> None:
    target = make_interface("02:00:5e:00:00:01").device
    source = make_interface("02:00:5e:00:00:02").device
    ai_target = AiUsageTarget.objects.create(device=source, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    merge_devices(target, [source])
    ai_target.refresh_from_db()
    assert ai_target.device_id == target.pk


def test_merge_folds_duplicate_ai_usage_targets() -> None:
    target = make_interface("02:00:5e:00:00:01").device
    source = make_interface("02:00:5e:00:00:02").device
    other = make_interface("02:00:5e:00:00:03").device
    kept = AiUsageTarget.objects.create(device=target, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    duplicate = AiUsageTarget.objects.create(device=source, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    second = AiUsageTarget.objects.create(device=other, os_user="bob", tool=AiUsageTarget.Tool.CLAUDE)
    third = AiUsageTarget.objects.create(device=source, os_user="bob", tool=AiUsageTarget.Tool.CLAUDE)
    AiUsageSample.objects.create(target=duplicate, taken_at=T0)
    AiUsageSample.objects.create(target=third, taken_at=T0)
    merge_devices(target, [source, other])
    assert not AiUsageTarget.objects.filter(pk=duplicate.pk).exists()
    assert AiUsageSample.objects.filter(target=kept).count() == 1
    assert set(AiUsageTarget.objects.values_list("device_id", "os_user")) == {(target.pk, "alice"), (target.pk, "bob")}
    survivor = AiUsageTarget.objects.get(os_user="bob")
    assert survivor.pk in (second.pk, third.pk)
    assert AiUsageSample.objects.filter(target=survivor).count() == 1


@pytest.mark.django_db
def test_merge_moves_adb_target() -> None:
    target = make_interface("02:00:5e:00:00:01").device
    first = make_interface("02:00:5e:00:00:02").device
    second = make_interface("02:00:5e:00:00:03").device
    moved = AdbTarget.objects.create(device=first, transport=AdbTarget.Transport.TCP)
    AdbTarget.objects.create(device=second, transport=AdbTarget.Transport.TLS)
    merge_devices(target, [first, second])
    assert AdbTarget.objects.get().pk == moved.pk
    moved.refresh_from_db()
    assert moved.device_id == target.pk

    # One that's already there is kept.
    other = make_interface("02:00:5e:00:00:04").device
    AdbTarget.objects.create(device=other, transport=AdbTarget.Transport.TLS)
    merge_devices(target, [other])
    assert AdbTarget.objects.get().pk == moved.pk
