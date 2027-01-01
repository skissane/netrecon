import importlib
from datetime import UTC, datetime, timedelta

import pytest
from django.apps import apps
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models import ProtectedError
from django.test import Client
from django.urls import reverse
from pytest_django.fixtures import Settings

from netrecon.inventory.models import (
    HEARTBEAT_MAX_AGE,
    Activity,
    ActivityWatchTarget,
    AddressSighting,
    CollectorHeartbeat,
    Device,
    Event,
    Fact,
    Interface,
    Owner,
    ScanRequest,
    ScanRun,
    SourceSchedule,
    heartbeat_is_fresh,
    online_devices_q,
)

pytestmark = pytest.mark.django_db

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.fixture
def interface() -> Interface:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    return Interface.objects.create(mac="02:00:5e:00:00:14", device=device, first_seen=T0, last_seen=T0)


def test_str(interface: Interface) -> None:
    device = interface.device
    assert str(Owner(name="Alice")) == "Alice"
    assert str(device) == f"Device {device.pk}"
    device.friendly_name = "Printer"
    assert str(device) == "Printer"
    assert str(interface) == "02:00:5e:00:00:14"
    sighting = AddressSighting(interface=interface, address="192.0.2.20")
    assert str(sighting) == "192.0.2.20"
    assert str(Fact(key="hostname", value="printer")) == "hostname=printer"
    assert str(ScanRun(source="neigh", started=T0)) == "neigh at 2026-01-01 12:00:00"
    assert str(Event(kind=Event.Kind.COLLECTOR_ERROR, created=T0)) == "Collector error at 2026-01-01 12:00:00"
    assert str(CollectorHeartbeat(last_alive=T0)) == "Collector last alive at 2026-01-01 12:00:00"
    assert str(SourceSchedule(source="neigh", interval=timedelta(minutes=1), updated_at=T0)) == "neigh (idle)"
    assert (
        str(SourceSchedule(source="passive", interval=timedelta(minutes=1), running=True, updated_at=T0))
        == "passive (running)"
    )
    assert str(ScanRequest(source="arp-scan", created=T0)) == "arp-scan: pending"
    assert (
        str(ScanRequest(source="nmap", target="192.0.2.10", outcome=ScanRequest.Outcome.TRIGGERED, created=T0))
        == "nmap (192.0.2.10): triggered"
    )
    assert (
        str(ScanRequest(source="nmap", target="192.0.2.10", status=ScanRequest.Status.OK, created=T0))
        == "nmap (192.0.2.10): ok"
    )
    assert (
        str(Activity(device=device, source=Activity.Source.CAST, subject="YouTube", start=T0))
        == "Printer [cast] YouTube at 2026-01-01 12:00:00"
    )
    assert str(Activity(device=device, source=Activity.Source.AW, start=T0)) == "Printer [aw] at 2026-01-01 12:00:00"


def test_scan_request_duration() -> None:
    pending = ScanRequest(source="nmap", target="192.0.2.20", created=T0)
    assert pending.duration(T0 + timedelta(seconds=5)) is None
    assert pending.duration_label(T0 + timedelta(seconds=5)) == "—"

    running = ScanRequest(source="nmap", target="192.0.2.20", status=ScanRequest.Status.RUNNING, started=T0, created=T0)
    assert running.duration(T0 + timedelta(seconds=12)) == timedelta(seconds=12)
    assert running.duration_label(T0 + timedelta(seconds=12)) == "12s (running)"

    finished = ScanRequest(
        source="nmap",
        target="192.0.2.20",
        status=ScanRequest.Status.OK,
        started=T0,
        finished=T0 + timedelta(seconds=4.5),
        created=T0,
    )
    assert finished.duration(T0 + timedelta(minutes=5)) == timedelta(seconds=4.5)
    assert finished.duration_label(T0 + timedelta(minutes=5)) == "4.5s"


def test_activity_duration_and_label(interface: Interface) -> None:
    closed = Activity(
        device=interface.device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=T0 + timedelta(minutes=5, seconds=12),
    )
    assert closed.duration(T0 + timedelta(hours=1)) == timedelta(minutes=5, seconds=12)
    assert closed.duration_label(T0 + timedelta(hours=1)) == "5m 12s"

    ongoing = Activity(device=interface.device, source=Activity.Source.CAST, subject="YouTube", start=T0, end=None)
    assert ongoing.duration(T0 + timedelta(minutes=2, seconds=30)) == timedelta(minutes=2, seconds=30)
    assert ongoing.duration_label(T0 + timedelta(minutes=2, seconds=30)) == "2m 30s (ongoing)"

    skewed = Activity(
        device=interface.device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=T0 - timedelta(seconds=10),
    )
    assert skewed.duration() == timedelta(0)
    assert skewed.duration_label() == "0s"


def test_activity_source_key_uniqueness(interface: Interface) -> None:
    device = interface.device
    other_device = Device.objects.create(first_seen=T0, last_seen=T0)

    # Multiple NULL source_keys are allowed (used by Cast).
    Activity.objects.create(device=device, source=Activity.Source.CAST, subject="YouTube", start=T0, source_key=None)
    Activity.objects.create(
        device=device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0 + timedelta(minutes=1),
        source_key=None,
    )

    # Non-null source_key is unique per (device, source, subject, source_key).
    Activity.objects.create(
        device=device,
        source=Activity.Source.AW,
        subject="alice:aw-watcher-window",
        start=T0,
        source_key="evt-1",
    )
    # Same source_key on another subject or another device is allowed.
    Activity.objects.create(
        device=device,
        source=Activity.Source.AW,
        subject="alice:aw-watcher-afk",
        start=T0,
        source_key="evt-1",
    )
    Activity.objects.create(
        device=other_device,
        source=Activity.Source.AW,
        subject="alice:aw-watcher-window",
        start=T0,
        source_key="evt-1",
    )
    with pytest.raises(IntegrityError):
        Activity.objects.create(
            device=device,
            source=Activity.Source.AW,
            subject="alice:aw-watcher-window",
            start=T0 + timedelta(minutes=1),
            source_key="evt-1",
        )


def test_migration_sets_status_of_handled_requests() -> None:
    migration = importlib.import_module("netrecon.inventory.migrations.0008_scan_request_on_demand")
    triggered = ScanRequest.objects.create(
        source="neigh", created=T0, handled=T0, outcome=ScanRequest.Outcome.TRIGGERED
    )
    ignored = ScanRequest.objects.create(source="neigh", created=T0, handled=T0, outcome=ScanRequest.Outcome.IGNORED)
    pending = ScanRequest.objects.create(source="neigh", created=T0)
    migration.set_handled_status(apps, None)
    statuses = [ScanRequest.objects.get(pk=r.pk).status for r in (triggered, ignored, pending)]
    assert statuses == [ScanRequest.Status.OK, ScanRequest.Status.IGNORED, ScanRequest.Status.PENDING]


def test_scan_run_duration() -> None:
    finished = ScanRun(source="neigh", started=T0, finished=T0 + timedelta(seconds=3.5), status=ScanRun.Status.OK)
    assert finished.duration(T0 + timedelta(minutes=5)) == timedelta(seconds=3.5)

    running = ScanRun(source="neigh", started=T0, finished=None, status=ScanRun.Status.RUNNING)
    assert running.duration(T0 + timedelta(seconds=12)) == timedelta(seconds=12)

    unfinished_failed = ScanRun(source="neigh", started=T0, finished=None, status=ScanRun.Status.FAILED)
    assert unfinished_failed.duration(T0 + timedelta(seconds=12)) is None

    skewed = ScanRun(source="neigh", started=T0, finished=T0 - timedelta(seconds=2), status=ScanRun.Status.OK)
    assert skewed.duration() == timedelta(0)


def test_raw_output_round_trip() -> None:
    scan = ScanRun.objects.create(source="neigh", started=T0)
    assert scan.get_raw_output() == ""
    scan.set_raw_output("[]\n" * 100)
    assert len(scan.raw_output) < 300
    scan.save()
    scan.refresh_from_db()
    assert scan.get_raw_output() == "[]\n" * 100
    scan.set_raw_output("")
    assert scan.raw_output == b""


def test_heartbeat_is_a_single_row() -> None:
    CollectorHeartbeat.objects.create(pk=1, last_alive=T0)
    with pytest.raises(IntegrityError):
        CollectorHeartbeat.objects.create(pk=2, last_alive=T0)


def test_owner_model_and_usual_people() -> None:
    alice = Owner.objects.create(name="Alice")
    assert alice.kind == Owner.Kind.PERSON
    assert alice.notes == ""

    with pytest.raises(IntegrityError), transaction.atomic():
        Owner.objects.create(name="Alice")

    bob = Owner.objects.create(name="Bob", kind=Owner.Kind.PERSON, notes="Works from home.")
    living_room = Owner.objects.create(name="Living Room", kind=Owner.Kind.ROOM)
    living_room.usual_people.set([alice, bob])

    assert list(living_room.usual_people.all()) == [alice, bob]
    assert list(alice.usual_rooms.all()) == [living_room]
    assert list(alice.usual_people.all()) == []

    device = Device.objects.create(owner=alice, first_seen=T0, last_seen=T0)
    alice.delete()
    device.refresh_from_db()
    assert device.owner is None


@pytest.mark.django_db(transaction=True)
def test_migration_0013_owner() -> None:
    executor = MigrationExecutor(connection)
    before: list[tuple[str, str]] = [("inventory", "0012_upgraderun")]
    after: list[tuple[str, str]] = [("inventory", "0013_owner")]

    executor.migrate(before)
    try:
        old_apps = executor.loader.project_state(before).apps
        OldDevice = old_apps.get_model("inventory", "Device")
        blank = OldDevice.objects.create(owner="", first_seen=T0, last_seen=T0)
        spaces = OldDevice.objects.create(owner="   ", first_seen=T0, last_seen=T0)
        alice1 = OldDevice.objects.create(owner="Alice", first_seen=T0, last_seen=T0)
        alice2 = OldDevice.objects.create(owner=" Alice ", first_seen=T0, last_seen=T0)
        bob = OldDevice.objects.create(owner="Bob", first_seen=T0, last_seen=T0)

        executor.loader.build_graph()
        executor.migrate(after)

        new_apps = executor.loader.project_state(after).apps
        NewDevice = new_apps.get_model("inventory", "Device")
        NewOwner = new_apps.get_model("inventory", "Owner")

        owners = list(NewOwner.objects.order_by("name").values_list("name", "kind"))
        assert owners == [("Alice", "person"), ("Bob", "person")]
        alice_owner = NewOwner.objects.get(name="Alice")
        bob_owner = NewOwner.objects.get(name="Bob")

        assert NewDevice.objects.get(pk=blank.pk).owner_id is None
        assert NewDevice.objects.get(pk=spaces.pk).owner_id is None
        assert NewDevice.objects.get(pk=alice1.pk).owner_id == alice_owner.pk
        assert NewDevice.objects.get(pk=alice2.pk).owner_id == alice_owner.pk
        assert NewDevice.objects.get(pk=bob.pk).owner_id == bob_owner.pk

        executor.loader.build_graph()
        executor.migrate(before)
        reverted_apps = executor.loader.project_state(before).apps
        RevertedDevice = reverted_apps.get_model("inventory", "Device")
        assert RevertedDevice.objects.get(pk=blank.pk).owner == ""
        assert RevertedDevice.objects.get(pk=spaces.pk).owner == ""
        assert RevertedDevice.objects.get(pk=alice1.pk).owner == "Alice"
        assert RevertedDevice.objects.get(pk=alice2.pk).owner == "Alice"
        assert RevertedDevice.objects.get(pk=bob.pk).owner == "Bob"
    finally:
        executor.loader.build_graph()
        executor.migrate(executor.loader.graph.leaf_nodes())


def test_activity_attribution_valid_states(interface: Interface) -> None:
    device = interface.device
    alice = Owner.objects.create(name="Alice", kind=Owner.Kind.PERSON)
    household = Owner.objects.create(name="Household", kind=Owner.Kind.HOUSEHOLD)

    unattributed = Activity(device=device, source=Activity.Source.CAST, subject="YouTube", start=T0)
    unattributed.full_clean()
    unattributed.save()

    for idx, (owner, by, note) in enumerate(
        [
            (alice, Activity.AttributedBy.HUMAN, None),
            (alice, Activity.AttributedBy.AI, {"confidence": 0.9, "reason": "viewing pattern"}),
            (household, Activity.AttributedBy.RULE, {"reason": "shared TV"}),
            (None, Activity.AttributedBy.HUMAN, None),
            (None, Activity.AttributedBy.AI, {"confidence": 0.2, "reason": "ambiguous"}),
        ],
        start=1,
    ):
        activity = Activity(
            device=device, source=Activity.Source.CAST, subject="YouTube", start=T0 + timedelta(minutes=idx)
        )
        activity.attribute_to(owner, by=by, at=T0, note=note)
        activity.full_clean()
        activity.save()
        activity.refresh_from_db()
        expected_outcome = Activity.Attribution.OWNER if owner is not None else Activity.Attribution.UNKNOWN
        assert activity.attribution == expected_outcome
        assert activity.attributed_to == owner
        assert activity.attributed_by == by
        assert activity.attributed_at == T0
        assert activity.attribution_note == note

    # Default timestamp uses UTC now, and clear_attribution resets all five fields.
    helper_row = Activity(device=device, source=Activity.Source.CAST, subject="YouTube", start=T0 + timedelta(hours=1))
    helper_row.attribute_to(alice, by=Activity.AttributedBy.RULE, note={"reason": "single-user device"})
    assert helper_row.attributed_at is not None
    assert helper_row.attributed_at.tzinfo == UTC
    helper_row.full_clean()
    helper_row.save()

    helper_row.clear_attribution()
    helper_row.full_clean()
    helper_row.save()
    cleared = Activity.objects.get(pk=helper_row.pk)
    assert (
        cleared.attributed_to,
        cleared.attribution,
        cleared.attributed_by,
        cleared.attributed_at,
        cleared.attribution_note,
    ) == (None, None, None, None, None)


def test_activity_attribution_invalid_states_rejected(interface: Interface) -> None:
    device = interface.device
    alice = Owner.objects.create(name="Alice", kind=Owner.Kind.PERSON)

    invalid_cases: list[dict[str, object]] = [
        {
            "attribution": Activity.Attribution.OWNER,
            "attributed_to": None,
            "attributed_by": Activity.AttributedBy.HUMAN,
            "attributed_at": T0,
        },
        {
            "attribution": Activity.Attribution.UNKNOWN,
            "attributed_to": alice,
            "attributed_by": Activity.AttributedBy.HUMAN,
            "attributed_at": T0,
        },
        {
            "attribution": Activity.Attribution.OWNER,
            "attributed_to": alice,
            "attributed_by": None,
            "attributed_at": T0,
        },
        {
            "attribution": Activity.Attribution.OWNER,
            "attributed_to": alice,
            "attributed_by": Activity.AttributedBy.HUMAN,
            "attributed_at": None,
        },
        {
            "attribution": None,
            "attributed_to": alice,
            "attributed_by": None,
            "attributed_at": None,
        },
        {
            "attribution": None,
            "attributed_to": None,
            "attributed_by": Activity.AttributedBy.RULE,
            "attributed_at": T0,
        },
        {
            "attribution": None,
            "attributed_to": None,
            "attributed_by": None,
            "attributed_at": None,
            "attribution_note": {"reason": "stale"},
        },
        {
            "attribution": "",
            "attributed_to": alice,
            "attributed_by": Activity.AttributedBy.HUMAN,
            "attributed_at": T0,
        },
        {
            "attribution": Activity.Attribution.OWNER,
            "attributed_to": alice,
            "attributed_by": "",
            "attributed_at": T0,
        },
    ]

    for idx, fields in enumerate(invalid_cases):
        activity = Activity(
            device=device,
            source=Activity.Source.CAST,
            subject="YouTube",
            start=T0 + timedelta(minutes=idx),
            **fields,
        )
        with pytest.raises(ValidationError):
            activity.full_clean()
        with pytest.raises(IntegrityError), transaction.atomic():
            activity.save()


def test_activity_attribution_rejects_room_owner(interface: Interface) -> None:
    room = Owner.objects.create(name="Living Room", kind=Owner.Kind.ROOM)
    activity = Activity(
        device=interface.device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        attribution=Activity.Attribution.OWNER,
        attributed_to=room,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )
    with pytest.raises(ValidationError) as exc_info:
        activity.full_clean()
    assert "attributed_to" in exc_info.value.message_dict

    with pytest.raises(ValidationError) as helper_exc:
        Activity(device=interface.device, source=Activity.Source.CAST, subject="YouTube", start=T0).attribute_to(
            room, by=Activity.AttributedBy.HUMAN
        )
    assert "attributed_to" in helper_exc.value.message_dict

    with pytest.raises(ValidationError) as bad_by_exc:
        Activity(device=interface.device, source=Activity.Source.CAST, subject="YouTube", start=T0).attribute_to(
            None, by="invalid"
        )
    assert "attributed_by" in bad_by_exc.value.message_dict


def test_owner_delete_protected_when_activities_attributed(interface: Interface) -> None:
    alice = Owner.objects.create(name="Alice", kind=Owner.Kind.PERSON)
    activity = Activity(device=interface.device, source=Activity.Source.CAST, subject="YouTube", start=T0)
    activity.attribute_to(alice, by=Activity.AttributedBy.HUMAN, at=T0)
    activity.save()

    with pytest.raises(ProtectedError):
        alice.delete()

    activity.clear_attribution()
    activity.save()
    alice.delete()
    assert not Owner.objects.filter(pk=alice.pk).exists()


@pytest.mark.django_db(transaction=True)
def test_migration_0014_activity_attribution() -> None:
    executor = MigrationExecutor(connection)
    before: list[tuple[str, str]] = [("inventory", "0013_owner")]
    after: list[tuple[str, str]] = [("inventory", "0014_activity_attribution")]

    executor.migrate(before)
    try:
        old_apps = executor.loader.project_state(before).apps
        OldDevice = old_apps.get_model("inventory", "Device")
        OldActivity = old_apps.get_model("inventory", "Activity")
        device = OldDevice.objects.create(first_seen=T0, last_seen=T0)
        row = OldActivity.objects.create(device=device, source="cast", subject="YouTube", start=T0)

        executor.loader.build_graph()
        executor.migrate(after)

        new_apps = executor.loader.project_state(after).apps
        NewActivity = new_apps.get_model("inventory", "Activity")
        migrated = NewActivity.objects.get(pk=row.pk)
        assert (
            migrated.attributed_to_id,
            migrated.attribution,
            migrated.attributed_by,
            migrated.attributed_at,
            migrated.attribution_note,
        ) == (None, None, None, None, None)

        executor.loader.build_graph()
        executor.migrate(before)
        reverted_apps = executor.loader.project_state(before).apps
        RevertedActivity = reverted_apps.get_model("inventory", "Activity")
        assert RevertedActivity.objects.filter(pk=row.pk).exists()
    finally:
        executor.loader.build_graph()
        executor.migrate(executor.loader.graph.leaf_nodes())


def test_admin_pages(client: Client, interface: Interface) -> None:
    owner = Owner.objects.create(name="Alice")
    AddressSighting.objects.create(
        interface=interface, family=4, address="192.0.2.20", scope="global", first_seen=T0, last_seen=T0
    )
    Fact.objects.create(
        interface=interface, source="mdns", key="hostname", value="printer", first_seen=T0, last_seen=T0
    )
    scan = ScanRun.objects.create(source="neigh", started=T0)
    scan_request = ScanRequest.objects.create(
        source="nmap", target="192.0.2.20", device=interface.device, interface=interface, created=T0
    )
    event = Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, created=T0)
    activity = Activity.objects.create(
        device=interface.device, source=Activity.Source.CAST, subject="YouTube", start=T0
    )
    client.force_login(User.objects.create_superuser(username="admin", password="x"))
    device_change_url = reverse("admin:inventory_device_change", args=[interface.device.pk])
    urls = [
        reverse(f"admin:inventory_{name}_changelist")
        for name in ("owner", "device", "interface", "scanrun", "scanrequest", "event", "activity")
    ]
    urls += [
        reverse("admin:inventory_owner_change", args=[owner.pk]),
        device_change_url,
        reverse("admin:inventory_interface_change", args=[interface.pk]),
        reverse("admin:inventory_scanrun_change", args=[scan.pk]),
        reverse("admin:inventory_scanrequest_change", args=[scan_request.pk]),
        reverse("admin:inventory_event_change", args=[event.pk]),
        reverse("admin:inventory_activity_change", args=[activity.pk]),
        reverse("admin:inventory_device_changelist") + "?q=192.0.2.20",
    ]
    for url in urls:
        assert client.get(url).status_code == 200, url
    assert "02:00:5e:00:00:14" in client.get(device_change_url).content.decode()


def test_device_is_host_and_online_tracks_heartbeat(settings: Settings) -> None:
    host_mac = "02:00:5e:00:00:01"
    collector_mac = "02:00:5e:00:00:02"
    other_mac = "02:00:5e:00:00:03"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})

    old = T0 - timedelta(hours=1)
    host_device = Device.objects.create(first_seen=old, last_seen=old)
    Interface.objects.create(mac=host_mac, device=host_device, is_self=True, first_seen=old, last_seen=old)

    # The collector container is also is_self=True, but not in NETRECON_HOST_MACS.
    collector_device = Device.objects.create(first_seen=old, last_seen=old)
    Interface.objects.create(mac=collector_mac, device=collector_device, is_self=True, first_seen=old, last_seen=old)

    other_device = Device.objects.create(first_seen=T0, last_seen=T0)
    Interface.objects.create(mac=other_mac, device=other_device, is_self=False, first_seen=T0, last_seen=T0)

    assert host_device.is_host()
    assert not collector_device.is_host()
    assert not other_device.is_host()

    # No heartbeat yet: host is offline even if its last_seen is recent.
    assert not heartbeat_is_fresh(T0)
    assert not host_device.is_online(T0)
    assert list(Device.objects.filter(online_devices_q(T0)).values_list("pk", flat=True)) == [other_device.pk]

    # Fresh heartbeat: host is online even though its last_seen is old.
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=T0 - timedelta(seconds=30))
    assert beat.is_fresh(T0)
    assert heartbeat_is_fresh(T0)
    assert host_device.is_online(T0)
    assert not collector_device.is_online(T0)
    assert set(Device.objects.filter(online_devices_q(T0)).values_list("pk", flat=True)) == {
        host_device.pk,
        other_device.pk,
    }

    # Stale heartbeat: host goes offline even when its last_seen is within NETRECON_ONLINE_WINDOW.
    host_device.last_seen = T0
    host_device.save(update_fields=["last_seen"])
    beat.last_alive = T0 - HEARTBEAT_MAX_AGE - timedelta(seconds=1)
    beat.save(update_fields=["last_alive"])
    assert not beat.is_fresh(T0)
    assert not host_device.is_online(T0)
    assert list(Device.objects.filter(online_devices_q(T0)).values_list("pk", flat=True)) == [other_device.pk]


def test_activitywatch_target_owner_validation_and_set_null(interface: Interface) -> None:
    alice = Owner.objects.create(name="Alice", kind=Owner.Kind.PERSON)
    room = Owner.objects.create(name="Living Room", kind=Owner.Kind.ROOM)
    household = Owner.objects.create(name="Household", kind=Owner.Kind.HOUSEHOLD)

    no_owner = ActivityWatchTarget(device=interface.device, os_user="alice", port=5601, api_key="k1")
    no_owner.full_clean()

    person_target = ActivityWatchTarget(device=interface.device, os_user="alice", owner=alice, port=5601, api_key="k1")
    person_target.full_clean()
    person_target.save()

    for bad_owner in (room, household):
        bad_target = ActivityWatchTarget(
            device=interface.device, os_user="bob", owner=bad_owner, port=5602, api_key="k2"
        )
        with pytest.raises(ValidationError) as exc_info:
            bad_target.full_clean()
        assert "owner" in exc_info.value.message_dict

    alice.delete()
    person_target.refresh_from_db()
    assert person_target.owner is None


@pytest.mark.parametrize(
    ("source", "data", "expected"),
    [
        (Activity.Source.CAST, {"app_name": "YouTube", "content_id": "aBc_-123XyZ"}, "aBc_-123XyZ"),
        (Activity.Source.CAST, {"app_name": "SmartTube Beta", "content_id": "aBc_-123XyZ"}, "aBc_-123XyZ"),
        (Activity.Source.CAST, {"app_name": "YouTube Music", "content_id": "aBc_-123XyZ"}, "aBc_-123XyZ"),
        (Activity.Source.CAST, {"app_name": "Example TV+", "content_id": "aBc_-123XyZ"}, None),
        (Activity.Source.CAST, {"app_name": "YouTube", "content_id": "aBc_-123XyZ0"}, None),
        (Activity.Source.CAST, {"app_name": "YouTube", "content_id": "aBc.-123XyZ"}, None),
        (Activity.Source.CAST, {"app_name": "YouTube", "content_id": None}, None),
        (Activity.Source.CAST, {"app_name": "YouTube"}, None),
        (Activity.Source.AW, {"app_name": "YouTube", "content_id": "aBc_-123XyZ"}, None),
    ],
)
def test_activity_youtube_url(source: str, data: dict[str, object], expected: str | None) -> None:
    activity = Activity(source=source, data=data)
    url = activity.youtube_url()
    assert url == (f"https://www.youtube.com/watch?v={expected}" if expected else None)
