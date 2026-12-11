import json
from datetime import UTC, date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.inventory.activity_export import (
    EXPORT_VERSION,
    ActivityExportFilter,
    default_date_range,
    export_filename,
    extract_useful_data,
    iter_activity_jsonl,
)
from netrecon.inventory.models import Activity, CastStatus, Device, Owner
from tests.inventory.factories import T0, make_activity, make_owner

pytestmark = pytest.mark.django_db


def _collect_jsonl(filters: ActivityExportFilter, *, now: datetime | None = None) -> list[dict[str, Any]]:
    lines = list(iter_activity_jsonl(filters, now=now))
    assert all(line.endswith("\n") for line in lines)
    return [json.loads(line) for line in lines]


def test_default_date_range_uses_local_timezone(settings: Settings) -> None:
    # 2026-01-08 14:00 UTC is 2026-01-09 01:00 in Australia/Sydney (UTC+11).
    now = datetime(2026, 1, 8, 14, 0, tzinfo=UTC)
    with timezone.override(ZoneInfo("UTC")):
        assert default_date_range(now) == (date(2026, 1, 2), date(2026, 1, 8))
    with timezone.override(ZoneInfo("Australia/Sydney")):
        assert default_date_range(now) == (date(2026, 1, 3), date(2026, 1, 9))


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        (
            ActivityExportFilter(start_date=date(2026, 1, 2), end_date=date(2026, 1, 8)),
            "activities-2026-01-02-to-2026-01-08.jsonl",
        ),
        (ActivityExportFilter(start_date=date(2026, 1, 2)), "activities-from-2026-01-02.jsonl"),
        (ActivityExportFilter(end_date=date(2026, 1, 8)), "activities-to-2026-01-08.jsonl"),
        (ActivityExportFilter(), "activities.jsonl"),
    ],
)
def test_export_filename(filters: ActivityExportFilter, expected: str) -> None:
    assert export_filename(filters) == expected


def test_header_lists_people_and_households_without_rooms() -> None:
    bob = make_owner("Bob", kind=Owner.Kind.PERSON, notes="Night owl")
    alice = make_owner("Alice", kind=Owner.Kind.PERSON, notes="Early riser")
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD, notes="Shared")
    living_room = make_owner("Living Room", kind=Owner.Kind.ROOM, notes="TV room")
    living_room.usual_people.add(bob, alice)

    exported_at = datetime(2026, 1, 8, 1, 0, tzinfo=UTC)
    filters = ActivityExportFilter(
        attribution="unattributed",
        start_date=date(2026, 1, 2),
        end_date=date(2026, 1, 8),
        source="",
    )
    with timezone.override(ZoneInfo("Australia/Sydney")):
        records = _collect_jsonl(filters, now=exported_at)

    assert len(records) == 1
    assert records[0] == {
        "type": "header",
        "version": EXPORT_VERSION,
        "exported_at": "2026-01-08T01:00:00+00:00",
        "time_zone": "Australia/Sydney",
        "filters": {
            "attribution": "unattributed",
            "start_date": "2026-01-02",
            "end_date": "2026-01-08",
            "source": None,
        },
        "people": [
            {"id": alice.pk, "name": "Alice", "notes": "Early riser"},
            {"id": bob.pk, "name": "Bob", "notes": "Night owl"},
        ],
        "households": [
            {"id": household.pk, "name": "Household", "notes": "Shared"},
        ],
    }


def test_skips_open_intervals_and_paused_cast_rows() -> None:
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)
    playing = make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0,
        end=T0 + timedelta(minutes=10),
        data={"player_state": CastStatus.PlayerState.PLAYING, "title": "Video"},
    )
    buffering = make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=11),
        data={"player_state": CastStatus.PlayerState.BUFFERING},
    )
    # Skipped: paused Cast row.
    make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0 + timedelta(minutes=11),
        end=T0 + timedelta(minutes=20),
        data={"player_state": CastStatus.PlayerState.PAUSED, "title": "Video"},
    )
    # Skipped: open interval (end is None).
    make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0 + timedelta(minutes=20),
        end=None,
        data={"player_state": CastStatus.PlayerState.PLAYING},
    )
    # Skipped: ActivityWatch AFK bucket rows.
    make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice/afk",
        start=T0 + timedelta(minutes=25),
        end=T0 + timedelta(minutes=30),
        data={"bucket_type": "afkstatus", "status": "afk"},
    )
    # Kept: ActivityWatch window rows.
    aw_window = make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice/window",
        start=T0 + timedelta(minutes=30),
        end=T0 + timedelta(minutes=35),
        data={"app": "firefox", "title": "Docs"},
    )

    records = _collect_jsonl(ActivityExportFilter(attribution="both"))
    exported_ids = [record["id"] for record in records[1:]]
    assert exported_ids == [playing.pk, buffering.pk, aw_window.pk]


def test_filters_by_attribution_and_source() -> None:
    device = Device.objects.create(friendly_name="Desk", first_seen=T0, last_seen=T0)
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)

    unattr_cast = make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0,
        end=T0 + timedelta(minutes=5),
        data={"player_state": CastStatus.PlayerState.PLAYING},
    )
    attr_owner_aw = make_activity(
        device,
        source=Activity.Source.AW,
        subject="alice/window",
        start=T0 + timedelta(minutes=5),
        end=T0 + timedelta(minutes=10),
        data={"app": "code", "title": "README"},
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0 + timedelta(hours=1),
    )
    attr_unknown_cast = make_activity(
        device,
        source=Activity.Source.CAST,
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=15),
        data={"player_state": CastStatus.PlayerState.PLAYING},
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0 + timedelta(hours=1),
    )

    def ids(filters: ActivityExportFilter) -> list[int]:
        return [r["id"] for r in _collect_jsonl(filters)[1:]]

    assert ids(ActivityExportFilter(attribution="unattributed")) == [unattr_cast.pk]
    assert ids(ActivityExportFilter(attribution="attributed")) == [attr_owner_aw.pk, attr_unknown_cast.pk]
    assert ids(ActivityExportFilter(attribution="both")) == [unattr_cast.pk, attr_owner_aw.pk, attr_unknown_cast.pk]
    assert ids(ActivityExportFilter(attribution="both", source=Activity.Source.CAST)) == [
        unattr_cast.pk,
        attr_unknown_cast.pk,
    ]
    assert ids(ActivityExportFilter(attribution="both", source=Activity.Source.AW)) == [attr_owner_aw.pk]


def test_local_date_boundaries_and_weekday() -> None:
    # Australia/Sydney is UTC+11 in January.
    # 2026-01-01 12:59 UTC == 2026-01-01 23:59+11:00 (Thursday)
    # 2026-01-01 13:00 UTC == 2026-01-02 00:00+11:00 (Friday)
    # 2026-01-02 12:59 UTC == 2026-01-02 23:59+11:00 (Friday)
    # 2026-01-02 13:00 UTC == 2026-01-03 00:00+11:00 (Saturday)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)
    ends_at_start = make_activity(
        device,
        start=datetime(2026, 1, 1, 12, 50, tzinfo=UTC),
        end=datetime(2026, 1, 1, 13, 0, tzinfo=UTC),
    )
    before = make_activity(
        device,
        start=datetime(2026, 1, 1, 12, 59, tzinfo=UTC),
        end=datetime(2026, 1, 1, 13, 5, tzinfo=UTC),
    )
    at_start = make_activity(
        device,
        start=datetime(2026, 1, 1, 13, 0, tzinfo=UTC),
        end=datetime(2026, 1, 1, 13, 10, tzinfo=UTC),
    )
    before_end = make_activity(
        device,
        start=datetime(2026, 1, 2, 12, 59, tzinfo=UTC),
        end=datetime(2026, 1, 2, 13, 5, tzinfo=UTC),
    )
    after_end = make_activity(
        device,
        start=datetime(2026, 1, 2, 13, 0, tzinfo=UTC),
        end=datetime(2026, 1, 2, 13, 10, tzinfo=UTC),
    )

    with timezone.override(ZoneInfo("Australia/Sydney")):
        records = _collect_jsonl(
            ActivityExportFilter(
                attribution="both",
                start_date=date(2026, 1, 2),
                end_date=date(2026, 1, 2),
            )
        )

    # ``before`` starts before the range but overlaps it.
    assert [r["id"] for r in records[1:]] == [before.pk, at_start.pk, before_end.pk]
    assert ends_at_start.pk not in {r["id"] for r in records[1:]}
    assert after_end.pk not in {r["id"] for r in records[1:]}
    first = records[2]
    assert first["start_utc"] == "2026-01-01T13:00:00+00:00"
    assert first["start_local"] == "2026-01-02T00:00:00+11:00"
    assert first["end_utc"] == "2026-01-01T13:10:00+00:00"
    assert first["end_local"] == "2026-01-02T00:10:00+11:00"
    # Local day is Friday even though UTC day is Thursday.
    assert first["weekday"] == "Friday"


def test_activity_record_schema_data_pruning_and_attribution() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    living_room = make_owner("Living Room", kind=Owner.Kind.ROOM)
    living_room.usual_people.add(bob, alice)

    tv = Device.objects.create(friendly_name="Living Room TV", owner=living_room, first_seen=T0, last_seen=T0)
    cast_row = make_activity(
        tv,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=T0 + timedelta(minutes=2, seconds=5),
        data={
            "app_id": "233637DE",
            "app_name": "YouTube",
            "player_state": CastStatus.PlayerState.PLAYING,
            "title": "Nature Documentary",
            "subtitle": "Episode 1",
            "content_id": "abc123",
            "empty_str": "   ",
            "none_val": None,
        },
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0 + timedelta(hours=1),
        attribution_note={"reason": "Confirmed"},
    )
    aw_row = make_activity(
        tv,
        source=Activity.Source.AW,
        subject="alice/aw-watcher-window",
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=10, seconds=45),
        data={
            "status": "not-afk",
            "app": "firefox",
            "title": "Example",
            "url": "https://example.com",
            "blank": "",
        },
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0 + timedelta(hours=2),
        attribution_note={"reason": "ambiguous"},
    )

    with timezone.override(ZoneInfo("UTC")):
        records = _collect_jsonl(ActivityExportFilter(attribution="both"))

    assert len(records) == 3
    assert records[1] == {
        "type": "activity",
        "id": cast_row.pk,
        "source": "cast",
        "subject": "YouTube",
        "detail": "Nature Documentary",
        "state": "PLAYING",
        "start_utc": "2026-01-01T12:00:00+00:00",
        "end_utc": "2026-01-01T12:02:05+00:00",
        "start_local": "2026-01-01T12:00:00+00:00",
        "end_local": "2026-01-01T12:02:05+00:00",
        "weekday": "Thursday",
        "duration_seconds": 125,
        "duration": "2m 5s",
        "data": {"subtitle": "Episode 1", "content_id": "abc123"},
        "attribution": {
            "status": "owner",
            "owner_id": alice.pk,
            "owner_name": "Alice",
            "by": "human",
            "at": "2026-01-01T13:00:00+00:00",
            "note": {"reason": "Confirmed"},
        },
        "device": {
            "id": tv.pk,
            "name": "Living Room TV",
            "owner": {
                "id": living_room.pk,
                "name": "Living Room",
                "kind": "room",
                "usual_people": ["Alice", "Bob"],
            },
        },
    }
    assert records[2]["id"] == aw_row.pk
    assert records[2]["detail"] == "firefox: Example"
    assert records[2]["state"] == "not-afk"
    assert records[2]["duration_seconds"] == 45
    assert records[2]["duration"] == "45s"
    assert records[2]["data"] == {"url": "https://example.com"}
    assert records[2]["attribution"] == {
        "status": "unknown",
        "owner_id": None,
        "owner_name": None,
        "by": "ai",
        "at": "2026-01-01T14:00:00+00:00",
        "note": {"reason": "ambiguous"},
    }


def test_extract_useful_data_handles_edge_cases() -> None:
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    # Non-dict data does not crash.
    weird = Activity(device=device, source=Activity.Source.CAST, subject="YouTube", start=T0, data=["not-a-dict"])
    assert extract_useful_data(weird) == {}

    # Empty subject keeps app_id and app_name if non-empty.
    no_subject = Activity(
        device=device,
        source=Activity.Source.CAST,
        subject="",
        start=T0,
        data={"app_id": "233637DE", "app_name": "YouTube", "player_state": "PLAYING"},
    )
    assert extract_useful_data(no_subject) == {"app_id": "233637DE", "app_name": "YouTube"}


def test_device_serialization_variants() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    empty_room = make_owner("Spare Room", kind=Owner.Kind.ROOM)

    unnamed_unowned = Device.objects.create(first_seen=T0, last_seen=T0)
    person_device = Device.objects.create(friendly_name="Laptop", owner=alice, first_seen=T0, last_seen=T0)
    household_device = Device.objects.create(friendly_name="NAS", owner=household, first_seen=T0, last_seen=T0)
    room_device = Device.objects.create(friendly_name="Speaker", owner=empty_room, first_seen=T0, last_seen=T0)

    for offset, device in enumerate((unnamed_unowned, person_device, household_device, room_device)):
        make_activity(device, start=T0 + timedelta(minutes=offset), end=T0 + timedelta(minutes=offset + 1))

    records = _collect_jsonl(ActivityExportFilter(attribution="both"))
    devices = [r["device"] for r in records[1:]]
    assert devices == [
        {"id": unnamed_unowned.pk, "name": f"Device {unnamed_unowned.pk}", "owner": None},
        {"id": person_device.pk, "name": "Laptop", "owner": {"id": alice.pk, "name": "Alice", "kind": "person"}},
        {
            "id": household_device.pk,
            "name": "NAS",
            "owner": {"id": household.pk, "name": "Household", "kind": "household"},
        },
        {
            "id": room_device.pk,
            "name": "Speaker",
            "owner": {"id": empty_room.pk, "name": "Spare Room", "kind": "room", "usual_people": []},
        },
    ]


def test_iter_activity_jsonl_constant_query_count() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    room = make_owner("Lounge", kind=Owner.Kind.ROOM)
    room.usual_people.add(alice, bob)

    for idx in range(5):
        device = Device.objects.create(friendly_name=f"Device {idx}", owner=room, first_seen=T0, last_seen=T0)
        for act_idx in range(3):
            make_activity(
                device,
                start=T0 + timedelta(minutes=idx * 10 + act_idx),
                end=T0 + timedelta(minutes=idx * 10 + act_idx + 1),
                attributed_to=alice if act_idx == 0 else None,
                attribution=Activity.Attribution.OWNER if act_idx == 0 else None,
                attributed_by=Activity.AttributedBy.HUMAN if act_idx == 0 else None,
                attributed_at=T0 if act_idx == 0 else None,
            )

    with CaptureQueriesContext(connection) as ctx:
        records = _collect_jsonl(ActivityExportFilter(attribution="both"))

    assert len(records) == 16  # 1 header + 15 activities
    # 1 owners query + 1 prefetch usual_people query + 1 activities query.
    assert len(ctx.captured_queries) == 3
