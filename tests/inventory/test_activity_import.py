import json
from datetime import UTC, datetime, timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from netrecon.inventory.activity_export import ActivityExportFilter, iter_activity_jsonl
from netrecon.inventory.activity_import import (
    AttributionImportError,
    ImportResult,
    ParsedAttributionRow,
    apply_attribution_import,
    deserialize_parsed_rows,
    format_result_message,
    parse_attribution_jsonl,
    plan_attribution_import,
    serialize_parsed_rows,
)
from netrecon.inventory.models import Activity, Device, Owner
from tests.inventory.factories import T0, make_activity, make_owner

pytestmark = pytest.mark.django_db


def test_parse_flat_lines_defaults_notes_and_extra_fields() -> None:
    text = (
        "\ufeff"
        + "\n"
        + '{"type": "header", "version": 1, "people": []}\n'
        + "   \n"
        + '{"id": 1, "owner": "Alice", "extra": "ignored", "subject": "YouTube"}\n'
        + '{"id": 2, "owner_name": "  Bob  ", "by": "HUMAN", "note": "  Confirmed  "}\n'
        + '{"id": 3, "owner": "UNKNOWN", "by": "", "note": {"reason": "ambiguous", "confidence": 0.4}}\n'
        + '{"id": 4, "owner": "Alice", "by": null, "note": "   "}\n'
        + '{"id": 5, "owner": "Alice", "note": null}\n'
    )
    rows, errors = parse_attribution_jsonl(text)
    assert errors == []
    assert rows == [
        ParsedAttributionRow(line_number=4, activity_id=1, owner_name="Alice", by="ai", note=None),
        ParsedAttributionRow(line_number=5, activity_id=2, owner_name="Bob", by="human", note={"reason": "Confirmed"}),
        ParsedAttributionRow(
            line_number=6,
            activity_id=3,
            owner_name="UNKNOWN",
            by="ai",
            note={"reason": "ambiguous", "confidence": 0.4},
        ),
        ParsedAttributionRow(line_number=7, activity_id=4, owner_name="Alice", by="ai", note=None),
        ParsedAttributionRow(line_number=8, activity_id=5, owner_name="Alice", by="ai", note=None),
    ]


def test_parse_edited_export_nested_attribution_and_top_level_override() -> None:
    lines = [
        json.dumps({"type": "header", "version": 1}),
        # Edited nested attribution dict for owner.
        json.dumps(
            {
                "type": "activity",
                "id": 10,
                "subject": "YouTube",
                "attribution": {"status": "owner", "owner_name": "Alice", "by": "human", "note": "Verified"},
            }
        ),
        # Edited nested attribution dict for unknown.
        json.dumps(
            {
                "type": "activity",
                "id": 11,
                "attribution": {"status": "unknown", "owner_name": None, "note": {"reason": "shared"}},
            }
        ),
        # Edited export with top-level owner added (takes precedence over nested attribution).
        json.dumps(
            {
                "type": "activity",
                "id": 12,
                "owner": "Bob",
                "attribution": {"status": "unknown", "by": "human"},
            }
        ),
    ]
    rows, errors = parse_attribution_jsonl("\n".join(lines))
    assert errors == []
    assert rows == [
        ParsedAttributionRow(
            line_number=2, activity_id=10, owner_name="Alice", by="human", note={"reason": "Verified"}
        ),
        ParsedAttributionRow(line_number=3, activity_id=11, owner_name="unknown", by="ai", note={"reason": "shared"}),
        ParsedAttributionRow(line_number=4, activity_id=12, owner_name="Bob", by="ai", note=None),
    ]


def test_parse_reports_errors_for_malformed_and_invalid_lines() -> None:
    lines = [
        "{not json",
        "[1, 2, 3]",
        '{"id": true, "owner": "Alice"}',
        '{"id": 0, "owner": "Alice"}',
        '{"id": -5, "owner": "Alice"}',
        '{"id": "12", "owner": "Alice"}',
        '{"id": 1, "owner": "Alice"}',
        '{"id": 1, "owner": "Bob"}',
        '{"id": 2, "owner": "   "}',
        '{"id": 3}',
        '{"id": 4, "owner": "Alice", "by": "rule"}',
        '{"id": 5, "owner": "Alice", "by": 123}',
        '{"id": 6, "owner": "Alice", "note": ["list"]}',
    ]
    rows, errors = parse_attribution_jsonl("\n".join(lines))
    assert rows == [ParsedAttributionRow(line_number=7, activity_id=1, owner_name="Alice", by="ai", note=None)]
    error_lines = [err.line_number for err in errors]
    assert error_lines == [1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13]
    assert "invalid JSON" in errors[0].message
    assert "JSON object" in errors[1].message
    assert "positive integer" in errors[2].message
    assert "duplicate activity id 1" in errors[6].message
    assert "non-empty string" in errors[7].message
    assert "non-empty string" in errors[8].message
    assert "invalid by 'rule'" in errors[9].message
    assert "by must be" in errors[10].message
    assert "note must be" in errors[11].message


def test_plan_and_apply_classification_and_human_protection() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)

    unattributed = make_activity(device, start=T0, end=T0 + timedelta(minutes=5), subject="YouTube")
    already_ai_same = make_activity(
        device,
        start=T0 + timedelta(minutes=5),
        end=T0 + timedelta(minutes=10),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=T0,
        attribution_note={"reason": "same"},
    )
    already_rule = make_activity(
        device,
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=15),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=T0,
    )
    human_protected = make_activity(
        device,
        start=T0 + timedelta(minutes=15),
        end=T0 + timedelta(minutes=20),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
        attribution_note={"reason": "keep me"},
    )
    human_overwritten_by_human = make_activity(
        device,
        start=T0 + timedelta(minutes=20),
        end=T0 + timedelta(minutes=25),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )
    mark_unknown = make_activity(device, start=T0 + timedelta(minutes=25), end=T0 + timedelta(minutes=30))

    text = "\n".join(
        [
            json.dumps({"id": unattributed.pk, "owner": "alice", "note": "matched"}),
            json.dumps({"id": already_ai_same.pk, "owner": "Alice", "by": "ai", "note": "same"}),
            json.dumps({"id": already_rule.pk, "owner": "Household", "by": "ai"}),
            json.dumps({"id": human_protected.pk, "owner": "Bob", "by": "ai"}),
            json.dumps({"id": human_overwritten_by_human.pk, "owner": "Bob", "by": "human", "note": "corrected"}),
            json.dumps({"id": mark_unknown.pk, "owner": "unknown"}),
        ]
    )
    rows, parse_errors = parse_attribution_jsonl(text)
    assert parse_errors == []

    plan = plan_attribution_import(rows)
    assert plan.errors == []
    assert plan.can_apply is True
    assert plan.updated_count == 4
    assert plan.unchanged == 1
    assert plan.skipped_human == 1

    applied_at = datetime(2026, 1, 2, 12, 0, tzinfo=UTC)
    result = apply_attribution_import(rows, now=applied_at)
    assert result == ImportResult(updated=4, unchanged=1, skipped_human=1)
    assert format_result_message(result) == "updated 4, unchanged 1, skipped 1 human"

    unattributed.refresh_from_db()
    assert unattributed.attribution == Activity.Attribution.OWNER
    assert unattributed.attributed_to == alice
    assert unattributed.attributed_by == Activity.AttributedBy.AI
    assert unattributed.attributed_at == applied_at
    assert unattributed.attribution_note == {"reason": "matched"}
    assert unattributed.subject == "YouTube"

    already_ai_same.refresh_from_db()
    assert already_ai_same.attributed_at == T0

    already_rule.refresh_from_db()
    assert already_rule.attributed_to == household
    assert already_rule.attributed_by == Activity.AttributedBy.AI
    assert already_rule.attributed_at == applied_at

    human_protected.refresh_from_db()
    assert human_protected.attributed_to == alice
    assert human_protected.attributed_by == Activity.AttributedBy.HUMAN
    assert human_protected.attributed_at == T0
    assert human_protected.attribution_note == {"reason": "keep me"}

    human_overwritten_by_human.refresh_from_db()
    assert human_overwritten_by_human.attributed_to == bob
    assert human_overwritten_by_human.attributed_by == Activity.AttributedBy.HUMAN
    assert human_overwritten_by_human.attributed_at == applied_at
    assert human_overwritten_by_human.attribution_note == {"reason": "corrected"}

    mark_unknown.refresh_from_db()
    assert mark_unknown.attribution == Activity.Attribution.UNKNOWN
    assert mark_unknown.attributed_to is None
    assert mark_unknown.attributed_by == Activity.AttributedBy.AI
    assert mark_unknown.attributed_at == applied_at


def test_unknown_activity_unknown_owner_and_room_owner_are_errors() -> None:
    make_owner("Living Room", kind=Owner.Kind.ROOM)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)
    a1 = make_activity(device, start=T0, end=T0 + timedelta(minutes=5))
    a2 = make_activity(device, start=T0 + timedelta(minutes=5), end=T0 + timedelta(minutes=10))

    text = "\n".join(
        [
            json.dumps({"id": 999999, "owner": "unknown"}),
            json.dumps({"id": a1.pk, "owner": "Nonexistent"}),
            json.dumps({"id": a2.pk, "owner": "Living Room"}),
        ]
    )
    rows, parse_errors = parse_attribution_jsonl(text)
    assert parse_errors == []

    plan = plan_attribution_import(rows)
    assert plan.can_apply is False
    assert plan.updated_count == 0
    assert [(e.line_number, e.message) for e in plan.errors] == [
        (1, "unknown activity id 999999"),
        (2, "unknown owner 'Nonexistent'"),
        (3, "owner 'Living Room' is a room"),
    ]
    assert Owner.objects.count() == 1
    assert Activity.objects.count() == 2


def test_apply_is_atomic_when_activity_deleted_after_preview() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)
    first = make_activity(device, start=T0, end=T0 + timedelta(minutes=5))
    second = make_activity(device, start=T0 + timedelta(minutes=5), end=T0 + timedelta(minutes=10))

    rows, parse_errors = parse_attribution_jsonl(
        "\n".join(
            [
                json.dumps({"id": first.pk, "owner": alice.name}),
                json.dumps({"id": second.pk, "owner": alice.name}),
            ]
        )
    )
    assert parse_errors == []
    assert plan_attribution_import(rows).can_apply is True

    # Delete second activity between preview and apply.
    second_pk = second.pk
    second.delete()

    with pytest.raises(AttributionImportError) as exc_info:
        apply_attribution_import(rows)

    assert len(exc_info.value.errors) == 1
    assert f"unknown activity id {second_pk}" in exc_info.value.errors[0].message
    first.refresh_from_db()
    assert first.attribution is None


def test_round_trip_edited_export_and_constant_query_count() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0)
    activities = [
        make_activity(
            device,
            source=Activity.Source.CAST,
            subject="YouTube",
            start=T0 + timedelta(minutes=i * 5),
            end=T0 + timedelta(minutes=i * 5 + 4),
            data={"player_state": "PLAYING", "title": f"Clip {i}"},
        )
        for i in range(6)
    ]

    exported_lines = list(iter_activity_jsonl(ActivityExportFilter(attribution="unattributed")))
    edited_lines = [exported_lines[0]]  # keep header line as-is
    for idx, line in enumerate(exported_lines[1:]):
        rec = json.loads(line)
        if idx % 2 == 0:
            rec["owner"] = alice.name
            rec["note"] = "from export"
        else:
            rec["attribution"] = {"status": "owner", "owner_name": bob.name, "by": "human"}
        edited_lines.append(json.dumps(rec) + "\n")

    rows, parse_errors = parse_attribution_jsonl("".join(edited_lines))
    assert parse_errors == []
    assert len(rows) == 6

    with CaptureQueriesContext(connection) as ctx:
        plan = plan_attribution_import(rows)
    assert plan.updated_count == 6
    # 1 Owner query + 1 Activity pk__in query.
    assert len(ctx.captured_queries) == 2

    with CaptureQueriesContext(connection) as apply_ctx:
        result = apply_attribution_import(rows)
    assert result == ImportResult(updated=6, unchanged=0, skipped_human=0)
    # Transaction savepoint/begin + Owner query + Activity query + 1 bulk_update.
    assert len(apply_ctx.captured_queries) <= 6

    for idx, activity in enumerate(activities):
        activity.refresh_from_db()
        if idx % 2 == 0:
            assert activity.attributed_to == alice
            assert activity.attributed_by == Activity.AttributedBy.AI
            assert activity.attribution_note == {"reason": "from export"}
        else:
            assert activity.attributed_to == bob
            assert activity.attributed_by == Activity.AttributedBy.HUMAN
            assert activity.attribution_note is None


def test_session_row_round_trip() -> None:
    rows = [
        ParsedAttributionRow(line_number=2, activity_id=10, owner_name="Alice", by="ai", note={"reason": "ok"}),
        ParsedAttributionRow(line_number=3, activity_id=11, owner_name="unknown", by="human", note=None),
    ]
    assert deserialize_parsed_rows(serialize_parsed_rows(rows)) == rows


def test_parse_splits_on_newlines_only() -> None:
    line = json.dumps({"id": 1, "owner": "Alice", "note": "a b c\x85d"}, ensure_ascii=False)
    rows, errors = parse_attribution_jsonl(line + "\r\n")
    assert errors == []
    assert rows == [
        ParsedAttributionRow(line_number=1, activity_id=1, owner_name="Alice", by="ai", note={"reason": "a b c\x85d"})
    ]


def test_unedited_export_of_all_activities_uploads_as_unchanged() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    device = Device.objects.create(friendly_name="TV", first_seen=T0, last_seen=T0, owner=alice)
    unattributed = make_activity(device, start=T0, end=T0 + timedelta(minutes=5))
    by_rule = make_activity(
        device,
        start=T0 + timedelta(minutes=5),
        end=T0 + timedelta(minutes=10),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=T0,
    )
    edited_rule = make_activity(
        device,
        start=T0 + timedelta(minutes=10),
        end=T0 + timedelta(minutes=15),
        attributed_to=alice,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=T0,
    )
    by_human = make_activity(
        device,
        start=T0 + timedelta(minutes=15),
        end=T0 + timedelta(minutes=20),
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=T0,
    )

    lines = list(iter_activity_jsonl(ActivityExportFilter(attribution="both")))
    rows, errors = parse_attribution_jsonl("".join(lines))
    assert errors == []
    plan = plan_attribution_import(rows)
    assert plan.errors == []
    assert (plan.updated_count, plan.unchanged, plan.skipped_human) == (0, 4, 0)

    edited = []
    for line in lines:
        rec = json.loads(line)
        if rec.get("id") == edited_rule.pk:
            rec["attribution"]["owner_name"] = bob.name
        edited.append(json.dumps(rec))
    rows, errors = parse_attribution_jsonl("\n".join(edited))
    assert errors == []
    result = apply_attribution_import(rows)
    assert result == ImportResult(updated=1, unchanged=3, skipped_human=0)

    edited_rule.refresh_from_db()
    assert edited_rule.attributed_to == bob
    assert edited_rule.attributed_by == Activity.AttributedBy.AI
    for activity in (unattributed, by_rule, by_human):
        before = activity.attributed_at
        activity.refresh_from_db()
        assert activity.attributed_at == before


def test_session_round_trip_keeps_unattributed_rows() -> None:
    rows = [ParsedAttributionRow(line_number=2, activity_id=10, owner_name=None, by="ai", note=None)]
    assert deserialize_parsed_rows(serialize_parsed_rows(rows)) == rows


def test_ambiguous_owner_name_is_an_error() -> None:
    make_owner("Sam")
    make_owner("SAM")
    device = Device.objects.create(first_seen=T0, last_seen=T0)
    activities = [make_activity(device, start=T0, end=T0) for _ in range(2)]
    # An exact match wins.
    names = ("sam", "SAM")
    lines = [json.dumps({"id": a.pk, "owner": name}) for a, name in zip(activities, names, strict=True)]
    plan = plan_attribution_import(parse_attribution_jsonl("\n".join(lines))[0])
    assert [(e.line_number, e.message) for e in plan.errors] == [(1, "ambiguous owner name 'sam'")]
    assert plan.updated_count == 1
