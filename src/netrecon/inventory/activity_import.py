"""Parse, preview, and apply attribution-only JSONL uploads for ``Activity`` rows."""

import dataclasses
import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from django.db import transaction
from django.utils import timezone

from netrecon.inventory.models import Activity, Owner

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
_CHUNK_SIZE = 500
_ALLOWED_UPLOAD_BY = frozenset({Activity.AttributedBy.AI.value, Activity.AttributedBy.HUMAN.value})
_ATTRIBUTION_FIELDS = ["attributed_to", "attribution", "attributed_by", "attributed_at", "attribution_note"]


@dataclasses.dataclass(frozen=True)
class ParsedAttributionRow:
    """One validated JSONL line ready to be matched against the database.

    ``owner_name`` is ``None`` for an export line left unattributed, which leaves the activity as it is.
    ``by`` is ``rule`` only when copied from an exported rule attribution.
    """

    line_number: int
    activity_id: int
    owner_name: str | None
    by: str
    note: dict[str, Any] | None


@dataclasses.dataclass(frozen=True)
class ImportErrorItem:
    """One parse or validation error tied to a 1-based JSONL line number."""

    line_number: int
    message: str


@dataclasses.dataclass(frozen=True)
class PlannedUpdate:
    """One ``Activity`` attribution change proposed by an upload."""

    line_number: int
    activity: Activity
    target_attribution: str
    target_owner: Owner | None
    target_by: str
    target_note: dict[str, Any] | None

    @property
    def target_display(self) -> str:
        method = str(Activity.AttributedBy(self.target_by).label)
        if self.target_attribution == Activity.Attribution.OWNER and self.target_owner is not None:
            return f"{self.target_owner.name} ({method})"
        return f"Unknown ({method})"


@dataclasses.dataclass(frozen=True)
class ImportPlan:
    """Classification of an uploaded JSONL file against the current database."""

    updates: list[PlannedUpdate]
    unchanged: int
    skipped_human: int
    errors: list[ImportErrorItem]

    @property
    def updated_count(self) -> int:
        return len(self.updates)

    @property
    def error_count(self) -> int:
        return len(self.errors)

    @property
    def can_apply(self) -> bool:
        return not self.errors and bool(self.updates)


@dataclasses.dataclass(frozen=True)
class ImportResult:
    """Outcome counts after applying an attribution import."""

    updated: int
    unchanged: int
    skipped_human: int


class AttributionImportError(Exception):
    """Raised when applying an import fails validation against live database state."""

    def __init__(self, errors: Sequence[ImportErrorItem]) -> None:
        self.errors: list[ImportErrorItem] = list(errors)
        super().__init__(f"{len(self.errors)} attribution import error(s)")


def format_result_message(result: ImportResult) -> str:
    """Return a terse summary message for the admin flash banner."""
    return f"updated {result.updated}, unchanged {result.unchanged}, skipped {result.skipped_human} human"


_UNATTRIBUTED = object()


def _extract_raw_fields(obj: Mapping[str, Any]) -> tuple[Any, Any, Any, bool]:
    """Return the raw owner, by and note, and whether ``by`` came from a nested export attribution."""
    if "owner" in obj or "owner_name" in obj:
        raw_owner = obj["owner"] if "owner" in obj else obj["owner_name"]
        return raw_owner, obj.get("by"), obj.get("note"), False

    if "attribution" in obj and obj["attribution"] is None:
        return _UNATTRIBUTED, None, None, False

    attr_obj = obj.get("attribution")
    if isinstance(attr_obj, Mapping):
        if attr_obj.get("status") == Activity.Attribution.UNKNOWN:
            raw_owner = Activity.Attribution.UNKNOWN.value
        elif "owner_name" in attr_obj:
            raw_owner = attr_obj["owner_name"]
        else:
            raw_owner = attr_obj.get("owner")
        raw_by = obj["by"] if "by" in obj else attr_obj.get("by")
        raw_note = obj["note"] if "note" in obj else attr_obj.get("note")
        return raw_owner, raw_by, raw_note, "by" not in obj

    return None, obj.get("by"), obj.get("note"), False


class _RowError(ValueError):
    """What's wrong with one uploaded row, as shown to the user."""


def _parse_by(raw_by: object, *, nested: bool) -> str:
    if raw_by is None:
        return Activity.AttributedBy.AI.value
    if not isinstance(raw_by, str):
        raise _RowError("by must be 'ai' or 'human'")
    by = raw_by.strip().lower()
    if not by:
        return Activity.AttributedBy.AI.value
    if by in _ALLOWED_UPLOAD_BY or (nested and by == Activity.AttributedBy.RULE):
        return by
    raise _RowError(f"invalid by {raw_by!r} (expected 'ai' or 'human')")


def _parse_note(raw_note: object) -> dict[str, Any] | None:
    if raw_note is None or isinstance(raw_note, dict):
        return raw_note
    if not isinstance(raw_note, str):
        raise _RowError("note must be a string, JSON object, or null")
    reason = raw_note.strip()
    return {"reason": reason} if reason else None


def _parse_line(line: str, line_number: int, seen_ids: dict[int, int]) -> ParsedAttributionRow | None:
    """The row on a line, or None for a header. Adds its ID to ``seen_ids``. Raises ``_RowError``."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError as exc:
        raise _RowError(f"invalid JSON: {exc.msg}") from None
    if not isinstance(obj, dict):
        raise _RowError("line must be a JSON object")
    if obj.get("type") == "header":
        return None

    raw_id = obj.get("id")
    if not isinstance(raw_id, int) or isinstance(raw_id, bool) or raw_id <= 0:
        raise _RowError("id must be a positive integer")
    if raw_id in seen_ids:
        raise _RowError(f"duplicate activity id {raw_id} (first seen on line {seen_ids[raw_id]})")
    seen_ids[raw_id] = line_number

    raw_owner, raw_by, raw_note, nested_by = _extract_raw_fields(obj)
    if raw_owner is _UNATTRIBUTED:
        return ParsedAttributionRow(line_number, raw_id, None, Activity.AttributedBy.AI.value, None)
    if not isinstance(raw_owner, str) or not raw_owner.strip():
        raise _RowError("owner must be a non-empty string")
    return ParsedAttributionRow(
        line_number=line_number,
        activity_id=raw_id,
        owner_name=raw_owner.strip(),
        by=_parse_by(raw_by, nested=nested_by),
        note=_parse_note(raw_note),
    )


def parse_attribution_jsonl(text: str) -> tuple[list[ParsedAttributionRow], list[ImportErrorItem]]:
    """Parse JSONL text into attribution rows and line-numbered errors."""
    rows: list[ParsedAttributionRow] = []
    errors: list[ImportErrorItem] = []
    seen_ids: dict[int, int] = {}

    cleaned_text = text.removeprefix("\ufeff")
    # Split on newlines only: str.splitlines() also splits on U+2028 and friends, which the export writes raw.
    for line_number, raw_line in enumerate(cleaned_text.split("\n"), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = _parse_line(line, line_number, seen_ids)
        except _RowError as exc:
            errors.append(ImportErrorItem(line_number, str(exc)))
            continue
        if row is not None:
            rows.append(row)

    return rows, errors


def _find_owner(name: str, owners: Sequence[Owner]) -> Owner | None:
    """The person or household called ``name``, exactly or else ignoring case, or None for "unknown".

    Raises ``_RowError``."""
    if name.casefold() == Activity.Attribution.UNKNOWN.value:
        return None
    matches = [owner for owner in owners if owner.name == name]
    if not matches:
        matches = [owner for owner in owners if owner.name.casefold() == name.casefold()]
    if not matches:
        raise _RowError(f"unknown owner {name!r}")
    if len(matches) > 1:
        raise _RowError(f"ambiguous owner name {name!r}")
    owner = matches[0]
    if owner.kind not in (Owner.Kind.PERSON, Owner.Kind.HOUSEHOLD):
        raise _RowError(f"owner {owner.name!r} is a room")
    return owner


def _load_activities(activity_ids: Sequence[int]) -> dict[int, Activity]:
    activities: dict[int, Activity] = {}
    for start in range(0, len(activity_ids), _CHUNK_SIZE):
        chunk = activity_ids[start : start + _CHUNK_SIZE]
        for activity in Activity.objects.filter(pk__in=chunk).select_related("device", "attributed_to"):
            activities[activity.pk] = activity
    return activities


def plan_attribution_import(
    rows: Sequence[ParsedAttributionRow],
    parse_errors: Sequence[ImportErrorItem] = (),
) -> ImportPlan:
    """Validate ``rows`` against the database and classify each row."""
    owners = list(Owner.objects.all())
    activities_by_id = _load_activities([row.activity_id for row in rows])

    updates: list[PlannedUpdate] = []
    unchanged = 0
    skipped_human = 0
    errors: list[ImportErrorItem] = list(parse_errors)

    for row in rows:
        activity = activities_by_id.get(row.activity_id)
        if activity is None:
            errors.append(ImportErrorItem(row.line_number, f"unknown activity id {row.activity_id}"))
            continue
        if row.owner_name is None:
            unchanged += 1
            continue

        try:
            target_owner = _find_owner(row.owner_name, owners)
        except _RowError as exc:
            errors.append(ImportErrorItem(row.line_number, str(exc)))
            continue
        target_attribution = (Activity.Attribution.OWNER if target_owner else Activity.Attribution.UNKNOWN).value

        same_owner = activity.attribution == target_attribution and activity.attributed_to == target_owner
        # An exported rule attribution left as it was; if it was edited, the edit isn't the rule's.
        if row.by == activity.attributed_by == Activity.AttributedBy.RULE and same_owner:
            unchanged += 1
            continue
        by = Activity.AttributedBy.AI.value if row.by == Activity.AttributedBy.RULE else row.by

        if activity.attributed_by == Activity.AttributedBy.HUMAN and by != Activity.AttributedBy.HUMAN:
            skipped_human += 1
            continue

        if same_owner and activity.attributed_by == by and activity.attribution_note == row.note:
            unchanged += 1
            continue

        updates.append(
            PlannedUpdate(
                line_number=row.line_number,
                activity=activity,
                target_attribution=target_attribution,
                target_owner=target_owner,
                target_by=by,
                target_note=row.note,
            )
        )

    errors.sort(key=lambda item: item.line_number)
    return ImportPlan(
        updates=updates,
        unchanged=unchanged,
        skipped_human=skipped_human,
        errors=errors,
    )


def apply_attribution_import(
    rows: Sequence[ParsedAttributionRow],
    *,
    now: datetime | None = None,
) -> ImportResult:
    """Re-validate and apply ``rows`` atomically in a single transaction."""
    with transaction.atomic():
        plan = plan_attribution_import(rows)
        if plan.errors:
            raise AttributionImportError(plan.errors)

        applied_at = now if now is not None else timezone.now()
        to_update: list[Activity] = []
        for update in plan.updates:
            update.activity.attribute_to(
                update.target_owner,
                by=update.target_by,
                at=applied_at,
                note=update.target_note,
            )
            to_update.append(update.activity)

        if to_update:
            Activity.objects.bulk_update(to_update, _ATTRIBUTION_FIELDS, batch_size=_CHUNK_SIZE)

        return ImportResult(
            updated=len(to_update),
            unchanged=plan.unchanged,
            skipped_human=plan.skipped_human,
        )


def serialize_parsed_rows(rows: Sequence[ParsedAttributionRow]) -> list[dict[str, Any]]:
    """Serialize parsed rows into JSON-compatible dicts for session storage."""
    return [
        {
            "line_number": row.line_number,
            "activity_id": row.activity_id,
            "owner_name": row.owner_name,
            "by": row.by,
            "note": row.note,
        }
        for row in rows
    ]


def deserialize_parsed_rows(data: Sequence[Mapping[str, Any]]) -> list[ParsedAttributionRow]:
    """Restore ``ParsedAttributionRow`` objects from session storage."""
    return [
        ParsedAttributionRow(
            line_number=int(item["line_number"]),
            activity_id=int(item["activity_id"]),
            owner_name=str(item["owner_name"]) if item.get("owner_name") is not None else None,
            by=str(item["by"]),
            note=item["note"] if isinstance(item.get("note"), dict) else None,
        )
        for item in data
    ]
