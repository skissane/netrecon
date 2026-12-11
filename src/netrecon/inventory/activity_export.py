"""Filter, query, and serialize ``Activity`` records to JSONL for offline attribution."""

import dataclasses
import json
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Any, Literal

from django.db.models import Prefetch, Q, QuerySet
from django.utils import timezone

from netrecon.core.durations import format_duration
from netrecon.inventory.models import Activity, CastStatus, Device, Owner

type AttributionFilter = Literal["unattributed", "attributed", "both"]

EXPORT_VERSION = 1
# ActivityWatch's AFK bucket type: it overlaps the window rows and says nothing about who.
_AW_AFK_BUCKET_TYPE = "afkstatus"
_ITERATOR_CHUNK_SIZE = 500


@dataclasses.dataclass(frozen=True)
class ActivityExportFilter:
    """Criteria for selecting ``Activity`` rows to export."""

    attribution: AttributionFilter = "unattributed"
    start_date: date | None = None
    end_date: date | None = None
    source: str = ""


def default_date_range(now: datetime | None = None) -> tuple[date, date]:
    """Return the inclusive 7-day local date range ending today."""
    local_now = timezone.localtime(now or timezone.now())
    today = local_now.date()
    return today - timedelta(days=6), today


def build_activity_queryset(filters: ActivityExportFilter, *, tz: tzinfo | None = None) -> QuerySet[Activity]:
    """Build the ordered queryset of completed, non-paused activities matching ``filters``.

    The date range selects activities that overlap it, not only those that start in it.
    """
    active_tz = tz if tz is not None else timezone.get_current_timezone()
    qs: QuerySet[Activity] = (
        Activity.objects.select_related("device", "device__owner", "attributed_to")
        .filter(end__isnull=False)
        .filter(
            ~Q(source=Activity.Source.CAST)
            | Q(data__player_state__isnull=True)
            | ~Q(data__player_state=CastStatus.PlayerState.PAUSED)
        )
        .filter(
            ~Q(source=Activity.Source.AW)
            | Q(data__bucket_type__isnull=True)
            | ~Q(data__bucket_type=_AW_AFK_BUCKET_TYPE)
        )
    )
    if filters.attribution == "unattributed":
        qs = qs.filter(attribution__isnull=True)
    elif filters.attribution == "attributed":
        qs = qs.filter(attribution__isnull=False)
    if filters.source:
        qs = qs.filter(source=filters.source)
    if filters.start_date is not None:
        start_dt = datetime.combine(filters.start_date, time.min, tzinfo=active_tz)
        qs = qs.filter(end__gt=start_dt)
    if filters.end_date is not None:
        end_dt = datetime.combine(filters.end_date + timedelta(days=1), time.min, tzinfo=active_tz)
        qs = qs.filter(start__lt=end_dt)
    return qs.order_by("start", "pk")


def _serialize_candidate_owner(owner: Owner) -> dict[str, Any]:
    return {
        "id": owner.pk,
        "name": owner.name,
        "notes": owner.notes,
    }


def build_header_record(
    *,
    filters: ActivityExportFilter,
    people: Sequence[Owner],
    households: Sequence[Owner],
    exported_at: datetime,
    time_zone: str,
) -> dict[str, Any]:
    """Build the first-line JSONL metadata record with candidate owners."""
    return {
        "type": "header",
        "version": EXPORT_VERSION,
        "exported_at": exported_at.astimezone(UTC).isoformat(),
        "time_zone": time_zone,
        "filters": {
            "attribution": filters.attribution,
            "start_date": filters.start_date.isoformat() if filters.start_date is not None else None,
            "end_date": filters.end_date.isoformat() if filters.end_date is not None else None,
            "source": filters.source or None,
        },
        "people": [_serialize_candidate_owner(owner) for owner in people],
        "households": [_serialize_candidate_owner(owner) for owner in households],
    }


def extract_useful_data(activity: Activity) -> dict[str, Any]:
    """Return the non-empty, non-redundant keys from ``activity.data``."""
    raw = activity.data
    if not isinstance(raw, dict):
        return {}

    result: dict[str, Any] = {}
    for key, value in raw.items():
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        result[key] = value

    if activity.source == Activity.Source.CAST:
        result.pop("player_state", None)
        result.pop("title", None)
        subject = activity.subject.strip()
        app_name = result.get("app_name")
        if isinstance(app_name, str) and app_name.strip() == subject:
            result.pop("app_name", None)
        if subject:
            result.pop("app_id", None)
    elif activity.source == Activity.Source.AW:
        # In state and detail already.
        for key in ("status", "app", "title"):
            result.pop(key, None)

    return result


def serialize_device(device: Device, room_usual_people: Mapping[int, list[str]]) -> dict[str, Any]:
    """Serialize a device and its owner (with ``usual_people`` for room owners)."""
    owner = device.owner
    owner_payload: dict[str, Any] | None = None
    if owner is not None:
        owner_payload = {
            "id": owner.pk,
            "name": owner.name,
            "kind": owner.kind,
        }
        if owner.kind == Owner.Kind.ROOM:
            owner_payload["usual_people"] = list(room_usual_people.get(owner.pk, []))
    return {
        "id": device.pk,
        "name": str(device),
        "owner": owner_payload,
    }


def serialize_attribution(activity: Activity) -> dict[str, Any] | None:
    """Serialize the current attribution of ``activity``, or ``None`` if unattributed."""
    if activity.attribution is None:
        return None
    owner = activity.attributed_to
    return {
        "status": activity.attribution,
        "owner_id": owner.pk if owner is not None else None,
        "owner_name": owner.name if owner is not None else None,
        "by": activity.attributed_by,
        "at": activity.attributed_at.astimezone(UTC).isoformat() if activity.attributed_at is not None else None,
        "note": activity.attribution_note,
    }


def build_activity_record(
    activity: Activity,
    *,
    room_usual_people: Mapping[int, list[str]],
    tz: tzinfo,
) -> dict[str, Any]:
    """Serialize one ``Activity`` row to a JSON-ready dictionary."""
    start_utc = activity.start.astimezone(UTC)
    start_local = timezone.localtime(activity.start, tz)
    end_utc = activity.end.astimezone(UTC) if activity.end is not None else None
    end_local = timezone.localtime(activity.end, tz) if activity.end is not None else None
    duration = activity.duration()
    return {
        "type": "activity",
        "id": activity.pk,
        "source": activity.source,
        "subject": activity.subject,
        "detail": activity.detail(),
        "state": activity.state,
        "start_utc": start_utc.isoformat(),
        "end_utc": end_utc.isoformat() if end_utc is not None else None,
        "start_local": start_local.isoformat(),
        "end_local": end_local.isoformat() if end_local is not None else None,
        "weekday": start_local.strftime("%A"),
        "duration_seconds": int(round(duration.total_seconds())),
        "duration": format_duration(duration, whole_seconds=True),
        "data": extract_useful_data(activity),
        "attribution": serialize_attribution(activity),
        "device": serialize_device(activity.device, room_usual_people),
    }


def export_filename(filters: ActivityExportFilter) -> str:
    """Return a descriptive ``.jsonl`` attachment filename for ``filters``."""
    if filters.start_date is not None and filters.end_date is not None:
        return f"activities-{filters.start_date.isoformat()}-to-{filters.end_date.isoformat()}.jsonl"
    if filters.start_date is not None:
        return f"activities-from-{filters.start_date.isoformat()}.jsonl"
    if filters.end_date is not None:
        return f"activities-to-{filters.end_date.isoformat()}.jsonl"
    return "activities.jsonl"


def iter_activity_jsonl(filters: ActivityExportFilter, *, now: datetime | None = None) -> Iterator[str]:
    """Stream UTF-8 JSONL lines: one header line followed by one line per matching activity."""
    exported_at = now if now is not None else timezone.now()
    tz = timezone.get_current_timezone()
    time_zone = timezone.get_current_timezone_name()

    owners = list(
        Owner.objects.prefetch_related(
            Prefetch("usual_people", queryset=Owner.objects.filter(kind=Owner.Kind.PERSON).order_by("name"))
        ).order_by("name")
    )
    people = [owner for owner in owners if owner.kind == Owner.Kind.PERSON]
    households = [owner for owner in owners if owner.kind == Owner.Kind.HOUSEHOLD]
    room_usual_people: dict[int, list[str]] = {
        owner.pk: [person.name for person in owner.usual_people.all()]
        for owner in owners
        if owner.kind == Owner.Kind.ROOM
    }

    header = build_header_record(
        filters=filters,
        people=people,
        households=households,
        exported_at=exported_at,
        time_zone=time_zone,
    )
    yield json.dumps(header, ensure_ascii=False) + "\n"

    queryset = build_activity_queryset(filters, tz=tz)
    for activity in queryset.iterator(chunk_size=_ITERATOR_CHUNK_SIZE):
        record = build_activity_record(activity, room_usual_people=room_usual_people, tz=tz)
        yield json.dumps(record, ensure_ascii=False) + "\n"
