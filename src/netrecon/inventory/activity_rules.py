"""Rule-based automatic attribution of closed ``Activity`` intervals.

Rules attribute closed intervals (``attributed_by="rule"``) whenever ownership
already identifies a single person:

1. An ``ActivityWatchTarget`` with a person ``owner`` (highest precedence for
   ``source="aw"`` matching ``(device_id, os_user)``).
2. A ``Device`` whose ``owner`` is a person (fallback for all sources).

Human and AI attributions and open intervals are never modified.
Rule attributions are recomputed on each run: changed when ownership changes,
cleared when no rule matches any more.
"""

import dataclasses
from collections import Counter
from collections.abc import Collection, Iterator, Mapping, Sequence
from datetime import datetime
from typing import Any

from django.db import transaction
from django.db.models import Q, QuerySet
from django.utils import timezone

from netrecon.inventory.models import Activity, ActivityWatchTarget, Owner

_CHUNK_SIZE = 500
_ATTRIBUTION_FIELDS = ["attributed_to", "attribution", "attributed_by", "attributed_at", "attribution_note"]


@dataclasses.dataclass(frozen=True)
class RuleMatch:
    """The owner and structured audit note produced by a matching owner rule."""

    owner: Owner
    note: dict[str, Any]


@dataclasses.dataclass(frozen=True)
class RuleAttributionResult:
    """Outcome counts from running owner rules over ``Activity`` rows."""

    attributed: int
    by_device_owner: int
    by_aw_target: int
    cleared: int = 0


def aw_os_user(subject: str) -> str | None:
    """Extract the OS username prefix from an ActivityWatch subject (``<os_user>/<bucket_id>``)."""
    os_user, sep, _bucket = subject.partition("/")
    if not sep or not os_user:
        return None
    return os_user


def resolve_owner_rule(
    activity: Activity,
    *,
    aw_target_owners: Mapping[tuple[int, str], Owner | None],
) -> RuleMatch | None:
    """Return the matching owner rule for ``activity``, or ``None`` if no rule applies.

    Rule attributions are ignored so they can be recomputed.
    """
    if activity.end is None:
        return None
    if activity.attributed_by is not None and activity.attributed_by != Activity.AttributedBy.RULE:
        return None

    if activity.source == Activity.Source.AW:
        os_user = aw_os_user(activity.subject)
        if os_user is not None:
            key = (activity.device_id, os_user)
            if key in aw_target_owners:
                target_owner = aw_target_owners[key]
                if target_owner is None or target_owner.kind != Owner.Kind.PERSON:
                    return None
                return RuleMatch(
                    owner=target_owner,
                    note={"rule": "activitywatch_target", "os_user": os_user},
                )

    device_owner = activity.device.owner
    if device_owner is not None and device_owner.kind == Owner.Kind.PERSON:
        return RuleMatch(
            owner=device_owner,
            note={"rule": "device_owner"},
        )

    return None


def _load_aw_target_owners(device_ids: Collection[int] | None) -> dict[tuple[int, str], Owner | None]:
    """Map ``(device_id, os_user)`` to its unambiguous person owner, or ``None`` on conflict.

    Enabled targets take precedence over disabled targets for the same
    ``(device_id, os_user)``; disabled targets are still considered when no
    enabled target exists so historical activities can be backfilled.
    """
    qs = ActivityWatchTarget.objects.filter(owner__isnull=False, owner__kind=Owner.Kind.PERSON).select_related("owner")
    if device_ids is not None:
        qs = qs.filter(device_id__in=device_ids)

    enabled_owners: dict[tuple[int, str], dict[int, Owner]] = {}
    disabled_owners: dict[tuple[int, str], dict[int, Owner]] = {}
    for target in qs:
        owner = target.owner
        if owner is None:
            continue
        key = (target.device_id, target.os_user)
        bucket = enabled_owners if target.enabled else disabled_owners
        bucket.setdefault(key, {})[owner.pk] = owner

    resolved: dict[tuple[int, str], Owner | None] = {}
    for key in enabled_owners.keys() | disabled_owners.keys():
        owners = enabled_owners[key] if key in enabled_owners else disabled_owners[key]
        if len(owners) == 1:
            resolved[key] = next(iter(owners.values()))
        else:
            resolved[key] = None
    return resolved


def _batches(activities: QuerySet[Activity], activity_ids: Collection[int] | None) -> Iterator[list[Activity]]:
    """``activities`` a chunk at a time, limited to ``activity_ids`` if given."""
    if activity_ids is not None:
        unique_ids = list(dict.fromkeys(activity_ids))
        for start in range(0, len(unique_ids), _CHUNK_SIZE):
            yield list(activities.filter(pk__in=unique_ids[start : start + _CHUNK_SIZE]))
        return
    last_pk = 0
    while batch := list(activities.filter(pk__gt=last_pk).order_by("pk")[:_CHUNK_SIZE]):
        yield batch
        last_pk = batch[-1].pk


def _apply_to_batch(
    activities: Sequence[Activity], aw_target_owners: Mapping[tuple[int, str], Owner | None], applied_at: datetime
) -> Counter[str]:
    """Attribute each activity a rule matches and clear earlier rule attributions that no longer hold.

    Counts the changes by the rule that made them, or ``cleared``."""
    changes: Counter[str] = Counter()
    to_update: list[Activity] = []
    for activity in activities:
        match = resolve_owner_rule(activity, aw_target_owners=aw_target_owners)
        by_rule = activity.attributed_by == Activity.AttributedBy.RULE
        if match is None:
            if by_rule:
                activity.clear_attribution()
                to_update.append(activity)
                changes["cleared"] += 1
            continue
        if by_rule and activity.attributed_to_id == match.owner.pk and activity.attribution_note == match.note:
            continue
        activity.attribute_to(
            match.owner,
            by=Activity.AttributedBy.RULE,
            at=applied_at,
            note=match.note,
        )
        to_update.append(activity)
        changes[match.note["rule"]] += 1
    if to_update:
        Activity.objects.bulk_update(to_update, _ATTRIBUTION_FIELDS, batch_size=_CHUNK_SIZE)
    return changes


def apply_owner_rules(
    *,
    activity_ids: Collection[int] | None = None,
    device_ids: Collection[int] | None = None,
    now: datetime | None = None,
) -> RuleAttributionResult:
    """Attribute closed activities by owner rules and recompute earlier rule attributions, atomically."""
    if (activity_ids is not None and not activity_ids) or (device_ids is not None and not device_ids):
        return RuleAttributionResult(attributed=0, by_device_owner=0, by_aw_target=0)

    changes: Counter[str] = Counter()
    with transaction.atomic():
        applied_at = now if now is not None else timezone.now()
        aw_target_owners = _load_aw_target_owners(device_ids)
        aw_device_ids = {device_id for device_id, _ in aw_target_owners}

        owner_filter = Q(device__owner__kind=Owner.Kind.PERSON)
        if aw_device_ids:
            owner_filter |= Q(source=Activity.Source.AW, device_id__in=aw_device_ids)

        activities = (
            Activity.objects.filter(end__isnull=False)
            .filter((Q(attribution__isnull=True) & owner_filter) | Q(attributed_by=Activity.AttributedBy.RULE))
            .select_related("device", "device__owner")
        )
        if device_ids is not None:
            activities = activities.filter(device_id__in=device_ids)
        for batch in _batches(activities, activity_ids):
            changes += _apply_to_batch(batch, aw_target_owners, applied_at)

    by_device_owner = changes["device_owner"]
    by_aw_target = changes["activitywatch_target"]
    return RuleAttributionResult(
        attributed=by_device_owner + by_aw_target,
        by_device_owner=by_device_owner,
        by_aw_target=by_aw_target,
        cleared=changes["cleared"],
    )


def format_rule_result_message(result: RuleAttributionResult) -> str:
    """Return a terse summary message for the admin flash banner."""
    cleared = f"cleared {result.cleared} rule {'attribution' if result.cleared == 1 else 'attributions'}"
    if result.attributed == 0:
        return cleared if result.cleared else "no activities matched owner rules"
    noun = "activity" if result.attributed == 1 else "activities"
    if result.by_aw_target and result.by_device_owner:
        detail = f"{result.by_aw_target} from ActivityWatch target, {result.by_device_owner} from device owner"
    elif result.by_aw_target:
        detail = "from ActivityWatch target"
    else:
        detail = "from device owner"
    attributed = f"attributed {result.attributed} {noun} by rule ({detail})"
    return f"{attributed}; {cleared}" if result.cleared else attributed
