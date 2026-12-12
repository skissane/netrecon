"""Tests for rule-based automatic activity attribution."""

from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext

from netrecon.inventory.activity_rules import (
    RuleAttributionResult,
    RuleMatch,
    apply_owner_rules,
    aw_os_user,
    format_rule_result_message,
    resolve_owner_rule,
)
from netrecon.inventory.models import Activity, ActivityWatchTarget, Device, Owner
from tests.inventory.factories import T0, make_activity, make_interface, make_owner


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        ("alice/aw-watcher-window_host", "alice"),
        ("bob/bucket/with/slashes", "bob"),
        ("no-slash", None),
        ("/leading-slash", None),
        ("", None),
    ],
)
def test_aw_os_user(subject: str, expected: str | None) -> None:
    assert aw_os_user(subject) == expected


def test_resolve_owner_rule_pure() -> None:
    alice = Owner(pk=1, name="Alice", kind=Owner.Kind.PERSON)
    bob = Owner(pk=2, name="Bob", kind=Owner.Kind.PERSON)
    room = Owner(pk=3, name="Living Room", kind=Owner.Kind.ROOM)
    household = Owner(pk=4, name="Household", kind=Owner.Kind.HOUSEHOLD)

    alice_device = Device(pk=10, owner=alice, first_seen=T0, last_seen=T0)
    room_device = Device(pk=11, owner=room, first_seen=T0, last_seen=T0)
    household_device = Device(pk=12, owner=household, first_seen=T0, last_seen=T0)
    unowned_device = Device(pk=13, owner=None, first_seen=T0, last_seen=T0)
    t1 = T0 + timedelta(minutes=5)

    # Open interval is skipped.
    open_cast = Activity(device=alice_device, source=Activity.Source.CAST, subject="YouTube", start=T0, end=None)
    assert resolve_owner_rule(open_cast, aw_target_owners={}) is None

    # Human and AI attributions (owner or unknown) are skipped.
    for by in (Activity.AttributedBy.HUMAN, Activity.AttributedBy.AI):
        attributed = Activity(
            device=alice_device,
            source=Activity.Source.CAST,
            subject="YouTube",
            start=T0,
            end=t1,
            attribution=Activity.Attribution.OWNER,
            attributed_to=bob,
            attributed_by=by,
            attributed_at=t1,
        )
        assert resolve_owner_rule(attributed, aw_target_owners={}) is None

    unknown = Activity(
        device=alice_device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=t1,
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=t1,
    )
    assert resolve_owner_rule(unknown, aw_target_owners={}) is None

    # Rule attributions are recomputed.
    prior_rule = Activity(
        device=alice_device,
        source=Activity.Source.CAST,
        subject="YouTube",
        start=T0,
        end=t1,
        attribution=Activity.Attribution.OWNER,
        attributed_to=bob,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=t1,
    )
    assert resolve_owner_rule(prior_rule, aw_target_owners={}) == RuleMatch(owner=alice, note={"rule": "device_owner"})

    # Closed Cast activity on person-owned device matches device_owner.
    closed_cast = Activity(device=alice_device, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
    assert resolve_owner_rule(closed_cast, aw_target_owners={}) == RuleMatch(owner=alice, note={"rule": "device_owner"})

    # Room, household, and unowned devices do not match.
    for dev in (room_device, household_device, unowned_device):
        act = Activity(device=dev, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
        assert resolve_owner_rule(act, aw_target_owners={}) is None

    # AW target owner takes precedence over a different person device owner.
    aw_bob = Activity(
        device=alice_device,
        source=Activity.Source.AW,
        subject="bob/aw-watcher-window_desk",
        start=T0,
        end=t1,
    )
    assert resolve_owner_rule(aw_bob, aw_target_owners={(10, "bob"): bob}) == RuleMatch(
        owner=bob, note={"rule": "activitywatch_target", "os_user": "bob"}
    )

    # Ambiguous AW target conflict (sentinel None) skips rather than falling back to device owner.
    assert resolve_owner_rule(aw_bob, aw_target_owners={(10, "bob"): None}) is None

    # Non-person AW target owner is ignored.
    assert resolve_owner_rule(aw_bob, aw_target_owners={(10, "bob"): room}) is None

    # AW activity without a matching AW target falls back to person device owner.
    assert resolve_owner_rule(aw_bob, aw_target_owners={}) == RuleMatch(owner=alice, note={"rule": "device_owner"})


def test_format_rule_result_message() -> None:
    assert format_rule_result_message(RuleAttributionResult(0, 0, 0)) == "no activities matched owner rules"
    assert (
        format_rule_result_message(RuleAttributionResult(1, 1, 0))
        == "attributed 1 activity by rule (from device owner)"
    )
    assert (
        format_rule_result_message(RuleAttributionResult(2, 0, 2))
        == "attributed 2 activities by rule (from ActivityWatch target)"
    )
    assert (
        format_rule_result_message(RuleAttributionResult(3, 1, 2))
        == "attributed 3 activities by rule (2 from ActivityWatch target, 1 from device owner)"
    )
    assert format_rule_result_message(RuleAttributionResult(0, 0, 0, cleared=1)) == "cleared 1 rule attribution"
    assert (
        format_rule_result_message(RuleAttributionResult(1, 1, 0, cleared=2))
        == "attributed 1 activity by rule (from device owner); cleared 2 rule attributions"
    )


@pytest.mark.django_db
def test_apply_owner_rules_device_and_aw_target() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    room = make_owner("Living Room", kind=Owner.Kind.ROOM)
    household = make_owner("Household", kind=Owner.Kind.HOUSEHOLD)

    alice_dev = make_interface("02:00:5e:00:00:01").device
    alice_dev.owner = alice
    alice_dev.save(update_fields=["owner"])

    room_dev = make_interface("02:00:5e:00:00:02").device
    room_dev.owner = room
    room_dev.save(update_fields=["owner"])

    household_dev = make_interface("02:00:5e:00:00:03").device
    household_dev.owner = household
    household_dev.save(update_fields=["owner"])

    shared_pc = make_interface("02:00:5e:00:00:04").device

    ActivityWatchTarget.objects.create(device=shared_pc, os_user="bob", owner=bob, port=5601, api_key="k1")
    ActivityWatchTarget.objects.create(device=alice_dev, os_user="bob", owner=bob, port=5602, api_key="k2")
    ActivityWatchTarget.objects.create(device=alice_dev, os_user="alice", owner=None, port=5603, api_key="k3")

    t1 = T0 + timedelta(minutes=10)
    run_at = T0 + timedelta(hours=1)

    # Eligible activities:
    alice_cast = make_activity(alice_dev, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
    alice_aw_fallback = make_activity(
        alice_dev, source=Activity.Source.AW, subject="alice/aw-watcher-window_desk", start=T0, end=t1, source_key="1"
    )
    alice_dev_bob_aw = make_activity(
        alice_dev, source=Activity.Source.AW, subject="bob/aw-watcher-window_desk", start=T0, end=t1, source_key="2"
    )
    shared_bob_aw = make_activity(
        shared_pc, source=Activity.Source.AW, subject="bob/aw-watcher-window_desk", start=T0, end=t1, source_key="3"
    )

    # Ineligible activities:
    alice_open = make_activity(alice_dev, source=Activity.Source.CAST, subject="Netflix", start=t1, end=None)
    room_cast = make_activity(room_dev, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
    household_cast = make_activity(household_dev, source=Activity.Source.CAST, subject="YouTube", start=T0, end=t1)
    shared_other_aw = make_activity(
        shared_pc, source=Activity.Source.AW, subject="carol/aw-watcher-window_desk", start=T0, end=t1, source_key="4"
    )

    result = apply_owner_rules(now=run_at)
    assert result == RuleAttributionResult(attributed=4, by_device_owner=2, by_aw_target=2)

    for act in (alice_cast, alice_aw_fallback, alice_dev_bob_aw, shared_bob_aw):
        act.refresh_from_db()
        act.full_clean()

    assert (alice_cast.attribution, alice_cast.attributed_to, alice_cast.attributed_by, alice_cast.attributed_at) == (
        Activity.Attribution.OWNER,
        alice,
        Activity.AttributedBy.RULE,
        run_at,
    )
    assert alice_cast.attribution_note == {"rule": "device_owner"}

    assert (alice_aw_fallback.attributed_to, alice_aw_fallback.attributed_by, alice_aw_fallback.attribution_note) == (
        alice,
        Activity.AttributedBy.RULE,
        {"rule": "device_owner"},
    )
    assert (alice_dev_bob_aw.attributed_to, alice_dev_bob_aw.attributed_by, alice_dev_bob_aw.attribution_note) == (
        bob,
        Activity.AttributedBy.RULE,
        {"rule": "activitywatch_target", "os_user": "bob"},
    )
    assert (shared_bob_aw.attributed_to, shared_bob_aw.attributed_by, shared_bob_aw.attribution_note) == (
        bob,
        Activity.AttributedBy.RULE,
        {"rule": "activitywatch_target", "os_user": "bob"},
    )

    for untouched in (alice_open, room_cast, household_cast, shared_other_aw):
        untouched.refresh_from_db()
        assert untouched.attribution is None
        assert untouched.attributed_to is None
        assert untouched.attributed_by is None

    # Idempotent on repeated runs.
    assert apply_owner_rules(now=run_at + timedelta(minutes=5)) == RuleAttributionResult(0, 0, 0)


@pytest.mark.django_db
def test_apply_owner_rules_preserves_existing_attributions() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    dev = make_interface("02:00:5e:00:00:10").device
    dev.owner = alice
    dev.save(update_fields=["owner"])

    t1 = T0 + timedelta(minutes=5)
    human_owner = make_activity(
        dev,
        start=T0,
        end=t1,
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=t1,
        attribution_note={"reason": "borrowed"},
    )
    human_unknown = make_activity(
        dev,
        start=t1,
        end=t1 + timedelta(minutes=5),
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.HUMAN,
        attributed_at=t1,
    )
    ai_owner = make_activity(
        dev,
        start=t1 + timedelta(minutes=5),
        end=t1 + timedelta(minutes=10),
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=t1,
    )
    ai_unknown = make_activity(
        dev,
        start=t1 + timedelta(minutes=10),
        end=t1 + timedelta(minutes=15),
        attribution=Activity.Attribution.UNKNOWN,
        attributed_by=Activity.AttributedBy.AI,
        attributed_at=t1,
    )
    prior_rule = make_activity(
        dev,
        start=t1 + timedelta(minutes=15),
        end=t1 + timedelta(minutes=20),
        attributed_to=bob,
        attribution=Activity.Attribution.OWNER,
        attributed_by=Activity.AttributedBy.RULE,
        attributed_at=t1,
        attribution_note={"rule": "device_owner"},
    )

    assert apply_owner_rules(now=t1 + timedelta(hours=1)) == RuleAttributionResult(1, 1, 0)

    human_owner.refresh_from_db()
    assert (human_owner.attributed_to, human_owner.attributed_by, human_owner.attribution_note) == (
        bob,
        Activity.AttributedBy.HUMAN,
        {"reason": "borrowed"},
    )
    human_unknown.refresh_from_db()
    assert (human_unknown.attribution, human_unknown.attributed_by) == (
        Activity.Attribution.UNKNOWN,
        Activity.AttributedBy.HUMAN,
    )
    ai_owner.refresh_from_db()
    assert (ai_owner.attributed_to, ai_owner.attributed_by) == (bob, Activity.AttributedBy.AI)
    ai_unknown.refresh_from_db()
    assert (ai_unknown.attribution, ai_unknown.attributed_by) == (
        Activity.Attribution.UNKNOWN,
        Activity.AttributedBy.AI,
    )
    # The stale rule attribution is recomputed from the current device owner.
    prior_rule.refresh_from_db()
    assert (prior_rule.attributed_to, prior_rule.attributed_by) == (alice, Activity.AttributedBy.RULE)


@pytest.mark.django_db
def test_apply_owner_rules_recomputes_rule_attributions() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    room = make_owner("Study", kind=Owner.Kind.ROOM)
    dev = make_interface("02:00:5e:00:00:30").device
    dev.owner = alice
    dev.save(update_fields=["owner"])
    target = ActivityWatchTarget.objects.create(device=dev, os_user="bob")
    t1 = T0 + timedelta(minutes=5)
    aw = make_activity(dev, source=Activity.Source.AW, subject="bob/aw-watcher-window_desk", start=T0, end=t1)

    # No target owner yet: the device owner rule applies.
    assert apply_owner_rules(now=t1) == RuleAttributionResult(1, 1, 0)
    aw.refresh_from_db()
    assert aw.attributed_to == alice

    # Setting the target owner moves it.
    target.owner = bob
    target.save(update_fields=["owner"])
    assert apply_owner_rules(now=t1) == RuleAttributionResult(1, 0, 1)
    aw.refresh_from_db()
    assert (aw.attributed_to, aw.attribution_note) == (bob, {"rule": "activitywatch_target", "os_user": "bob"})

    # No rule matches any more: cleared.
    target.owner = None
    target.save(update_fields=["owner"])
    dev.owner = room
    dev.save(update_fields=["owner"])
    assert apply_owner_rules(now=t1) == RuleAttributionResult(0, 0, 0, cleared=1)
    aw.refresh_from_db()
    assert aw.attribution is None
    assert aw.attributed_to_id is None
    assert aw.attributed_by is None


@pytest.mark.django_db
def test_apply_owner_rules_scoping_and_empty_short_circuit() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    dev1 = make_interface("02:00:5e:00:00:21").device
    dev2 = make_interface("02:00:5e:00:00:22").device
    dev1.owner = alice
    dev2.owner = alice
    dev1.save(update_fields=["owner"])
    dev2.save(update_fields=["owner"])

    t1 = T0 + timedelta(minutes=5)
    a1 = make_activity(dev1, start=T0, end=t1)
    a2 = make_activity(dev1, start=t1, end=t1 + timedelta(minutes=5))
    b1 = make_activity(dev2, start=T0, end=t1)

    with CaptureQueriesContext(connection) as queries:
        assert apply_owner_rules(activity_ids=[]) == RuleAttributionResult(0, 0, 0)
        assert apply_owner_rules(device_ids=[]) == RuleAttributionResult(0, 0, 0)
    assert len(queries) == 0

    assert apply_owner_rules(activity_ids=[a1.pk]) == RuleAttributionResult(1, 1, 0)
    a1.refresh_from_db()
    a2.refresh_from_db()
    b1.refresh_from_db()
    assert a1.attributed_to == alice
    assert a2.attribution is None
    assert b1.attribution is None

    assert apply_owner_rules(device_ids=[dev2.pk]) == RuleAttributionResult(1, 1, 0)
    a2.refresh_from_db()
    b1.refresh_from_db()
    assert a2.attribution is None
    assert b1.attributed_to == alice


@pytest.mark.django_db
def test_apply_owner_rules_disabled_and_conflicting_aw_targets() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    t1 = T0 + timedelta(minutes=5)

    # Disabled target still backfills historical activities.
    dev_disabled = make_interface("02:00:5e:00:00:31").device
    ActivityWatchTarget.objects.create(
        device=dev_disabled, os_user="alice", owner=alice, enabled=False, port=5601, api_key="k1"
    )
    hist_act = make_activity(
        dev_disabled, source=Activity.Source.AW, subject="alice/aw-watcher-window_desk", start=T0, end=t1
    )

    # Enabled target takes precedence over disabled target for the same (device, os_user).
    dev_override = make_interface("02:00:5e:00:00:32").device
    ActivityWatchTarget.objects.create(
        device=dev_override, os_user="user1", owner=alice, enabled=False, port=5601, api_key="k2"
    )
    ActivityWatchTarget.objects.create(
        device=dev_override, os_user="user1", owner=bob, enabled=True, port=5602, api_key="k3"
    )
    override_act = make_activity(
        dev_override, source=Activity.Source.AW, subject="user1/aw-watcher-window_desk", start=T0, end=t1
    )

    # Two enabled targets with conflicting person owners for the same (device, os_user) are skipped.
    dev_conflict = make_interface("02:00:5e:00:00:33").device
    dev_conflict.owner = alice
    dev_conflict.save(update_fields=["owner"])
    ActivityWatchTarget.objects.create(
        device=dev_conflict, os_user="shared", owner=alice, enabled=True, port=5601, api_key="k4"
    )
    ActivityWatchTarget.objects.create(
        device=dev_conflict, os_user="shared", owner=bob, enabled=True, port=5602, api_key="k5"
    )
    conflict_act = make_activity(
        dev_conflict, source=Activity.Source.AW, subject="shared/aw-watcher-window_desk", start=T0, end=t1
    )

    result = apply_owner_rules(now=t1)
    assert result == RuleAttributionResult(attributed=2, by_device_owner=0, by_aw_target=2)

    hist_act.refresh_from_db()
    assert hist_act.attributed_to == alice
    assert hist_act.attributed_by == Activity.AttributedBy.RULE

    override_act.refresh_from_db()
    assert override_act.attributed_to == bob
    assert override_act.attributed_by == Activity.AttributedBy.RULE

    conflict_act.refresh_from_db()
    assert conflict_act.attribution is None
