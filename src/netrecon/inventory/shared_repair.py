"""Mark a MAC as shared and split its past into per-device appearances (#315).

The interface's history is cut into sessions: runs of scan runs, sightings
and facts with no silence longer than the session gap, further cut where a
hostname or SSH host key changes to a different one. Sessions that share
evidence make one identity, attributed like a session at ingest. The user
sees one row per session, with the device it will go to, and can override
each before the history is moved.
"""

import bisect
import dataclasses
from collections import Counter
from collections.abc import Sequence
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from netrecon.inventory.identity import (
    Token,
    append_note,
    describe,
    device_label,
    full_hostnames,
    is_strong,
    token,
)
from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, ScanRequest, ScanRun, SharedMac
from netrecon.inventory.shared import (
    TICK,
    Attribution,
    appearance_on,
    attribute,
    can_mark_shared,
    move_rows,
    refresh_bounds,
    session_gap,
)

HOME = "home"


@dataclasses.dataclass(frozen=True)
class Session:
    start: datetime
    end: datetime
    evidence: frozenset[Token]
    # Index into SharingPlan.identities, or None without strong evidence.
    identity: int | None = None
    addresses: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class Identity:
    evidence: frozenset[Token]
    attribution: Attribution

    def label(self) -> str:
        names = sorted(value for kind, value in self.evidence if kind == "hostname")
        if names:
            return ", ".join(names)
        return describe(min(t for t in self.evidence if is_strong(t)))


@dataclasses.dataclass(frozen=True)
class SharingPlan:
    interface: Interface
    # The interface's device becomes the home device when it has no other interface.
    reuse_device_as_home: bool
    sessions: tuple[Session, ...]
    identities: tuple[Identity, ...]
    defaults: tuple[str, ...]
    choices: tuple[tuple[str, str], ...]

    def session_keys(self) -> list[str]:
        return [session.start.isoformat() for session in self.sessions]


@dataclasses.dataclass(frozen=True)
class SharingResult:
    shared: SharedMac
    sessions: int
    devices: tuple[Device, ...]


type _Span = tuple[datetime, datetime]
type _Event = tuple[datetime, bool, Token]


def _merge_spans(spans: Sequence[_Span]) -> list[_Span]:
    gap = session_gap()
    merged: list[_Span] = []
    for first, last in sorted(spans):
        if merged and first <= merged[-1][1] + gap:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return merged


def _segments(span: _Span, events: Sequence[_Event]) -> list[Session]:
    """Cut ``span`` where a hostname or host key changes to another value.
    Evidence attributes a segment from its start, as at ingest."""
    starts = [span[0]]
    evidence: list[set[Token]] = [set()]
    current: dict[str, str] = {}
    for when, _supporting, event_token in events:
        kind, value = event_token
        if is_strong(event_token) and current.get(kind, value) != value and when > starts[-1]:
            starts.append(when)
            evidence.append(set())
            current = {}
        if is_strong(event_token):
            current.setdefault(kind, value)
        evidence[-1].add(event_token)
    ends = [start - TICK for start in starts[1:]] + [span[1]]
    return [Session(start, end, frozenset(tokens)) for start, end, tokens in zip(starts, ends, evidence, strict=True)]


def _identities(sessions: list[Session], exclude: int) -> tuple[list[Session], list[Identity]]:
    """Group sessions that share strong evidence, and attribute each group."""
    groups: list[tuple[set[Token], list[int]]] = []
    for index, session in enumerate(sessions):
        strong = {t for t in session.evidence if is_strong(t)}
        if not strong:
            continue
        joined = [group for group in groups if group[0] & strong]
        tokens, members = set(strong), [index]
        for group in joined:
            tokens |= group[0]
            members += group[1]
            groups.remove(group)
        groups.append((tokens, members))
    groups.sort(key=lambda group: min(group[1]))
    identities: list[Identity] = []
    for number, (_tokens, members) in enumerate(groups):
        evidence = frozenset(t for index in members for t in sessions[index].evidence)
        identities.append(Identity(evidence, attribute(evidence, exclude_interfaces=[exclude])))
        for index in members:
            sessions[index] = dataclasses.replace(sessions[index], identity=number)
    return sessions, identities


def _with_addresses(sessions: list[Session], sightings: Sequence[AddressSighting]) -> list[Session]:
    return [
        dataclasses.replace(
            session,
            addresses=tuple(
                sorted({s.address for s in sightings if s.first_seen <= session.end and s.last_seen >= session.start})
            ),
        )
        for session in sessions
    ]


def _default(session: Session, identities: Sequence[Identity]) -> str:
    if session.identity is None:
        return HOME
    identity = identities[session.identity]
    if identity.attribution.device is not None:
        return f"device:{identity.attribution.device.pk}"
    return f"new:{session.identity}" if identity.attribution.unmatched else HOME


def _choices(interface: Interface, identities: Sequence[Identity], *, reuse: bool) -> list[tuple[str, str]]:
    home_label = f"Home: {device_label(interface.device)}" if reuse else "Home: new device for the shared MAC"
    choices = [(HOME, home_label)]
    choices += [(f"new:{index}", f"New device ({identity.label()})") for index, identity in enumerate(identities)]
    device_ids = {pk for identity in identities for pk in identity.attribution.candidates}
    if not reuse:
        device_ids.add(interface.device_id)
    for device in Device.objects.filter(pk__in=device_ids).order_by("pk"):
        choices.append((f"device:{device.pk}", device_label(device)))
    return choices


def plan_sharing(interface: Interface) -> SharingPlan:
    """How marking ``interface`` as shared would split its history."""
    sightings = list(AddressSighting.objects.filter(interface=interface))
    facts = list(Fact.objects.filter(interface=interface))
    runs = ScanRun.objects.filter(interfaces=interface).values_list("started", flat=True)
    spans = [(started, started) for started in runs]
    spans += [(row.first_seen, row.last_seen) for row in sightings]
    spans += [(row.first_seen, row.last_seen) for row in facts]
    tokens = {t: t for fact in facts if (t := token(fact.source, fact.key, fact.value)) is not None}
    tokens |= full_hostnames(tokens)
    events: list[_Event] = []
    for fact in facts:
        raw = token(fact.source, fact.key, fact.value)
        fact_token = tokens.get(raw) if raw is not None else None
        if fact_token is not None:
            supporting = not is_strong(fact_token)
            events += [(fact.first_seen, supporting, fact_token), (fact.last_seen, supporting, fact_token)]
    events.sort()
    sessions: list[Session] = []
    for span in _merge_spans(spans):
        sessions += _segments(span, [e for e in events if span[0] <= e[0] <= span[1]])
    sessions, identities = _identities(sessions, interface.pk)
    sessions = _with_addresses(sessions, sightings)
    reuse = not interface.device.interfaces.exclude(pk=interface.pk).exists()
    return SharingPlan(
        interface=interface,
        reuse_device_as_home=reuse,
        sessions=tuple(sessions),
        identities=tuple(identities),
        defaults=tuple(_default(session, identities) for session in sessions),
        choices=tuple(_choices(interface, identities, reuse=reuse)),
    )


def _split_rows(
    rows: Sequence[AddressSighting | Fact], starts: Sequence[datetime], targets: Sequence[Interface]
) -> None:
    """Put each part of each row on its session's appearance, cutting rows at session starts."""
    for row in rows:
        first = bisect.bisect_right(starts, row.first_seen) - 1
        last = bisect.bisect_right(starts, row.last_seen) - 1
        pieces: list[tuple[Interface, datetime, datetime]] = []
        for index in range(max(first, 0), max(last, 0) + 1):
            low = row.first_seen if index == max(first, 0) else starts[index]
            high = row.last_seen if index == max(last, 0) else starts[index + 1] - TICK
            if pieces and pieces[-1][0].pk == targets[index].pk:
                pieces[-1] = (pieces[-1][0], pieces[-1][1], high)
            else:
                pieces.append((targets[index], low, high))
        for number, (target, low, high) in enumerate(pieces):
            if number:
                row.pk = None
                row._state.adding = True
            row.interface = target
            row.first_seen, row.last_seen = low, max(low, high)
            row.save()


def _target_devices(plan: SharingPlan, choices: Sequence[str], home: Device, when: datetime) -> list[Device]:
    made: dict[str, Device] = {}
    devices: list[Device] = []
    mac = plan.interface.mac
    for choice in choices:
        if choice == HOME:
            devices.append(home)
        elif choice.startswith("new:"):
            if choice not in made:
                identity = plan.identities[int(choice.removeprefix("new:"))]
                made[choice] = Device.objects.create(
                    first_seen=when,
                    last_seen=when,
                    notes=append_note("", f"Made for shared MAC {mac}: {identity.label()}.", now=when),
                )
            devices.append(made[choice])
        else:
            devices.append(Device.objects.get(pk=int(choice.removeprefix("device:"))))
    return devices


def _note_devices(devices: Sequence[Device], targets: Sequence[Device], mac: str, actor: str, when: datetime) -> None:
    counts = Counter(device.pk for device in targets)
    labels = {device.pk: device_label(device) for device in targets}
    summary = ", ".join(f"{n} to {labels[pk]}" for pk, n in sorted(counts.items()))
    actor_part = f" by {actor}" if actor else ""
    entry = f"Marked {mac} as shared{actor_part}" + (f": sessions {summary}." if summary else ".")
    for device in {device.pk: device for device in devices}.values():
        device.refresh_from_db(fields=["notes"])
        device.notes = append_note(device.notes, entry, now=when)
        device.save(update_fields=["notes"])


def _move_by_time(original: Interface, starts: Sequence[datetime], targets: Sequence[Interface]) -> None:
    def target_at(when: datetime) -> Interface:
        return targets[max(bisect.bisect_right(starts, when) - 1, 0)]

    through = ScanRun.interfaces.through
    for link in through.objects.filter(interface=original).select_related("scanrun"):
        target = target_at(link.scanrun.started)
        if target.pk != original.pk:
            through.objects.get_or_create(scanrun_id=link.scanrun_id, interface=target)
            link.delete()
    for event in Event.objects.filter(interface=original):
        target = target_at(event.created)
        Event.objects.filter(pk=event.pk).update(interface=target, device=target.device)
    for scan_request in ScanRequest.objects.filter(interface=original):
        target = target_at(scan_request.created)
        ScanRequest.objects.filter(pk=scan_request.pk).update(interface=target, device=target.device)


def mark_shared(
    interface: Interface,
    choices: Sequence[str],
    *,
    session_keys: Sequence[str],
    actor: str = "",
    now: datetime | None = None,
) -> SharingResult:
    """Mark ``interface``'s MAC as shared, putting each session on the device
    in ``choices`` (one per session, from the plan's choices).
    ``session_keys`` are the plan's the user saw: if the history has changed
    since, nothing is done."""
    when = now or timezone.now()
    with transaction.atomic():
        original = Interface.objects.select_related("device").get(pk=interface.pk)
        if not can_mark_shared(original):
            raise ValueError(f"Cannot mark {original.mac} as shared.")
        plan = plan_sharing(original)
        if list(session_keys) != plan.session_keys() or len(choices) != len(plan.sessions):
            raise ValueError("The history changed: review it again.")
        allowed = {value for value, _label in plan.choices}
        if any(choice not in allowed for choice in choices):
            raise ValueError("Unknown device choice.")

        old_device = original.device
        home = (
            old_device
            if plan.reuse_device_as_home
            else Device.objects.create(
                friendly_name=f"Shared MAC {original.mac}", first_seen=original.first_seen, last_seen=original.last_seen
            )
        )
        shared = SharedMac.objects.create(mac=original.mac, home_device=home, marked_at=when)
        original.shared_mac = shared
        original.save(update_fields=["shared_mac"])
        home_appearance = appearance_on(shared, home, seen=original.first_seen)

        devices = _target_devices(plan, choices, home, when)
        starts = [session.start for session in plan.sessions]
        targets = [
            appearance_on(shared, device, seen=session.start)
            for device, session in zip(devices, plan.sessions, strict=True)
        ]
        if targets:
            _split_rows(list(AddressSighting.objects.filter(interface=original)), starts, targets)
            _split_rows(list(Fact.objects.filter(interface=original)), starts, targets)
            _move_by_time(original, starts, targets)
            last = plan.sessions[-1]
            shared.active = targets[-1]
            shared.session_start = last.start
            shared.session_last_seen = last.end
            shared.session_evidence = [list(t) for t in sorted(last.evidence)]
        else:
            shared.active = home_appearance
        shared.save()

        appearances = list(Interface.objects.filter(shared_mac=shared))
        if old_device.pk != home.pk and all(target.pk != original.pk for target in targets):
            move_rows(original, home_appearance)
            appearances = [a for a in appearances if a.pk != original.pk]
            original.delete()
        refresh_bounds(appearances, [old_device.pk])
        _note_devices([old_device, home, *devices], devices, original.mac, actor, when)
    return SharingResult(shared=shared, sessions=len(plan.sessions), devices=tuple(dict.fromkeys(devices)))
