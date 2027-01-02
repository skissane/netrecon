"""MACs shared by several devices, such as a USB-Ethernet dongle (#315).

A shared MAC has an ``Interface`` row, an appearance, on each device it has
been seen with, and one on its home device, the dongle itself. Sightings,
facts, events and scan run links stay on an appearance, so each device's
history is its own. Ingest splits the MAC's observations into sessions: a
session starts after a gap or with a DHCP request from no address, stays on
the home device until identity evidence arrives, and then moves to the
appearance of the device the evidence matches.
"""

import dataclasses
from collections import defaultdict
from collections.abc import Collection, Iterable
from datetime import datetime, timedelta

from django.conf import settings
from django.db.models import Count, F, Max, Min, Q
from django.utils import timezone

from netrecon.inventory.identity import (
    HOSTNAME,
    HOSTNAME_FACTS,
    NETBIOS_NAME_LENGTH,
    Token,
    append_note,
    describe,
    device_label,
    facts_q,
    is_strong,
    same_hostname,
    token,
)
from netrecon.inventory.models import (
    AddressSighting,
    CastStatus,
    Device,
    Event,
    Fact,
    Interface,
    ScanRequest,
    ScanRun,
    SharedMac,
)

# The instant before a boundary, where a row that spans it is cut.
TICK = timedelta(microseconds=1)


def session_gap() -> timedelta:
    """The longest silence within one session: the neighbour table's sighting gap."""
    return settings.NETRECON_NEIGH_INTERVAL * settings.NETRECON_GAP_INTERVALS


def not_home_q(prefix: str = "") -> Q:
    """Leaves out rows on a home appearance; ``prefix`` is a lookup path to the interface."""
    return ~Q(**{f"{prefix}shared_mac__home_device": F(f"{prefix}device")})


def interfaces_by_mac(macs: Collection[str]) -> dict[str, Interface]:
    """Each MAC's interface: for a shared MAC, the current session's appearance."""
    result: dict[str, Interface] = {}
    active_ids = set(SharedMac.objects.filter(mac__in=macs).values_list("active_id", flat=True))
    for interface in Interface.objects.filter(mac__in=macs).select_related("device"):
        if interface.shared_mac_id is None or interface.pk in active_ids:
            result[interface.mac] = interface
    return result


def is_home_appearance(interface: Interface) -> bool:
    shared = interface.shared_mac
    return shared is not None and shared.home_device_id == interface.device_id


@dataclasses.dataclass(frozen=True)
class Attribution:
    """The device some evidence identifies, or the devices it could be."""

    device: Device | None
    candidates: tuple[int, ...] = ()

    @property
    def unmatched(self) -> bool:
        return self.device is None and not self.candidates


def _evidence_q(tokens: Iterable[Token]) -> Q:
    hostname_q = Q()
    for source, key in sorted(HOSTNAME_FACTS):
        hostname_q |= Q(source=source, key=key)
    q = Q(pk__in=[])
    for kind, value in tokens:
        if kind == HOSTNAME:
            names = Q(value__iexact=value) | Q(value__istartswith=f"{value}.")
            if len(value) == NETBIOS_NAME_LENGTH:
                names |= Q(value__istartswith=value)
            elif len(value) > NETBIOS_NAME_LENGTH:
                names |= Q(source="netbios", value__iexact=value[:NETBIOS_NAME_LENGTH])
            q |= hostname_q & names
        else:
            q |= Q(key=kind, value=value)
    return q


def devices_with(tokens: Collection[Token], *, exclude_interfaces: Collection[int] = ()) -> dict[Token, set[int]]:
    """The non-ignored devices whose facts hold each token, home appearances left out."""
    rows = (
        Fact.objects.filter(_evidence_q(tokens) & facts_q())
        .filter(not_home_q("interface__"), interface__device__ignored=False)
        .exclude(interface_id__in=exclude_interfaces)
        .values_list("source", "key", "value", "interface__device_id")
        .distinct()
    )
    found: dict[Token, set[int]] = defaultdict(set)
    for source, key, value, device_id in rows:
        fact_token = token(source, key, value)
        if fact_token is None:
            continue
        for wanted in tokens:
            if wanted == fact_token or (
                wanted[0] == fact_token[0] == HOSTNAME and same_hostname(wanted[1], fact_token[1])
            ):
                found[wanted].add(device_id)
    return found


def attribute(tokens: Collection[Token], *, exclude_interfaces: Collection[int] = ()) -> Attribution:
    """The device that ``tokens`` identify.

    A host key beats a hostname. When strong evidence matches several devices,
    the one supporting evidence also matches wins, if only one does."""
    if not any(is_strong(t) for t in tokens):
        return Attribution(None)
    found = devices_with(tokens, exclude_interfaces=exclude_interfaces)
    by_hostkey = {pk for t, pks in found.items() if t[0].startswith("hostkey_") for pk in pks}
    candidates = by_hostkey or {pk for t, pks in found.items() if t[0] == HOSTNAME for pk in pks}
    if len(candidates) > 1:
        supported = {pk for t, pks in found.items() if not is_strong(t) for pk in pks} & candidates
        if len(supported) == 1:
            candidates = supported
    if len(candidates) == 1:
        return Attribution(Device.objects.get(pk=next(iter(candidates))), tuple(candidates))
    return Attribution(None, tuple(sorted(candidates)))


def _relink_scan_runs(src: Interface, dst: Interface, runs: Iterable[int]) -> None:
    through = ScanRun.interfaces.through
    run_ids = set(runs)
    if not run_ids:
        return
    linked = set(through.objects.filter(interface=dst, scanrun_id__in=run_ids).values_list("scanrun_id", flat=True))
    through.objects.bulk_create([through(scanrun_id=pk, interface=dst) for pk in sorted(run_ids - linked)])
    through.objects.filter(interface=src, scanrun_id__in=run_ids).delete()


def _cut_rows(rows: Iterable[AddressSighting | Fact], dst: Interface, since: datetime) -> None:
    """Move the part of each row from ``since`` on to ``dst``."""
    for row in rows:
        if row.first_seen >= since:
            row.interface = dst
            row.save(update_fields=["interface"])
            continue
        last = row.last_seen
        row.last_seen = max(row.first_seen, since - TICK)
        row.save(update_fields=["last_seen"])
        row.pk = None
        row._state.adding = True
        row.interface = dst
        row.first_seen = since
        row.last_seen = last
        row.save()


def move_rows(src: Interface, dst: Interface, *, since: datetime | None = None) -> None:
    """Move ``src``'s history from ``since`` (all of it if None) to ``dst``,
    cutting rows that span ``since``."""
    if since is None:
        AddressSighting.objects.filter(interface=src).update(interface=dst)
        Fact.objects.filter(interface=src).update(interface=dst)
        _relink_scan_runs(src, dst, src.scan_runs.values_list("pk", flat=True))
        Event.objects.filter(interface=src).update(interface=dst, device=dst.device)
        ScanRequest.objects.filter(interface=src).update(interface=dst, device=dst.device)
        if not hasattr(dst, "cast_status"):
            CastStatus.objects.filter(interface=src).update(interface=dst)
        return
    _cut_rows(AddressSighting.objects.filter(interface=src, last_seen__gte=since), dst, since)
    _cut_rows(Fact.objects.filter(interface=src, last_seen__gte=since), dst, since)
    _relink_scan_runs(src, dst, src.scan_runs.filter(started__gte=since).values_list("pk", flat=True))
    Event.objects.filter(interface=src, created__gte=since).update(interface=dst, device=dst.device)
    ScanRequest.objects.filter(interface=src, created__gte=since).update(interface=dst, device=dst.device)


def refresh_bounds(interfaces: Iterable[Interface], devices: Iterable[int] = ()) -> None:
    """Recompute the interfaces' intervals from their rows, then their devices'.
    An interface with no rows left keeps only its first_seen."""
    device_ids = set(devices)
    for interface in interfaces:
        spans = [
            AddressSighting.objects.filter(interface=interface).aggregate(
                first=Min("first_seen"), last=Max("last_seen")
            ),
            Fact.objects.filter(interface=interface).aggregate(first=Min("first_seen"), last=Max("last_seen")),
        ]
        firsts = [span["first"] for span in spans if span["first"] is not None]
        lasts = [span["last"] for span in spans if span["last"] is not None]
        interface.first_seen = min(firsts) if firsts else interface.first_seen
        interface.last_seen = max(lasts) if lasts else interface.first_seen
        interface.save(update_fields=["first_seen", "last_seen"])
        device_ids.add(interface.device_id)
    for device in Device.objects.filter(pk__in=device_ids):
        # Each device here has an interface: one of ``interfaces``, or the caller's.
        bounds = device.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        device.first_seen = bounds["first"]
        device.last_seen = bounds["last"]
        device.save(update_fields=["first_seen", "last_seen"])


def appearance_on(shared: SharedMac, device: Device, *, seen: datetime) -> Interface:
    """``shared``'s appearance on ``device``, created if missing."""
    existing = Interface.objects.filter(shared_mac=shared, device=device).select_related("device").first()
    if existing is not None:
        return existing
    template = Interface.objects.filter(shared_mac=shared).order_by("pk").first()
    return Interface.objects.create(
        mac=shared.mac,
        device=device,
        shared_mac=shared,
        vendor=template.vendor if template is not None else "",
        locally_administered=template.locally_administered if template is not None else False,
        first_seen=seen,
        last_seen=seen,
    )


def observation_tokens(source: str, facts: Iterable[tuple[str, str]]) -> set[Token]:
    return {t for key, value in facts if (t := token(source, key, value)) is not None}


def _switch_target(shared: SharedMac, active: Interface, tokens: set[Token], seen: datetime) -> Device | None:
    """The device a session moves to on this evidence, or None to stay put.

    Unknown evidence makes a new device only for a session still on the home
    device: an attributed laptop may announce something it hadn't before."""
    on_home = active.device_id == shared.home_device_id
    attribution = attribute(tokens)
    if attribution.device is not None:
        return attribution.device if attribution.device.pk != active.device_id else None
    if attribution.unmatched and on_home:
        evidence = ", ".join(describe(t) for t in sorted(tokens) if is_strong(t))
        return Device.objects.create(
            first_seen=shared.session_start or seen,
            last_seen=seen,
            notes=append_note("", f"Made for shared MAC {shared.mac}: {evidence}.", now=seen),
        )
    return None


def session_appearance(
    shared: SharedMac, *, seen: datetime, tokens: set[Token], starts_session: bool, gap: timedelta
) -> Interface:
    """The appearance an observation of ``shared`` goes on, moving the
    session's rows when its evidence identifies a device."""
    active = shared.active
    last = shared.session_last_seen
    if active is None or last is None or seen > last + gap or starts_session:
        home = Device.objects.get(pk=shared.home_device_id)
        active = appearance_on(shared, home, seen=seen)
        shared.session_start = seen
        shared.session_evidence = []
        last = seen
    known = {(kind, value) for kind, value in shared.session_evidence}
    if any(is_strong(t) for t in tokens - known):
        target = _switch_target(shared, active, tokens, seen)
        if target is not None:
            dst = appearance_on(shared, target, seen=seen)
            if active.device_id == shared.home_device_id:
                move_rows(active, dst, since=shared.session_start)
                refresh_bounds([active, dst])
            else:
                shared.session_start = seen
                known = set()
            active = dst
    shared.active = active
    shared.session_last_seen = max(last, seen)
    shared.session_evidence = [list(t) for t in sorted(known | tokens)]
    shared.save(update_fields=["active", "session_start", "session_last_seen", "session_evidence"])
    return Interface.objects.select_related("device").get(pk=active.pk)


def fold_for_merge(target: Device, source_ids: Collection[int]) -> None:
    """Before ``source_ids`` merge into ``target``, fold each shared MAC's
    appearances on them into one, the target's if it has one."""
    rows = Interface.objects.filter(device_id__in=[target.pk, *source_ids], shared_mac__isnull=False)
    groups: dict[int | None, list[Interface]] = defaultdict(list)
    for interface in rows.select_related("shared_mac").order_by("first_seen", "pk"):
        groups[interface.shared_mac_id].append(interface)
    for appearances in groups.values():
        if len(appearances) < 2:
            continue
        shared = appearances[0].shared_mac
        assert shared is not None
        keep = next(
            (a for a in appearances if a.device_id == target.pk),
            next((a for a in appearances if a.pk == shared.active_id), appearances[0]),
        )
        for other in appearances:
            if other.pk == keep.pk:
                continue
            move_rows(other, keep)
            if shared.active_id == other.pk:
                shared.active = keep
                shared.save(update_fields=["active"])
            other.delete()
        refresh_bounds([keep])


def is_home_device(device: Device) -> bool:
    return SharedMac.objects.filter(home_device=device).exists()


def can_mark_shared(interface: Interface) -> bool:
    return interface.shared_mac_id is None and not interface.is_self and not interface.device.is_host()


def can_unmark(shared: SharedMac) -> bool:
    """Only while the MAC has at most one appearance besides the home device's."""
    return shared.appearances.exclude(device_id=shared.home_device_id).count() <= 1


def _delete_if_empty(device: Device, heir: Device) -> bool:
    """Delete ``device`` if nothing but events and scan requests refer to it, handing those to ``heir``."""
    counts = Device.objects.filter(pk=device.pk).annotate(
        n_interfaces=Count("interfaces", distinct=True),
        n_activities=Count("activities", distinct=True),
        n_aw=Count("activitywatch_targets", distinct=True),
        n_ai=Count("ai_usage_targets", distinct=True),
    )
    row = counts.values("n_interfaces", "n_activities", "n_aw", "n_ai").get()
    if any(row.values()) or hasattr(device, "adb_target"):
        return False
    Event.objects.filter(device=device).update(device=heir)
    ScanRequest.objects.filter(device=device).update(device=heir)
    device.delete()
    return True


def unmark_shared(shared: SharedMac, *, actor: str = "", now: datetime | None = None) -> Interface:
    """Make ``shared`` an ordinary MAC again, on its one appearance besides
    the home device's (or on the home device's, if it has none)."""
    when = now or timezone.now()
    appearances = list(shared.appearances.select_related("device").order_by("pk"))
    others = [a for a in appearances if a.device_id != shared.home_device_id]
    if len(others) > 1:
        raise ValueError(f"Cannot unmark {shared.mac}: it's on {len(others)} devices besides its home device.")
    home = next((a for a in appearances if a.device_id == shared.home_device_id), None)
    keep = others[0] if others else home
    # A shared MAC always keeps its home appearance.
    assert keep is not None
    if home is not None and home.pk != keep.pk:
        move_rows(home, keep)
        home.delete()
    shared.active = None
    shared.save(update_fields=["active"])
    keep.shared_mac = None
    keep.save(update_fields=["shared_mac"])
    home_device = Device.objects.get(pk=shared.home_device_id)
    shared.delete()
    refresh_bounds([keep])
    actor_part = f" by {actor}" if actor else ""
    keep.device.notes = append_note(keep.device.notes, f"Unmarked {keep.mac} as shared{actor_part}.", now=when)
    keep.device.save(update_fields=["notes"])
    if home_device.pk != keep.device_id and not _delete_if_empty(home_device, keep.device):
        home_device.notes = append_note(
            home_device.notes,
            f"Unmarked {keep.mac} as shared{actor_part}; it's on {device_label(keep.device)}.",
            now=when,
        )
        home_device.save(update_fields=["notes"])
    return keep
