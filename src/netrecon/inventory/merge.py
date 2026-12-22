"""Merge and split devices, and suggest merges from shared mDNS hostnames.

MAC randomisation and multi-interface hosts (for example Ethernet and Wi-Fi)
can make one physical device appear as several ``Device`` rows. These helpers
re-home interfaces, events and timestamps atomically without losing history.
"""

import contextlib
import dataclasses
import hashlib
import ipaddress
import json
import re
from collections import defaultdict
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime

from django.db import transaction
from django.db.models import Max, Min, Q
from django.utils import timezone

from netrecon.inventory.activity_rules import apply_owner_rules
from netrecon.inventory.models import (
    Activity,
    ActivityWatchTarget,
    AdbTarget,
    AiUsageSample,
    AiUsageTarget,
    Device,
    Event,
    Fact,
    Interface,
    MergeDismissal,
    ScanRequest,
)

# Default names that many separate devices share (iOS 16 and later name every
# iPhone "iPhone"), compared with spaces and underscores as hyphens.
_IGNORED_HOSTNAMES = frozenset(
    {
        "localhost",
        "android",
        "imac",
        "ipad",
        "iphone",
        "ipod",
        "ipod-touch",
        "mac",
        "mac-mini",
        "mac-studio",
        "macbook",
        "macbook-air",
        "macbook-pro",
    }
)
_HOSTKEY_PRIORITY: dict[str, int] = {
    "hostkey_ed25519": 0,
    "hostkey_ecdsa": 1,
    "hostkey_rsa": 2,
    "hostkey_dsa": 3,
}


@dataclasses.dataclass(frozen=True)
class MergeResult:
    target: Device
    merged_device_ids: tuple[int, ...]
    moved_macs: tuple[str, ...]
    moved_events: int
    moved_activities: int = 0


@dataclasses.dataclass(frozen=True)
class SplitResult:
    source_device: Device
    new_device: Device
    interface: Interface
    moved_events: int


@dataclasses.dataclass(frozen=True)
class MergeSuggestion:
    hostname: str
    devices: tuple[Device, ...]
    suggested_target: Device
    digest: str
    evidence: dict[int, list[str]]
    dismissed_at: datetime | None = None


def _append_note(existing: str, entry: str, *, now: datetime) -> str:
    timestamp = f"{now.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    line = f"{timestamp}: {entry}"
    trimmed = existing.rstrip()
    return f"{trimmed}\n{line}" if trimmed else line


def _device_label(device: Device) -> str:
    if device.friendly_name:
        return f'Device {device.pk} ("{device.friendly_name}")'
    return f"Device {device.pk}"


def _target_sort_key(device: Device) -> tuple[bool, bool, datetime, int]:
    return (not device.is_host(), not device.friendly_name, device.first_seen, device.pk)


def order_devices_for_merge(devices: Sequence[Device]) -> list[Device]:
    """Order candidate devices so the best default merge target comes first:
    this machine, then named devices before unnamed, then earliest
    ``first_seen``, then lowest PK."""
    return sorted(devices, key=_target_sort_key)


def _normalize_hostname(value: str) -> str:
    """Casefold and keep only the first label, so an mDNS name
    (``desk-pc.local``), a reverse DNS name (``desk-pc.lan``) and a WSD
    computer name (``DESK-PC``) match. An IP address literal normalises to
    the empty string."""
    name = value.strip().rstrip(".").casefold()
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(name)
        return ""
    return name.split(".", 1)[0]


def _move_ai_usage_targets(source_ids: Sequence[int], target: Device) -> None:
    """Move AI usage targets to ``target``; one that duplicates a target already there
    (same OS user and tool) hands its samples over and is deleted."""
    kept = {(t.os_user, t.tool): t for t in AiUsageTarget.objects.filter(device=target)}
    for ai_target in AiUsageTarget.objects.filter(device_id__in=source_ids).order_by("pk"):
        existing = kept.get((ai_target.os_user, ai_target.tool))
        if existing is None:
            ai_target.device = target
            ai_target.save(update_fields=["device"])
            kept[(ai_target.os_user, ai_target.tool)] = ai_target
        else:
            AiUsageSample.objects.filter(target=ai_target).update(target=existing)
            ai_target.delete()


def _move_adb_target(source_ids: Sequence[int], target: Device) -> None:
    """Move the first adb target to ``target`` unless it has one; any others go with their devices."""
    if AdbTarget.objects.filter(device=target).exists():
        return
    adb_target = AdbTarget.objects.filter(device_id__in=source_ids).order_by("pk").first()
    if adb_target is not None:
        adb_target.device = target
        adb_target.save(update_fields=["device"])


def merge_devices(
    target: Device,
    sources: Sequence[Device],
    *,
    actor: str = "",
    now: datetime | None = None,
) -> MergeResult:
    """Merge ``sources`` into ``target``, moving interfaces and events, keeping
    ``target``'s name/owner/category/notes/ignored, recording an audit note,
    and deleting the emptied source devices."""
    source_ids = list(dict.fromkeys(device.pk for device in sources))
    if not source_ids:
        raise ValueError("At least one source device is required to merge.")
    if target.pk in source_ids:
        raise ValueError("Target device cannot also be in sources.")

    when = now or timezone.now()

    with transaction.atomic():
        target_obj = Device.objects.get(pk=target.pk)
        fetched_by_id = {
            device.pk: device for device in Device.objects.filter(pk__in=source_ids).prefetch_related("interfaces")
        }
        if len(fetched_by_id) != len(source_ids):
            missing = [pk for pk in source_ids if pk not in fetched_by_id]
            raise Device.DoesNotExist(f"Source device(s) not found: {missing}")

        fetched_sources = [fetched_by_id[pk] for pk in source_ids]
        if any(device.is_host() for device in fetched_sources):
            raise ValueError("Cannot merge this machine into another device.")
        merged_labels = [_device_label(device) for device in fetched_sources]
        moved_macs = tuple(sorted(iface.mac for device in fetched_sources for iface in device.interfaces.all()))

        all_devices = [target_obj, *fetched_sources]
        fallback_first = min(device.first_seen for device in all_devices)
        fallback_last = max(device.last_seen for device in all_devices)

        Interface.objects.filter(device_id__in=source_ids).update(device=target_obj)
        moved_events = Event.objects.filter(device_id__in=source_ids).update(device=target_obj)
        moved_activities = Activity.objects.filter(device_id__in=source_ids).update(device=target_obj)
        ScanRequest.objects.filter(device_id__in=source_ids).update(device=target_obj)
        moved_aw_targets = ActivityWatchTarget.objects.filter(device_id__in=source_ids).update(device=target_obj)
        _move_ai_usage_targets(source_ids, target_obj)
        _move_adb_target(source_ids, target_obj)
        if moved_activities or moved_aw_targets:
            apply_owner_rules(device_ids=[target_obj.pk], now=when)

        bounds = target_obj.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        target_obj.first_seen = bounds["first"] if bounds["first"] is not None else fallback_first
        target_obj.last_seen = bounds["last"] if bounds["last"] is not None else fallback_last

        mac_part = f" (MACs: {', '.join(moved_macs)})" if moved_macs else ""
        actor_part = f" by {actor}" if actor else ""
        entry = f"Merged {', '.join(merged_labels)}{mac_part}{actor_part}."
        target_obj.notes = _append_note(target_obj.notes, entry, now=when)
        target_obj.save(update_fields=["first_seen", "last_seen", "notes"])

        Device.objects.filter(pk__in=source_ids).delete()

    return MergeResult(
        target=target_obj,
        merged_device_ids=tuple(source_ids),
        moved_macs=moved_macs,
        moved_events=moved_events,
        moved_activities=moved_activities,
    )


def can_split(interface: Interface) -> bool:
    """Whether ``interface`` may be split off: not one of this machine's own."""
    return not (interface.is_self and interface.device.is_host())


def split_interface(
    interface: Interface,
    *,
    actor: str = "",
    now: datetime | None = None,
) -> SplitResult:
    """Move ``interface`` out of its current device into a new ``Device``,
    re-pointing its events, recomputing timestamps, and recording audit notes
    on both devices."""
    when = now or timezone.now()

    with transaction.atomic():
        iface = Interface.objects.select_related("device").get(pk=interface.pk)
        source_device = iface.device
        if source_device.interfaces.count() <= 1:
            raise ValueError(f"Cannot split the only interface ({iface.mac}) from {_device_label(source_device)}.")
        if not can_split(iface):
            raise ValueError(f"Cannot split {iface.mac} from this machine.")

        actor_part = f" by {actor}" if actor else ""
        new_note = _append_note(
            "",
            f"Split interface {iface.mac} from {_device_label(source_device)}{actor_part}.",
            now=when,
        )
        new_device = Device.objects.create(
            first_seen=iface.first_seen,
            last_seen=iface.last_seen,
            notes=new_note,
        )

        iface.device = new_device
        iface.save(update_fields=["device"])

        moved_events = Event.objects.filter(interface=iface, device=source_device).update(device=new_device)
        ScanRequest.objects.filter(interface=iface, device=source_device).update(device=new_device)

        bounds = source_device.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        source_device.first_seen = bounds["first"] if bounds["first"] is not None else source_device.first_seen
        source_device.last_seen = bounds["last"] if bounds["last"] is not None else source_device.last_seen
        source_device.notes = _append_note(
            source_device.notes,
            f"Split interface {iface.mac} into {_device_label(new_device)}{actor_part}.",
            now=when,
        )
        source_device.save(update_fields=["first_seen", "last_seen", "notes"])

    return SplitResult(
        source_device=source_device,
        new_device=new_device,
        interface=iface,
        moved_events=moved_events,
    )


type _HostnameSources = dict[tuple[str, int], set[tuple[str, str]]]
type _Match = tuple[str, str]


def _announced_names() -> tuple[dict[str, set[int]], _HostnameSources]:
    rows = (
        Fact.objects.filter(
            Q(key="hostname", source__in=("mdns", "netbios", "wsd")) | Q(key="friendly_name", source="lockdownd")
        )
        .filter(interface__device__ignored=False)
        .exclude(value="")
        .values_list("source", "key", "value", "interface__device_id")
        .distinct()
    )

    by_hostname: dict[str, set[int]] = defaultdict(set)
    sources: _HostnameSources = defaultdict(set)
    for source, key, raw_value, device_id in rows:
        hostname = _normalize_hostname(raw_value)
        if not hostname or re.sub(r"[\s_]+", "-", hostname) in _IGNORED_HOSTNAMES:
            continue
        by_hostname[hostname].add(device_id)
        sources[hostname, device_id].add((f"{key} from {source}", raw_value.strip()))

    return by_hostname, sources


def is_hostkey_fingerprint(value: str) -> bool:
    return value.startswith("SHA256:") and len(value) > len("SHA256:")


def _hostkey_pairs(first_keys: dict[int, set[str]]) -> Iterator[tuple[frozenset[int], str]]:
    candidates: dict[frozenset[int], str] = {}
    peers: dict[int, set[int]] = defaultdict(set)
    ambiguous: set[int] = set()
    for fingerprint, owners in _ssh_host_keys().items():
        if len(owners) > 2:
            ambiguous.update(owners)
        elif len(owners) == 2:
            for owner in owners:
                peers[owner].update(owners)
                if fingerprint in first_keys.get(owner, set()):
                    candidates.setdefault(frozenset(owners), fingerprint)

    for pair, fingerprint in candidates.items():
        # Different algorithms may point to different peers. Leave those for review.
        if pair & ambiguous or any(peers[owner] != pair for owner in pair):
            continue
        yield pair, fingerprint


def auto_merge_hostkeys(first_keys: dict[int, set[str]]) -> None:
    """Consider the whole ingest batch before merging any pair, within its transaction."""
    for pair, fingerprint in _hostkey_pairs(first_keys):
        devices = Device.objects.filter(pk__in=pair).prefetch_related("interfaces")
        target, source = order_devices_for_merge(list(devices))
        if target.is_host() or source.is_host() or any(i.is_self for d in (target, source) for i in d.interfaces.all()):
            continue
        merge_devices(target, [source], actor="SSH host key match")
        Event.objects.create(
            kind=Event.Kind.AUTO_MERGED,
            device=target,
            detail=f"merged {_device_label(source)} into {_device_label(target)}: SSH host key {fingerprint}",
            created=timezone.now(),
        )


def _ssh_host_keys() -> dict[str, set[int]]:
    hostkey_rows = (
        Fact.objects.filter(source="ssh", key__startswith="hostkey_", interface__device__ignored=False)
        .exclude(value="")
        .values_list("key", "value", "interface__device_id")
        .distinct()
    )
    by_hostkey: dict[str, set[int]] = defaultdict(set)
    hostkey_priority: dict[str, int] = {}
    for key, raw_value, device_id in hostkey_rows:
        fingerprint = raw_value.strip()
        if not is_hostkey_fingerprint(fingerprint):
            continue
        by_hostkey[fingerprint].add(device_id)
        priority = _HOSTKEY_PRIORITY.get(key, 9)
        if fingerprint not in hostkey_priority or priority < hostkey_priority[fingerprint]:
            hostkey_priority[fingerprint] = priority

    ordered = sorted(by_hostkey, key=lambda fp: (hostkey_priority[fp], fp))
    return {fp: by_hostkey[fp] for fp in ordered}


def _tuya_ids() -> dict[str, set[int]]:
    tuya_rows = (
        Fact.objects.filter(source="tuya", key="device_id", interface__device__ignored=False)
        .exclude(value="")
        .values_list("value", "interface__device_id")
        .distinct()
    )
    by_tuya_id: dict[str, set[int]] = defaultdict(set)
    for raw_value, device_id in tuya_rows:
        tuya_id = raw_value.strip()
        if not tuya_id:
            continue
        by_tuya_id[tuya_id].add(device_id)

    return by_tuya_id


def _group_matches(by_hostname: dict[str, set[int]]) -> dict[frozenset[int], list[_Match]]:
    """Retain every shared identifier in display priority order."""
    groups: dict[frozenset[int], list[_Match]] = defaultdict(list)
    for kind, entries in (
        ("hostname", sorted(by_hostname.items())),
        ("SSH host key", _ssh_host_keys().items()),
        ("Tuya device", sorted(_tuya_ids().items())),
    ):
        for value, members in entries:
            if len(members) >= 2:
                groups[frozenset(members)].append((kind, value))
    return groups


def _supporting_hassh(all_device_ids: set[int]) -> dict[int, set[str]]:
    hassh: dict[int, set[str]] = defaultdict(set)
    for pk, value in Fact.objects.filter(
        source="ssh", key="hassh", interface__device_id__in=all_device_ids
    ).values_list("interface__device_id", "value"):
        if value.strip():
            hassh[pk].add(value.strip())
    return hassh


def _device_evidence(pk: int, matches: list[_Match], sources: _HostnameSources, hassh: set[str]) -> list[str]:
    details: list[str] = []
    for kind, value in matches:
        if kind == "hostname":
            details.extend(f"{source}: {raw}" for source, raw in sorted(sources[value, pk]))
        elif kind == "SSH host key":
            details.append(f"host key from ssh: {value}")
        else:
            details.append(f"device_id from tuya: {value}")
    details.extend(f"hassh from ssh (supporting only): {v}" for v in sorted(hassh))
    return details


def suggest_merges(*, include_dismissed: bool = False) -> list[MergeSuggestion]:
    """Suggest groups of non-ignored devices that share a normalised
    ``hostname`` fact (from mDNS, WSD or NetBIOS), a lockdownd
    device name, an SSH host key fingerprint, or a Tuya device ID.
    Dismissed groups are left out unless ``include_dismissed``."""
    by_hostname, sources = _announced_names()
    groups = _group_matches(by_hostname)
    if not groups:
        return []

    dismissed = dict(MergeDismissal.objects.values_list("digest", "dismissed_at"))
    all_device_ids = {pk for ids in groups for pk in ids}
    hassh = _supporting_hassh(all_device_ids)
    devices_by_id = {
        device.pk: device
        for device in Device.objects.filter(pk__in=all_device_ids)
        .select_related("owner")
        .prefetch_related("interfaces")
    }

    suggestions: list[MergeSuggestion] = []
    for ids, matches in groups.items():
        digest = hashlib.sha256(json.dumps([sorted(ids), sorted(matches)]).encode()).hexdigest()
        dismissed_at = dismissed.get(digest)
        if (dismissed_at and not include_dismissed) or not ids.issubset(devices_by_id):
            continue
        ordered = tuple(order_devices_for_merge([devices_by_id[pk] for pk in ids]))
        kind, value = matches[0]
        label = value if kind == "hostname" else f"{kind} {value}"
        evidence = {pk: _device_evidence(pk, matches, sources, hassh[pk]) for pk in ids}
        suggestions.append(MergeSuggestion(label, ordered, ordered[0], digest, evidence, dismissed_at))
    return suggestions
