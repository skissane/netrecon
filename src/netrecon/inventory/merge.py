"""Merge and split devices, and suggest merges from shared mDNS hostnames.

MAC randomisation and multi-interface hosts (for example Ethernet and Wi-Fi)
can make one physical device appear as several ``Device`` rows. These helpers
re-home interfaces, events and timestamps atomically without losing history.
"""

import contextlib
import dataclasses
import ipaddress
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

from django.db import transaction
from django.db.models import Max, Min, Q
from django.utils import timezone

from netrecon.inventory.models import Device, Event, Fact, Interface

_IGNORED_HOSTNAMES = frozenset({"localhost"})


@dataclasses.dataclass(frozen=True)
class MergeResult:
    target: Device
    merged_device_ids: tuple[int, ...]
    moved_macs: tuple[str, ...]
    moved_events: int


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


def suggest_merges() -> list[MergeSuggestion]:
    """Suggest groups of non-ignored devices that share a normalised
    ``hostname`` fact (from mDNS, WSD, NetBIOS or reverse DNS) or lockdownd
    device name."""
    rows = (
        Fact.objects.filter(Q(key="hostname") | Q(key="friendly_name", source="lockdownd"))
        .filter(interface__device__ignored=False)
        .exclude(value="")
        .values_list("value", "interface__device_id")
        .distinct()
    )

    by_hostname: dict[str, set[int]] = defaultdict(set)
    for raw_value, device_id in rows:
        hostname = _normalize_hostname(raw_value)
        if not hostname or hostname in _IGNORED_HOSTNAMES:
            continue
        by_hostname[hostname].add(device_id)

    multi_device_groups = {hostname: ids for hostname, ids in by_hostname.items() if len(ids) >= 2}
    if not multi_device_groups:
        return []

    all_device_ids = {pk for ids in multi_device_groups.values() for pk in ids}
    devices_by_id = {
        device.pk: device for device in Device.objects.filter(pk__in=all_device_ids).prefetch_related("interfaces")
    }

    suggestions: list[MergeSuggestion] = []
    for hostname in sorted(multi_device_groups):
        ordered = tuple(
            order_devices_for_merge([devices_by_id[pk] for pk in multi_device_groups[hostname] if pk in devices_by_id])
        )
        if len(ordered) >= 2:
            suggestions.append(
                MergeSuggestion(
                    hostname=hostname,
                    devices=ordered,
                    suggested_target=ordered[0],
                )
            )
    return suggestions
