"""Spot MACs that are probably shared, such as a USB-Ethernet dongle's (#315).

One interface that reports two identities at different times is a hint, never
a decision: the user marks it as shared. Two SSH host keys of one algorithm,
or two mDNS models, are strong signals. Two hostnames, and two DHCP
fingerprints each paired with its own hostname, count only together.
"""

import dataclasses
from collections import defaultdict
from collections.abc import Iterable

from django.db.models import Q

from netrecon.inventory.identity import HOSTNAME, facts_q, full_hostnames, token
from netrecon.inventory.models import Device, Fact, Interface

# Vendors of common USB-Ethernet chips: shown beside a hint, never a signal.
_USB_ETHERNET_VENDORS = ("realtek", "asix", "davicom")

type _Rows = dict[str, list[tuple[float, float]]]


@dataclasses.dataclass(frozen=True)
class SharedMacHint:
    interface: Interface
    signals: tuple[str, ...]
    usb_vendor: bool


def _fold_netbios_names(names: _Rows) -> None:
    """Count a name NetBIOS cut to 15 characters as the longer name it starts."""
    for (_kind, short), (_full_kind, full) in full_hostnames((HOSTNAME, name) for name in list(names)).items():
        names[full].extend(names.pop(short))


def _apart(rows: _Rows) -> list[str]:
    """The values, if at least two of them were seen at times that don't overlap."""
    values = sorted(rows)
    for index, first in enumerate(values):
        for second in values[index + 1 :]:
            if any(
                a_last < b_first or b_last < a_first
                for a_first, a_last in rows[first]
                for b_first, b_last in rows[second]
            ):
                return values
    return []


def _paired_fingerprints(fingerprints: _Rows, dhcp_names: _Rows) -> list[str]:
    """DHCP fingerprints seen apart, each always sent with the same one hostname, a different one each."""
    if not _apart(fingerprints):
        return []
    names_by_fingerprint: dict[str, set[str]] = {}
    for fingerprint, spans in fingerprints.items():
        names_by_fingerprint[fingerprint] = {
            name
            for name, name_spans in dhcp_names.items()
            if any(first <= n_last and n_first <= last for first, last in spans for n_first, n_last in name_spans)
        }
    names = [next(iter(found)) for found in names_by_fingerprint.values() if len(found) == 1]
    if len(names) != len(names_by_fingerprint) or len(set(names)) != len(names):
        return []
    return [f"{fingerprint} ({next(iter(names_by_fingerprint[fingerprint]))})" for fingerprint in sorted(fingerprints)]


def _signals(rows: dict[str, _Rows], dhcp_names: _Rows) -> list[str]:
    strong: list[str] = []
    for kind in sorted(kind for kind in rows if kind.startswith("hostkey_")):
        if keys := _apart(rows[kind]):
            strong.append(f"SSH host keys ({kind.removeprefix('hostkey_')}) {', '.join(keys)}")
    if models := _apart(rows.get("model", {})):
        strong.append(f"mDNS models {', '.join(models)}")
    weak: list[str] = []
    if names := _apart(rows.get(HOSTNAME, {})):
        weak.append(f"hostnames {', '.join(names)}")
    if fingerprints := _paired_fingerprints(rows.get("dhcp_fingerprint", {}), dhcp_names):
        weak.append(f"DHCP fingerprints {', '.join(fingerprints)}")
    if strong or len(weak) >= 2:
        return strong + weak
    return []


def shared_mac_hints(devices: Iterable[Device] | None = None) -> list[SharedMacHint]:
    """Interfaces that look shared, of ``devices`` or of every non-ignored device."""
    facts = facts_q()
    scope = Q(interface__shared_mac__isnull=True, interface__is_self=False, interface__device__ignored=False)
    if devices is not None:
        scope &= Q(interface__device__in=list(devices))
    rows_by_interface: dict[int, dict[str, _Rows]] = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    dhcp_names: dict[int, _Rows] = defaultdict(lambda: defaultdict(list))
    for interface_id, source, key, value, first, last in Fact.objects.filter(facts & scope).values_list(
        "interface_id", "source", "key", "value", "first_seen", "last_seen"
    ):
        fact_token = token(source, key, value)
        if fact_token is None:
            continue
        span = (first.timestamp(), last.timestamp())
        rows_by_interface[interface_id][fact_token[0]][fact_token[1]].append(span)
        if source == "dhcp" and fact_token[0] == HOSTNAME:
            dhcp_names[interface_id][fact_token[1]].append(span)
    for pk, rows in rows_by_interface.items():
        _fold_netbios_names(rows[HOSTNAME])
        _fold_netbios_names(dhcp_names[pk])
    signals = {pk: found for pk, rows in rows_by_interface.items() if (found := _signals(rows, dhcp_names[pk]))}
    interfaces = Interface.objects.filter(pk__in=signals).select_related("device").order_by("mac")
    return [
        SharedMacHint(
            interface=interface,
            signals=tuple(signals[interface.pk]),
            usb_vendor=any(vendor in interface.vendor.casefold() for vendor in _USB_ETHERNET_VENDORS),
        )
        for interface in interfaces
    ]
