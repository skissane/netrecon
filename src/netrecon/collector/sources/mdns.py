"""Source: mDNS / DNS-SD service discovery via ``python-zeroconf``.

Browses every advertised mDNS service type on the LAN interface (plus a small
seed set of high-value types that some devices omit from the meta-query),
resolves each instance, and maps its IPv4 and IPv6 addresses to MACs through
the kernel's neighbour table.

The record model (``MdnsRecord``), TXT decoder (``decode_txt``), and fact
extractor (``record_facts``) are pure and independent of ``python-zeroconf``
and the neighbour table so the passive sniffer can reuse them directly.
"""

import dataclasses
import ipaddress
import json
import logging
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, override

from zeroconf import IPVersion, ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf, ZeroconfServiceTypes

from netrecon.collector import lan
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "mdns"

# High-value service types queried in addition to whatever _services._dns-sd._udp
# returns: Apple devices commonly omit _device-info._tcp from the meta-query.
SEED_SERVICE_TYPES: tuple[str, ...] = (
    "_device-info._tcp.local.",
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_companion-link._tcp.local.",
    "_hap._tcp.local.",
)

# Per-phase caps within a run()'s overall timeout budget (in seconds).
_FIND_TYPES_TIMEOUT = 5.0
_BROWSE_WINDOW = 4.0
_RESOLVE_TIMEOUT = 3.0
_NEIGH_RESERVE = 5.0

_PRINTER_TXT_FACTS: dict[str, str] = {
    "ty": "model",
    "mdl": "model",
    "usb_mdl": "model",
    "product": "model",
    "mfg": "manufacturer",
    "usb_mfg": "manufacturer",
}

# Declarative (normalized service_type -> {lowercase TXT key -> fact key}) table.
_TXT_FACTS: dict[str, dict[str, str]] = {
    "_device-info._tcp": {"model": "model"},
    "_googlecast._tcp": {"fn": "friendly_name", "md": "model"},
    "_airplay._tcp": {"model": "model", "manufacturer": "manufacturer"},
    "_raop._tcp": {"model": "model", "manufacturer": "manufacturer"},
    "_companion-link._tcp": {"rpmd": "model"},
    "_hap._tcp": {"md": "model"},
    "_homekit._tcp": {"md": "model"},
    "_ipp._tcp": _PRINTER_TXT_FACTS,
    "_ipps._tcp": _PRINTER_TXT_FACTS,
    "_printer._tcp": _PRINTER_TXT_FACTS,
    "_pdl-datastream._tcp": _PRINTER_TXT_FACTS,
}


@dataclasses.dataclass(frozen=True)
class MdnsRecord:
    """One resolved mDNS service instance or passive mDNS announcement."""

    service_type: str = ""
    instance: str = ""
    hostname: str = ""
    addresses: tuple[IPAddress, ...] = ()
    txt: tuple[tuple[str, str], ...] = ()


def decode_txt(properties: Mapping[bytes, bytes | None]) -> tuple[tuple[str, str], ...]:
    """Decode raw mDNS TXT record properties into ``(key, value)`` pairs.

    Keys are lowercased and stripped per RFC 6763. Boolean-only flags
    (``None`` values), empty keys or values, and non-UTF-8 binary blobs are
    skipped.
    """
    decoded: list[tuple[str, str]] = []
    for raw_key, raw_value in properties.items():
        if raw_value is None:
            continue
        try:
            key = raw_key.decode("utf-8").strip().lower()
            value = raw_value.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if key and value:
            decoded.append((key, value))
    return tuple(decoded)


def _normalize_hostname(hostname: str) -> str:
    return hostname.strip().rstrip(".").lower()


def _normalize_service_type(service_type: str) -> str:
    normalized = service_type.strip().rstrip(".").lower()
    if normalized.endswith(".local"):
        normalized = normalized.removesuffix(".local")
    return normalized


def record_facts(record: MdnsRecord) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated, sorted ``(key, value)`` facts from an ``MdnsRecord``.

    Independent of ``python-zeroconf`` and the neighbour table so passive
    mDNS announcements can produce identical facts.
    """
    facts: set[tuple[str, str]] = set()
    hostname = _normalize_hostname(record.hostname)
    if hostname:
        facts.add(("hostname", hostname))
    service = _normalize_service_type(record.service_type)
    if service:
        facts.add(("service", service))
    mapping = _TXT_FACTS.get(service)
    if mapping:
        for raw_key, raw_value in record.txt:
            txt_key = raw_key.strip().lower()
            fact_key = mapping.get(txt_key)
            if fact_key is None:
                continue
            value = raw_value.strip()
            if txt_key == "product" and value.startswith("(") and value.endswith(")"):
                value = value[1:-1].strip()
            if value:
                facts.add((fact_key, value))
    return tuple(sorted(facts))


def _parse_address(text: str) -> IPAddress | None:
    """Parse an IPv4 or IPv6 address, stripping any ``%zone`` suffix."""
    cleaned = text.split("%", 1)[0].strip()
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if address.is_unspecified:
        return None
    return address


def service_info_to_record(info: ServiceInfo) -> MdnsRecord:
    """Convert a resolved ``zeroconf.ServiceInfo`` into an ``MdnsRecord``."""
    addresses: list[IPAddress] = []
    for raw_address in info.parsed_scoped_addresses():
        address = _parse_address(raw_address)
        if address is not None and address not in addresses:
            addresses.append(address)
    return MdnsRecord(
        service_type=info.type,
        instance=info.name,
        hostname=info.server or "",
        addresses=tuple(addresses),
        txt=decode_txt(info.properties),
    )


def _record_to_dict(record: MdnsRecord) -> dict[str, Any]:
    return {
        "service_type": record.service_type,
        "instance": record.instance,
        "hostname": record.hostname,
        "addresses": [str(address) for address in record.addresses],
        "txt": [[key, value] for key, value in record.txt],
    }


def _record_from_dict(entry: Any) -> MdnsRecord | None:
    if not isinstance(entry, dict):
        logger.warning("Skipping malformed mDNS record %r: expected an object", entry)
        return None
    service_type = entry.get("service_type", "")
    instance = entry.get("instance", "")
    hostname = entry.get("hostname", "")
    raw_addresses = entry.get("addresses", [])
    raw_txt = entry.get("txt", [])
    if not (
        isinstance(service_type, str)
        and isinstance(instance, str)
        and isinstance(hostname, str)
        and isinstance(raw_addresses, list)
        and isinstance(raw_txt, list)
    ):
        logger.warning("Skipping malformed mDNS record %r: wrong field types", entry)
        return None
    addresses: list[IPAddress] = []
    for raw_address in raw_addresses:
        if not isinstance(raw_address, str):
            logger.warning("Skipping non-string address %r in mDNS record %r", raw_address, instance)
            continue
        address = _parse_address(raw_address)
        if address is None:
            logger.warning("Skipping unparseable address %r in mDNS record %r", raw_address, instance)
            continue
        if address not in addresses:
            addresses.append(address)
    txt: list[tuple[str, str]] = []
    for pair in raw_txt:
        if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], str) and isinstance(pair[1], str):
            txt.append((pair[0], pair[1]))
        else:
            logger.warning("Skipping malformed TXT entry %r in mDNS record %r", pair, instance)
    return MdnsRecord(
        service_type=service_type,
        instance=instance,
        hostname=hostname,
        addresses=tuple(addresses),
        txt=tuple(txt),
    )


def observations(
    records: Sequence[MdnsRecord],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate mDNS records with neighbour-table entries to produce
    observations with MACs, addresses, and deduplicated facts per MAC.
    ``known`` maps addresses to MACs for those not in the neighbour table."""
    ip_to_mac: dict[IPAddress, str] = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            ip_to_mac[neighbour.address] = neighbour.mac

    addresses_by_mac: dict[str, list[IPAddress]] = {}
    facts_by_mac: dict[str, set[tuple[str, str]]] = {}
    unmapped = 0
    for record in records:
        matched_macs: set[str] = set()
        for address in record.addresses:
            mac = ip_to_mac.get(address)
            if mac is None:
                continue
            matched_macs.add(mac)
            mac_addresses = addresses_by_mac.setdefault(mac, [])
            if address not in mac_addresses:
                mac_addresses.append(address)
        if not matched_macs:
            unmapped += 1
            continue
        facts = record_facts(record)
        for mac in matched_macs:
            facts_by_mac.setdefault(mac, set()).update(facts)

    if unmapped:
        logger.info("%d of %d mDNS records have no known MAC", unmapped, len(records))

    result: list[Observation] = []
    for mac, mac_addresses in addresses_by_mac.items():
        mac_facts = tuple(sorted(facts_by_mac.get(mac, ())))
        for index, address in enumerate(mac_addresses):
            result.append(
                Observation(
                    mac=mac,
                    source=SOURCE,
                    seen=seen,
                    address=address,
                    facts=mac_facts if index == 0 else (),
                )
            )
    return result


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps
    addresses to MACs for those not in the neighbour table."""
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("Skipping mDNS output: invalid JSON")
        return []
    if not isinstance(payload, dict):
        logger.warning("Skipping mDNS output: expected a JSON object")
        return []
    raw_records = payload.get("records", [])
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_records, list):
        logger.warning("Skipping mDNS output: 'records' is not a list")
        return []
    if not isinstance(raw_neighbours, list):
        logger.warning("Skipping mDNS output: 'neighbours' is not a list")
        return []

    records = [record for entry in raw_records if (record := _record_from_dict(entry)) is not None]
    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    return observations(records, neighbours, seen, known)


class _CollectorListener(ServiceListener):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._services: set[tuple[str, str]] = set()

    @override
    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        with self._lock:
            self._services.add((type_, name))

    @override
    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        with self._lock:
            self._services.add((type_, name))

    @override
    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        pass

    def snapshot(self) -> list[tuple[str, str]]:
        with self._lock:
            return sorted(self._services)


def _zeroconf_interfaces(interface: lan.Link) -> tuple[list[str], IPVersion]:
    """The LAN interface's addresses and ``IPVersion`` for ``Zeroconf``.

    Passes at most one IPv6 address because ``zeroconf`` maps each IPv6
    address to its OS interface index.
    """
    v4: list[str] = []
    v6: list[ipaddress.IPv6Address] = []
    for addr in interface.addresses:
        ip = addr.ip
        if isinstance(ip, ipaddress.IPv4Address):
            text = str(ip)
            if text not in v4:
                v4.append(text)
        elif isinstance(ip, ipaddress.IPv6Address):
            if ip not in v6:
                v6.append(ip)
    selected_v6: list[str] = []
    if v6:
        # Prefer a non-link-local address when available, else the first IPv6 address.
        preferred = next((ip for ip in v6 if not ip.is_link_local), v6[0])
        selected_v6.append(str(preferred))

    if v4 and selected_v6:
        return [*v4, *selected_v6], IPVersion.All
    if v4:
        return v4, IPVersion.V4Only
    if selected_v6:
        return selected_v6, IPVersion.V6Only
    raise ValueError(f"Interface {interface.name} has no IPv4 or IPv6 addresses")


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def browse(interface: lan.Link, service_type: str, *, window: float) -> list[ServiceInfo]:
    """Browse ``interface`` for one service type for ``window`` seconds, then resolve its instances."""
    interfaces, ip_version = _zeroconf_interfaces(interface)
    zc = Zeroconf(interfaces=interfaces, ip_version=ip_version)
    try:
        listener = _CollectorListener()
        browser = ServiceBrowser(zc, [service_type], listener=listener)
        time.sleep(window)
        browser.cancel()
        deadline = time.monotonic() + _RESOLVE_TIMEOUT
        infos = []
        for type_, name in listener.snapshot():
            info = zc.get_service_info(type_, name, timeout=int(_remaining(deadline) * 1000))
            if info is not None:
                infos.append(info)
        return infos
    finally:
        zc.close()


def run(interface: lan.Link, *, timeout: float = 60.0) -> str:
    """Browse all mDNS service types on ``interface``, resolve instances within
    ``timeout``, read the neighbour table, and return both as JSON."""
    deadline = time.monotonic() + timeout
    interfaces, ip_version = _zeroconf_interfaces(interface)
    records: list[MdnsRecord] = []
    zc = Zeroconf(interfaces=interfaces, ip_version=ip_version)
    browser: ServiceBrowser | None = None
    try:
        find_timeout = min(_FIND_TYPES_TIMEOUT, _remaining(deadline, _NEIGH_RESERVE))
        discovered = ZeroconfServiceTypes.find(zc=zc, timeout=find_timeout) if find_timeout > 0 else ()
        service_types = sorted(set(discovered) | set(SEED_SERVICE_TYPES))

        listener = _CollectorListener()
        browser = ServiceBrowser(zc, service_types, listener=listener)
        browse_wait = min(_BROWSE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
        if browse_wait > 0:
            time.sleep(browse_wait)
        browser.cancel()
        browser = None

        for service_type, name in listener.snapshot():
            budget = _remaining(deadline, _NEIGH_RESERVE)
            if budget <= 0:
                logger.warning("mDNS resolve reached timeout budget; stopping early")
                break
            per_query_ms = max(1, int(min(_RESOLVE_TIMEOUT, budget) * 1000))
            info = zc.get_service_info(service_type, name, timeout=per_query_ms)
            if info is not None:
                records.append(service_info_to_record(info))
    finally:
        if browser is not None:
            browser.cancel()
        zc.close()

    neigh_timeout = max(1.0, _remaining(deadline))
    neigh_raw = neigh.run(interface.name, timeout=neigh_timeout)
    neighbours_data = json.loads(neigh_raw) if neigh_raw.strip() else []
    payload = {
        "records": [_record_to_dict(record) for record in records],
        "neighbours": neighbours_data,
    }
    return json.dumps(payload, indent=2) + "\n"
