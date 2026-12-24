"""Source: SSDP / UPnP device discovery.

Sends SSDP ``M-SEARCH`` multicast queries on the LAN interface (UDP port 1900),
fetches each answering device's UPnP description XML (via ``xmlfetch``), extracts
``friendly_name``, ``manufacturer`` and ``model`` facts, and correlates responder
IPs to MACs via the kernel's neighbour table and recent sightings.
"""

import dataclasses
import json
import logging
import time
from collections.abc import Mapping, Sequence
from datetime import datetime

from netrecon.collector import correlate, lan, multicast, probing, xmlfetch
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "ssdp"

SSDP_PORT = 1900
SSDP_MULTICAST_V4 = "239.255.255.250"
SSDP_MULTICAST_V6 = "ff02::c"
SEARCH_TARGETS: tuple[str, ...] = ("ssdp:all", "upnp:rootdevice")

# Bounds for untrusted device responses and XML fetches.
MAX_LOCATIONS = 100
MAX_RESPONSES = 1000
FETCH_TIMEOUT = 5.0
_MSEARCH_WINDOW = 4.0
_MSEARCH_MX = 3
_NEIGH_RESERVE = 5.0


@dataclasses.dataclass(frozen=True)
class SsdpResponse:
    """One parsed SSDP ``M-SEARCH`` 200 OK response."""

    address: IPAddress
    location: str = ""
    usn: str = ""
    st: str = ""
    server: str = ""


@dataclasses.dataclass(frozen=True)
class DeviceDescription:
    """Device metadata extracted from a UPnP description XML document."""

    friendly_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    model_number: str = ""


def parse_msearch_response(text: str, address: IPAddress) -> SsdpResponse | None:
    """Parse one SSDP ``M-SEARCH`` HTTP/1.x 200 OK datagram."""
    lines = text.splitlines()
    if not lines:
        return None
    status_parts = lines[0].strip().split()
    if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/1.") or status_parts[1] != "200":
        return None

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        normalized_key = key.strip().lower()
        normalized_value = value.strip()
        if normalized_key and normalized_value:
            headers.setdefault(normalized_key, normalized_value)

    return SsdpResponse(
        address=address,
        location=headers.get("location", ""),
        usn=headers.get("usn", ""),
        st=headers.get("st", ""),
        server=headers.get("server", ""),
    )


def parse_description_xml(xml_text: str | bytes) -> DeviceDescription | None:
    """Parse a UPnP device description document with ``xmlfetch.parse_xml``,
    reading only the root ``<device>`` (not ``<deviceList>`` sub-devices)."""
    root = xmlfetch.parse_xml(xml_text)
    if root is None:
        return None
    if xmlfetch.local_name(root.tag) != "root":
        logger.warning("Skipping UPnP description: root element %r", root.tag)
        return None
    device = next((child for child in root if xmlfetch.local_name(child.tag) == "device"), None)
    if device is None:
        logger.warning("Skipping UPnP description: no <device>")
        return None

    fields: dict[str, str] = {}
    for child in device:
        name = xmlfetch.local_name(child.tag)
        if name in ("friendlyName", "manufacturer", "modelName", "modelNumber"):
            value = (child.text or "").strip()
            if value:
                fields.setdefault(name, value)

    return DeviceDescription(
        friendly_name=fields.get("friendlyName", ""),
        manufacturer=fields.get("manufacturer", ""),
        model_name=fields.get("modelName", ""),
        model_number=fields.get("modelNumber", ""),
    )


def description_facts(description: DeviceDescription) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated, sorted ``(key, value)`` facts from a ``DeviceDescription``."""
    facts: set[tuple[str, str]] = set()
    friendly_name = description.friendly_name.strip()
    if friendly_name:
        facts.add(("friendly_name", friendly_name))
    manufacturer = description.manufacturer.strip()
    if manufacturer:
        facts.add(("manufacturer", manufacturer))
    model_name = description.model_name.strip()
    model_number = description.model_number.strip()
    if model_name:
        facts.add(("model", model_name))
        if model_number and model_number.casefold() != model_name.casefold():
            facts.add(("model_number", model_number))
    elif model_number:
        facts.add(("model", model_number))
    return tuple(sorted(facts))


def observations(
    responses: Sequence[SsdpResponse],
    descriptions: Mapping[str, DeviceDescription],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate SSDP responses with neighbour-table entries and parsed
    descriptions to produce observations with MACs, addresses, and deduplicated
    facts per MAC. ``known`` maps addresses to MACs for those not in the
    neighbour table."""
    replies = []
    for response in responses:
        description = descriptions.get(response.location) if response.location else None
        replies.append(((response.address,), description_facts(description) if description is not None else ()))
    return correlate.observe_by_mac(
        replies,
        correlate.macs_by_address(neighbours, known),
        source=SOURCE,
        seen=seen,
        label="SSDP responses",
    )


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    payload = probing.load_output(text, "SSDP", {"responses": list, "descriptions": dict, "neighbours": list})

    parsed_responses: list[SsdpResponse] = []
    for address, raw_text in multicast.parse_replies(payload["responses"], "SSDP"):
        parsed_response = parse_msearch_response(raw_text, address)
        if parsed_response is not None:
            parsed_responses.append(parsed_response)

    parsed_descriptions: dict[str, DeviceDescription] = {}
    for url, xml_text in payload["descriptions"].items():
        if not isinstance(url, str) or not isinstance(xml_text, str):
            logger.warning("Skipping malformed SSDP description entry for %r", url)
            continue
        description = parse_description_xml(xml_text)
        if description is not None:
            parsed_descriptions[url] = description

    neighbours = neigh.parse(json.dumps(payload["neighbours"]), seen)
    return observations(parsed_responses, parsed_descriptions, neighbours, seen, known)


def _build_msearch_packet(host: str, st: str, mx: int = _MSEARCH_MX) -> bytes:
    return (f'M-SEARCH * HTTP/1.1\r\nHOST: {host}\r\nMAN: "ssdp:discover"\r\nMX: {mx}\r\nST: {st}\r\n\r\n').encode(
        "ascii"
    )


def discover(interface: lan.Link, *, timeout: float = _MSEARCH_WINDOW) -> list[tuple[IPAddress, str]]:
    """Send SSDP ``M-SEARCH`` multicast queries on ``interface`` and collect
    ``(sender_ip, response_text)`` datagrams for up to ``timeout`` seconds."""
    return multicast.query(
        interface,
        port=SSDP_PORT,
        group_v4=SSDP_MULTICAST_V4,
        group_v6=SSDP_MULTICAST_V6,
        packets_v4=[_build_msearch_packet(f"{SSDP_MULTICAST_V4}:{SSDP_PORT}", st) for st in SEARCH_TARGETS],
        packets_v6=[_build_msearch_packet(f"[{SSDP_MULTICAST_V6}]:{SSDP_PORT}", st) for st in SEARCH_TARGETS],
        timeout=timeout,
        max_responses=MAX_RESPONSES,
        label="SSDP",
    )


def run(interface: lan.Link, *, timeout: float = 60.0) -> str:
    """Run SSDP ``M-SEARCH`` discovery on ``interface``, fetch validated UPnP
    device descriptions within ``timeout``, read the neighbour table, and
    return everything as JSON."""
    deadline = time.monotonic() + timeout
    allowed_networks = tuple(addr.network for addr in interface.addresses)

    discover_budget = min(_MSEARCH_WINDOW, probing.remaining(deadline, _NEIGH_RESERVE))
    raw_responses = discover(interface, timeout=discover_budget) if discover_budget > 0 else []

    urls_to_fetch: list[str] = []
    seen_urls: set[str] = set()
    for address, raw_text in raw_responses:
        parsed = parse_msearch_response(raw_text, address)
        if parsed is None or not parsed.location:
            continue
        valid_url = xmlfetch.validate_url(parsed.location, allowed_networks)
        if valid_url is None or valid_url in seen_urls:
            continue
        if len(urls_to_fetch) >= MAX_LOCATIONS:
            logger.warning("SSDP: more than %d description URLs; fetching the first %d", MAX_LOCATIONS, MAX_LOCATIONS)
            break
        seen_urls.add(valid_url)
        urls_to_fetch.append(valid_url)

    descriptions: dict[str, str] = {}
    for url in urls_to_fetch:
        budget = probing.remaining(deadline, _NEIGH_RESERVE)
        if budget <= 0:
            logger.warning("SSDP: out of time; %d of %d descriptions fetched", len(descriptions), len(urls_to_fetch))
            break
        xml_text = xmlfetch.fetch(url, timeout=min(FETCH_TIMEOUT, budget), interface_name=interface.name)
        if xml_text is not None:
            descriptions[url] = xml_text

    neighbours = neigh.table(interface.name, timeout=max(1.0, probing.remaining(deadline)))
    payload = {
        "responses": [{"address": str(address), "raw": raw_text} for address, raw_text in raw_responses],
        "descriptions": descriptions,
        "neighbours": neighbours,
    }
    return json.dumps(payload, indent=2) + "\n"
