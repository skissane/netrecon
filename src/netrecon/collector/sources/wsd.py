"""Source: WS-Discovery (WSD) device discovery.

Sends a SOAP 1.2 WS-Discovery ``Probe`` multicast query on the LAN interface
(UDP port 3702), sends a WS-Transfer ``Get`` HTTP POST to each answering
endpoint's validated ``XAddr`` (typically TCP port 5357) with ``wsa:To`` set to
the device's ``urn:uuid:...`` endpoint address, extracts computer/workgroup/
domain and DPWS device/model facts, and correlates responder IPs to MACs via
the kernel's neighbour table and recent sightings.
"""

import dataclasses
import json
import logging
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape

from netrecon.collector import correlate, lan, multicast, probing, xmlfetch
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "wsd"

WSD_PORT = 3702
WSD_MULTICAST_V4 = "239.255.255.250"
WSD_MULTICAST_V6 = "ff02::c"

# Bounds for untrusted device responses and SOAP fetches.
MAX_ENDPOINTS = 100
MAX_RESPONSES = 1000
FETCH_TIMEOUT = 5.0
_PROBE_WINDOW = 4.0
_NEIGH_RESERVE = 5.0
_PROBE_REPEATS = 2
_MAX_ENDPOINT_ADDRESS_LEN = 256


@dataclasses.dataclass(frozen=True)
class ProbeMatch:
    """One parsed WS-Discovery ``ProbeMatch`` entry."""

    address: IPAddress
    endpoint_address: str = ""
    types: tuple[str, ...] = ()
    xaddrs: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class DeviceMetadata:
    """Device metadata extracted from a WS-Transfer ``GetResponse`` SOAP document."""

    computer_name: str = ""
    workgroup: str = ""
    domain: str = ""
    friendly_name: str = ""
    manufacturer: str = ""
    model_name: str = ""
    model_number: str = ""


def build_probe_packet(message_id: str | None = None) -> bytes:
    """Build a SOAP 1.2 WS-Discovery ``Probe`` packet."""
    msg_id = xml_escape(message_id or f"urn:uuid:{uuid.uuid4()}")
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        ' xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        "<s:Header>"
        "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
        f"<a:MessageID>{msg_id}</a:MessageID>"
        "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
        "</s:Header>"
        "<s:Body><d:Probe/></s:Body>"
        "</s:Envelope>"
    ).encode()


def build_get_request(endpoint_address: str, message_id: str | None = None) -> bytes:
    """Build a SOAP 1.2 WS-Transfer ``Get`` request.

    ``wsa:To`` must be the device's ``EndpointReference/Address`` (typically
    ``urn:uuid:...``), not the HTTP URL, or Windows replies with a
    ``DestinationUnreachable`` SOAP fault.
    """
    msg_id = xml_escape(message_id or f"urn:uuid:{uuid.uuid4()}")
    to_addr = xml_escape(endpoint_address)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
        "<s:Header>"
        '<a:Action s:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</a:Action>'
        f"<a:MessageID>{msg_id}</a:MessageID>"
        "<a:ReplyTo>"
        "<a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>"
        "</a:ReplyTo>"
        f'<a:To s:mustUnderstand="1">{to_addr}</a:To>'
        "</s:Header>"
        "<s:Body/>"
        "</s:Envelope>"
    ).encode()


def _find_child(element: ET.Element, name: str) -> ET.Element | None:
    return next((child for child in element if xmlfetch.local_name(child.tag) == name), None)


def _find_children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if xmlfetch.local_name(child.tag) == name]


def _child_text(element: ET.Element, name: str) -> str:
    for child in element:
        if xmlfetch.local_name(child.tag) == name:
            value = (child.text or "").strip()
            if value:
                return value
    return ""


def parse_probe_matches(xml_text: str | bytes, address: IPAddress) -> list[ProbeMatch]:
    """Parse a WS-Discovery ``ProbeMatches`` SOAP datagram."""
    root = xmlfetch.parse_xml(xml_text)
    if root is None or xmlfetch.local_name(root.tag) != "Envelope":
        return []
    body = _find_child(root, "Body")
    if body is None:
        return []
    probe_matches = _find_child(body, "ProbeMatches")
    if probe_matches is None:
        return []

    results: list[ProbeMatch] = []
    for match_el in _find_children(probe_matches, "ProbeMatch"):
        epr = _find_child(match_el, "EndpointReference")
        endpoint_address = _child_text(epr, "Address") if epr is not None else ""
        types_text = _child_text(match_el, "Types")
        xaddrs_text = _child_text(match_el, "XAddrs")
        results.append(
            ProbeMatch(
                address=address,
                endpoint_address=endpoint_address,
                types=tuple(types_text.split()) if types_text else (),
                xaddrs=tuple(xaddrs_text.split()) if xaddrs_text else (),
            )
        )
    return results


def parse_computer(text: str) -> tuple[str, str, str]:
    """Parse a Windows ``<pub:Computer>`` element into ``(hostname, workgroup, domain)``.

    Windows formats this as ``HOSTNAME/Workgroup:WORKGROUP`` or
    ``HOSTNAME/Domain:example.com`` (or occasionally just ``HOSTNAME``).
    """
    cleaned = text.strip()
    if not cleaned:
        return ("", "", "")
    hostname, sep, rest = cleaned.partition("/")
    hostname = hostname.strip()
    workgroup = ""
    domain = ""
    if sep:
        rest = rest.strip()
        lower = rest.casefold()
        if lower.startswith("workgroup:"):
            workgroup = rest[len("workgroup:") :].strip()
        elif lower.startswith("domain:"):
            domain = rest[len("domain:") :].strip()
    return (hostname, workgroup, domain)


def _relationship_computer(relationship: ET.Element) -> str:
    """The first ``<Computer>`` in a ``Host``, or failing that in a ``Hosted`` service."""
    for tag in ("Host", "Hosted"):
        for element in _find_children(relationship, tag):
            computer = _child_text(element, "Computer")
            if computer:
                return computer
    return ""


def parse_metadata_xml(xml_text: str | bytes) -> DeviceMetadata | None:
    """Parse a WS-Transfer ``GetResponse`` SOAP document with ``xmlfetch.parse_xml``."""
    root = xmlfetch.parse_xml(xml_text)
    if root is None:
        return None
    if xmlfetch.local_name(root.tag) != "Envelope":
        logger.warning("Skipping WSD metadata: root element %r", root.tag)
        return None
    body = _find_child(root, "Body")
    if body is None:
        logger.warning("Skipping WSD metadata: no <Body>")
        return None
    metadata = _find_child(body, "Metadata")
    if metadata is None:
        logger.warning("Skipping WSD metadata: no <Metadata>")
        return None

    computer_name = ""
    workgroup = ""
    domain = ""
    friendly_name = ""
    manufacturer = ""
    model_name = ""
    model_number = ""

    for section in _find_children(metadata, "MetadataSection"):
        this_device = _find_child(section, "ThisDevice")
        if this_device is not None:
            friendly_name = friendly_name or _child_text(this_device, "FriendlyName")

        this_model = _find_child(section, "ThisModel")
        if this_model is not None:
            manufacturer = manufacturer or _child_text(this_model, "Manufacturer")
            model_name = model_name or _child_text(this_model, "ModelName")
            model_number = model_number or _child_text(this_model, "ModelNumber")

        relationship = _find_child(section, "Relationship")
        if relationship is not None and not computer_name:
            computer = _relationship_computer(relationship)
            if computer:
                computer_name, workgroup, domain = parse_computer(computer)

    return DeviceMetadata(
        computer_name=computer_name,
        workgroup=workgroup,
        domain=domain,
        friendly_name=friendly_name,
        manufacturer=manufacturer,
        model_name=model_name,
        model_number=model_number,
    )


def metadata_facts(metadata: DeviceMetadata) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated, sorted ``(key, value)`` facts from ``DeviceMetadata``."""
    facts: set[tuple[str, str]] = set()
    computer_name = metadata.computer_name.strip()
    if computer_name:
        facts.add(("hostname", computer_name))
    workgroup = metadata.workgroup.strip()
    if workgroup:
        facts.add(("workgroup", workgroup))
    domain = metadata.domain.strip()
    if domain:
        facts.add(("domain", domain))
    friendly_name = metadata.friendly_name.strip()
    if friendly_name:
        facts.add(("friendly_name", friendly_name))
    manufacturer = metadata.manufacturer.strip()
    if manufacturer:
        facts.add(("manufacturer", manufacturer))
    model_name = metadata.model_name.strip()
    model_number = metadata.model_number.strip()
    if model_name:
        facts.add(("model", model_name))
        if model_number and model_number.casefold() != model_name.casefold():
            facts.add(("model_number", model_number))
    elif model_number:
        facts.add(("model", model_number))
    return tuple(sorted(facts))


def observations(
    matches: Sequence[ProbeMatch],
    metadata: Mapping[str, DeviceMetadata],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate WS-Discovery matches with neighbour-table entries and parsed
    metadata to produce observations with MACs, addresses, and deduplicated
    facts per MAC. ``known`` maps addresses to MACs for those not in the
    neighbour table."""
    replies = []
    for match in matches:
        device_metadata = metadata.get(match.endpoint_address) if match.endpoint_address else None
        replies.append(((match.address,), metadata_facts(device_metadata) if device_metadata is not None else ()))
    return correlate.observe_by_mac(
        replies,
        correlate.macs_by_address(neighbours, known),
        source=SOURCE,
        seen=seen,
        label="WSD responses",
    )


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    payload = probing.load_output(text, "WSD", {"responses": list, "metadata": dict, "neighbours": list})

    parsed_matches: list[ProbeMatch] = []
    for address, raw_text in multicast.parse_replies(payload["responses"], "WSD"):
        parsed_matches.extend(parse_probe_matches(raw_text, address))

    parsed_metadata: dict[str, DeviceMetadata] = {}
    for endpoint, xml_text in payload["metadata"].items():
        if not isinstance(endpoint, str) or not isinstance(xml_text, str):
            logger.warning("Skipping malformed WSD metadata entry for %r", endpoint)
            continue
        device_metadata = parse_metadata_xml(xml_text)
        if device_metadata is not None:
            parsed_metadata[endpoint] = device_metadata

    neighbours = neigh.parse(json.dumps(payload["neighbours"]), seen)
    return observations(parsed_matches, parsed_metadata, neighbours, seen, known)


def discover(interface: lan.Link, *, timeout: float = _PROBE_WINDOW) -> list[tuple[IPAddress, str]]:
    """Send a WS-Discovery ``Probe`` multicast query on ``interface`` and collect
    ``(sender_ip, response_text)`` datagrams for up to ``timeout`` seconds.

    The Probe goes out twice with one ``MessageID``: SOAP-over-UDP repeats
    multicast messages to cover loss, and receivers drop the duplicate.
    """
    probe = build_probe_packet()
    packets = [probe] * _PROBE_REPEATS
    return multicast.query(
        interface,
        port=WSD_PORT,
        group_v4=WSD_MULTICAST_V4,
        group_v6=WSD_MULTICAST_V6,
        packets_v4=packets,
        packets_v6=packets,
        timeout=timeout,
        max_responses=MAX_RESPONSES,
        label="WSD",
    )


def _valid_endpoint_address(address: str) -> str | None:
    cleaned = address.strip()
    if not cleaned or len(cleaned) > _MAX_ENDPOINT_ADDRESS_LEN:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    return cleaned


def _fetchable_endpoints(
    raw_responses: Sequence[tuple[IPAddress, str]], allowed_networks: Sequence[lan.IPNetwork]
) -> dict[str, list[str]]:
    """The valid URLs of each endpoint in the probe's replies, for up to ``MAX_ENDPOINTS`` endpoints."""
    endpoints: dict[str, list[str]] = {}
    matches = (match for address, raw_text in raw_responses for match in parse_probe_matches(raw_text, address))
    for match in matches:
        endpoint = _valid_endpoint_address(match.endpoint_address)
        valid_urls = [
            valid for xaddr in match.xaddrs if (valid := xmlfetch.validate_url(xaddr, allowed_networks)) is not None
        ]
        if endpoint is None or not valid_urls:
            continue
        if endpoint not in endpoints and len(endpoints) >= MAX_ENDPOINTS:
            logger.warning("WSD: more than %d endpoints; fetching the first %d", MAX_ENDPOINTS, MAX_ENDPOINTS)
            break
        urls = endpoints.setdefault(endpoint, [])
        urls += [url for url in dict.fromkeys(valid_urls) if url not in urls]
    return endpoints


def _fetch_metadata(endpoints: Mapping[str, Sequence[str]], interface_name: str, deadline: float) -> dict[str, str]:
    """Each endpoint's metadata from the first of its URLs that answers, until out of time."""
    metadata: dict[str, str] = {}
    for endpoint, urls in endpoints.items():
        body = build_get_request(endpoint)
        for url in urls:
            budget = probing.remaining(deadline, _NEIGH_RESERVE)
            if budget <= 0:
                logger.warning("WSD: out of time; %d of %d endpoints fetched", len(metadata), len(endpoints))
                return metadata
            xml_text = xmlfetch.fetch(
                url,
                timeout=min(FETCH_TIMEOUT, budget),
                interface_name=interface_name,
                method="POST",
                body=body,
                headers={"Content-Type": "application/soap+xml; charset=utf-8"},
            )
            if xml_text is not None:
                metadata[endpoint] = xml_text
                break
    return metadata


def run(interface: lan.Link, *, timeout: float = 60.0) -> str:
    """Run WS-Discovery ``Probe`` on ``interface``, send WS-Transfer ``Get``
    requests to validated ``XAddrs`` within ``timeout``, read the neighbour
    table, and return everything as JSON."""
    deadline = time.monotonic() + timeout
    allowed_networks = tuple(addr.network for addr in interface.addresses)

    discover_budget = min(_PROBE_WINDOW, probing.remaining(deadline, _NEIGH_RESERVE))
    raw_responses = discover(interface, timeout=discover_budget) if discover_budget > 0 else []
    endpoints = _fetchable_endpoints(raw_responses, allowed_networks)
    metadata = _fetch_metadata(endpoints, interface.name, deadline)
    neighbours = neigh.table(interface.name, timeout=max(1.0, probing.remaining(deadline)))
    payload = {
        "responses": [{"address": str(address), "raw": raw_text} for address, raw_text in raw_responses],
        "metadata": metadata,
        "neighbours": neighbours,
    }
    return json.dumps(payload, indent=2) + "\n"
