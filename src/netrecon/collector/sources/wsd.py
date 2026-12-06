"""Source: WS-Discovery (WSD) device discovery.

Sends a SOAP 1.2 WS-Discovery ``Probe`` multicast query on the LAN interface
(UDP port 3702), sends a WS-Transfer ``Get`` HTTP POST to each answering
endpoint's validated ``XAddr`` (typically TCP port 5357) with ``wsa:To`` set to
the device's ``urn:uuid:...`` endpoint address, extracts computer/workgroup/
domain and DPWS device/model facts, and correlates responder IPs to MACs via
the kernel's neighbour table and recent sightings.
"""

import contextlib
import dataclasses
import ipaddress
import json
import logging
import selectors
import socket
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from netrecon.collector import lan, xmlfetch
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
_RECV_BUFFER_BYTES = 65535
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
        if this_device is not None and not friendly_name:
            friendly_name = _child_text(this_device, "FriendlyName")

        this_model = _find_child(section, "ThisModel")
        if this_model is not None:
            if not manufacturer:
                manufacturer = _child_text(this_model, "Manufacturer")
            if not model_name:
                model_name = _child_text(this_model, "ModelName")
            if not model_number:
                model_number = _child_text(this_model, "ModelNumber")

        relationship = _find_child(section, "Relationship")
        if relationship is not None and not computer_name:
            computer_text = ""
            for host in _find_children(relationship, "Host"):
                computer_text = _child_text(host, "Computer")
                if computer_text:
                    break
            if not computer_text:
                for hosted in _find_children(relationship, "Hosted"):
                    computer_text = _child_text(hosted, "Computer")
                    if computer_text:
                        break
            if computer_text:
                computer_name, workgroup, domain = parse_computer(computer_text)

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
    ip_to_mac: dict[IPAddress, str] = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            ip_to_mac[neighbour.address] = neighbour.mac

    addresses_by_mac: dict[str, list[IPAddress]] = {}
    facts_by_mac: dict[str, set[tuple[str, str]]] = {}
    unmapped = 0
    for match in matches:
        mac = ip_to_mac.get(match.address)
        if mac is None:
            unmapped += 1
            continue
        mac_addresses = addresses_by_mac.setdefault(mac, [])
        if match.address not in mac_addresses:
            mac_addresses.append(match.address)
        device_metadata = metadata.get(match.endpoint_address) if match.endpoint_address else None
        if device_metadata is not None:
            facts_by_mac.setdefault(mac, set()).update(metadata_facts(device_metadata))

    if unmapped:
        logger.info("%d of %d WSD responses have no known MAC", unmapped, len(matches))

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
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("Skipping WSD output: invalid JSON")
        return []
    if not isinstance(payload, dict):
        logger.warning("Skipping WSD output: expected a JSON object")
        return []
    raw_responses = payload.get("responses", [])
    raw_metadata = payload.get("metadata", {})
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_responses, list):
        logger.warning("Skipping WSD output: 'responses' is not a list")
        return []
    if not isinstance(raw_metadata, dict):
        logger.warning("Skipping WSD output: 'metadata' is not an object")
        return []
    if not isinstance(raw_neighbours, list):
        logger.warning("Skipping WSD output: 'neighbours' is not a list")
        return []

    parsed_matches: list[ProbeMatch] = []
    for entry in raw_responses:
        if not isinstance(entry, dict):
            logger.warning("Skipping malformed WSD response %r: expected an object", entry)
            continue
        raw_address = entry.get("address")
        raw_text = entry.get("raw")
        if not isinstance(raw_address, str) or not isinstance(raw_text, str):
            logger.warning("Skipping malformed WSD response %r: wrong field types", entry)
            continue
        address = xmlfetch.parse_address(raw_address)
        if address is None:
            logger.warning("Skipping unparseable WSD responder address %r", raw_address)
            continue
        parsed_matches.extend(parse_probe_matches(raw_text, address))

    parsed_metadata: dict[str, DeviceMetadata] = {}
    for endpoint, xml_text in raw_metadata.items():
        if not isinstance(endpoint, str) or not isinstance(xml_text, str):
            logger.warning("Skipping malformed WSD metadata entry for %r", endpoint)
            continue
        device_metadata = parse_metadata_xml(xml_text)
        if device_metadata is not None:
            parsed_metadata[endpoint] = device_metadata

    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    return observations(parsed_matches, parsed_metadata, neighbours, seen, known)


def discover(interface: lan.Link, *, timeout: float = _PROBE_WINDOW) -> list[tuple[IPAddress, str]]:
    """Send a WS-Discovery ``Probe`` multicast query on ``interface`` and collect
    ``(sender_ip, response_text)`` datagrams for up to ``timeout`` seconds."""
    ipv4 = next((addr.ip for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)), None)
    has_ipv6 = any(isinstance(addr.ip, ipaddress.IPv6Address) for addr in interface.addresses)
    if ipv4 is None and not has_ipv6:
        raise ValueError(f"Interface {interface.name} has no IPv4 or IPv6 addresses")

    responses: list[tuple[IPAddress, str]] = []
    with contextlib.ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        registered = 0

        if ipv4 is not None:
            sock4 = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP))
            sock4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(str(ipv4)))
            sock4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock4.bind((str(ipv4), 0))
            sock4.setblocking(False)
            sock4.sendto(build_probe_packet(), (WSD_MULTICAST_V4, WSD_PORT))
            selector.register(sock4, selectors.EVENT_READ)
            registered += 1

        if has_ipv6:
            ifindex = socket.if_nametoindex(interface.name)
            sock6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP))
            sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ifindex)
            sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 2)
            sock6.bind(("::", 0))
            sock6.setblocking(False)
            sock6.sendto(build_probe_packet(), (WSD_MULTICAST_V6, WSD_PORT, 0, ifindex))
            selector.register(sock6, selectors.EVENT_READ)
            registered += 1

        if not registered:
            return responses

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready = selector.select(timeout=remaining)
            if not ready:
                break
            for key, _mask in ready:
                sock: Any = key.fileobj
                try:
                    data, sender = sock.recvfrom(_RECV_BUFFER_BYTES)
                except OSError:
                    continue
                sender_ip = xmlfetch.parse_address(str(sender[0]))
                if sender_ip is not None:
                    responses.append((sender_ip, data.decode("utf-8", errors="replace")))
                if len(responses) >= MAX_RESPONSES:
                    logger.warning("WSD: stopped at %d responses", MAX_RESPONSES)
                    return responses

    return responses


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def _valid_endpoint_address(address: str) -> str | None:
    cleaned = address.strip()
    if not cleaned or len(cleaned) > _MAX_ENDPOINT_ADDRESS_LEN:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    return cleaned


def run(interface: lan.Link, *, timeout: float = 60.0) -> str:
    """Run WS-Discovery ``Probe`` on ``interface``, send WS-Transfer ``Get``
    requests to validated ``XAddrs`` within ``timeout``, read the neighbour
    table, and return everything as JSON."""
    deadline = time.monotonic() + timeout
    allowed_networks = tuple(addr.network for addr in interface.addresses)

    discover_budget = min(_PROBE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    raw_responses = discover(interface, timeout=discover_budget) if discover_budget > 0 else []

    endpoints_to_fetch: dict[str, list[str]] = {}
    capped = False
    for address, raw_text in raw_responses:
        for match in parse_probe_matches(raw_text, address):
            endpoint = _valid_endpoint_address(match.endpoint_address)
            if endpoint is None:
                continue
            valid_urls = [
                valid for xaddr in match.xaddrs if (valid := xmlfetch.validate_url(xaddr, allowed_networks)) is not None
            ]
            if not valid_urls:
                continue
            if endpoint not in endpoints_to_fetch:
                if len(endpoints_to_fetch) >= MAX_ENDPOINTS:
                    logger.warning("WSD: more than %d endpoints; fetching the first %d", MAX_ENDPOINTS, MAX_ENDPOINTS)
                    capped = True
                    break
                endpoints_to_fetch[endpoint] = []
            urls = endpoints_to_fetch[endpoint]
            for url in valid_urls:
                if url not in urls:
                    urls.append(url)
        if capped:
            break

    metadata: dict[str, str] = {}
    out_of_time = False
    for endpoint, urls in endpoints_to_fetch.items():
        body = build_get_request(endpoint)
        for url in urls:
            budget = _remaining(deadline, _NEIGH_RESERVE)
            if budget <= 0:
                logger.warning("WSD: out of time; %d of %d endpoints fetched", len(metadata), len(endpoints_to_fetch))
                out_of_time = True
                break
            xml_text = xmlfetch.fetch(
                url,
                timeout=min(FETCH_TIMEOUT, budget),
                interface_name=interface.name,
                method="POST",
                body=body,
                headers={"Content-Type": "application/soap+xml; charset=utf-8"},
            )
            if xml_text is not None:
                metadata[endpoint] = xml_text
                break
        if out_of_time:
            break

    neigh_timeout = max(1.0, _remaining(deadline))
    neigh_raw = neigh.run(interface.name, timeout=neigh_timeout)
    neighbours_data = json.loads(neigh_raw) if neigh_raw.strip() else []
    payload = {
        "responses": [{"address": str(address), "raw": raw_text} for address, raw_text in raw_responses],
        "metadata": metadata,
        "neighbours": neighbours_data,
    }
    return json.dumps(payload, indent=2) + "\n"
