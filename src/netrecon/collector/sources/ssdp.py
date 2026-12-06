"""Source: SSDP / UPnP device discovery.

Sends SSDP ``M-SEARCH`` multicast queries on the LAN interface (UDP port 1900),
fetches each answering device's UPnP description XML over HTTP with strict
URL validation, timeout, and size bounds, extracts ``friendly_name``,
``manufacturer``, and ``model`` facts, and correlates responder IPs to MACs
via the kernel's neighbour table and recent sightings.
"""

import contextlib
import dataclasses
import http.client
import ipaddress
import json
import logging
import selectors
import socket
import time
import urllib.parse
import xml.etree.ElementTree as ET
import xml.parsers.expat as pyexpat
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, NoReturn

from netrecon.collector import lan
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
MAX_XML_BYTES = 256 * 1024
MAX_LOCATIONS = 100
FETCH_TIMEOUT = 5.0
_MSEARCH_WINDOW = 4.0
_MSEARCH_MX = 3
_NEIGH_RESERVE = 5.0
_READ_CHUNK_BYTES = 16 * 1024
_RECV_BUFFER_BYTES = 65535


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


class _XmlSecurityError(Exception):
    """Raised when an XML document contains a forbidden DTD or entity declaration."""


def _forbid_xml_entity(*_args: object, **_kwargs: object) -> NoReturn:
    raise _XmlSecurityError("XML DTD and entity declarations are not allowed")


def _local_name(tag: str) -> str:
    """Strip any ``{namespace}`` prefix from an ElementTree tag."""
    return tag.rsplit("}", 1)[-1]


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
    """Parse a UPnP device description XML document.

    Enforces ``MAX_XML_BYTES``, rejects DTD and entity declarations at the
    Expat layer, and reads only the top-level ``<device>`` element under
    ``<root>`` (ignoring nested ``<deviceList>`` sub-devices).
    """
    raw_bytes = xml_text if isinstance(xml_text, bytes) else xml_text.encode("utf-8")
    if not raw_bytes.strip():
        return None
    if len(raw_bytes) > MAX_XML_BYTES:
        logger.warning("Skipping UPnP description XML: size %d exceeds %d bytes", len(raw_bytes), MAX_XML_BYTES)
        return None

    builder = ET.TreeBuilder()
    expat = pyexpat.ParserCreate(namespace_separator="}")
    expat.buffer_text = True
    expat.StartDoctypeDeclHandler = _forbid_xml_entity
    expat.EntityDeclHandler = _forbid_xml_entity
    expat.UnparsedEntityDeclHandler = _forbid_xml_entity
    expat.ExternalEntityRefHandler = _forbid_xml_entity
    expat.StartElementHandler = builder.start
    expat.EndElementHandler = builder.end
    expat.CharacterDataHandler = builder.data

    try:
        expat.Parse(raw_bytes, True)
        root = builder.close()
    except (pyexpat.ExpatError, _XmlSecurityError) as error:
        logger.warning("Skipping UPnP description XML: %s", error)
        return None

    if _local_name(root.tag) != "root":
        logger.warning("Skipping UPnP description XML: unexpected root element %r", root.tag)
        return None

    device = next((child for child in root if _local_name(child.tag) == "device"), None)
    if device is None:
        logger.warning("Skipping UPnP description XML: missing <device> element")
        return None

    fields: dict[str, str] = {}
    for child in device:
        name = _local_name(child.tag)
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


def validate_location_url(url: str, allowed_networks: Sequence[lan.IPNetwork]) -> str | None:
    """Validate an SSDP ``LOCATION`` URL before fetching it.

    Allows only plain ``http`` URLs whose host is a literal IP address that is
    not loopback, multicast, or unspecified, and either is link-local or falls
    within ``allowed_networks``.
    """
    cleaned = url.strip()
    if not cleaned:
        return None
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        _ = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "http":
        return None
    if parsed.hostname is None or parsed.username is not None or parsed.password is not None:
        return None
    address = _parse_address(parsed.hostname)
    if address is None or address.is_loopback or address.is_multicast:
        return None
    if not (address.is_link_local or any(address in network for network in allowed_networks)):
        return None
    return cleaned


def fetch_description(
    url: str,
    *,
    timeout: float,
    max_bytes: int = MAX_XML_BYTES,
    interface_name: str = "",
) -> str | None:
    """Fetch a UPnP description XML document over HTTP with strict bounds.

    Ignores proxy environment variables, refuses 3xx redirects, enforces both
    socket timeouts and an overall deadline, and aborts if the body exceeds
    ``max_bytes``.
    """
    if timeout <= 0:
        return None
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        logger.debug("Skipping invalid SSDP location URL %r", url)
        return None
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        return None

    hostname = parsed.hostname
    address = _parse_address(hostname)
    if isinstance(address, ipaddress.IPv6Address):
        connect_host = f"{address}%{interface_name}" if address.is_link_local and interface_name else str(address)
        host_header = f"[{address}]:{port}" if port is not None else f"[{address}]"
    else:
        connect_host = hostname
        host_header = f"{hostname}:{port}" if port is not None else hostname

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    deadline = time.monotonic() + timeout
    conn = http.client.HTTPConnection(connect_host, port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Host": host_header, "User-Agent": "netrecon-ssdp", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            logger.debug("Ignoring SSDP description %s: HTTP %d", url, response.status)
            return None

        raw_length = response.getheader("Content-Length")
        if raw_length is not None:
            try:
                content_length = int(raw_length)
            except ValueError:
                content_length = -1
            if content_length > max_bytes:
                logger.warning(
                    "Skipping SSDP description %s: Content-Length %d exceeds %d bytes",
                    url,
                    content_length,
                    max_bytes,
                )
                return None

        chunks = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.debug("Timed out reading SSDP description %s", url)
                return None
            if conn.sock is not None:
                conn.sock.settimeout(remaining)
            chunk = response.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            chunks.extend(chunk)
            if len(chunks) > max_bytes:
                logger.warning("Skipping SSDP description %s: body exceeds %d bytes", url, max_bytes)
                return None

        charset = response.headers.get_content_charset() or "utf-8"
        try:
            return chunks.decode(charset, errors="replace")
        except LookupError:
            return chunks.decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException) as error:
        logger.debug("Failed to fetch SSDP description %s: %s", url, error)
        return None
    finally:
        conn.close()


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
    ip_to_mac: dict[IPAddress, str] = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            ip_to_mac[neighbour.address] = neighbour.mac

    addresses_by_mac: dict[str, list[IPAddress]] = {}
    facts_by_mac: dict[str, set[tuple[str, str]]] = {}
    unmapped = 0
    for response in responses:
        mac = ip_to_mac.get(response.address)
        if mac is None:
            unmapped += 1
            continue
        mac_addresses = addresses_by_mac.setdefault(mac, [])
        if response.address not in mac_addresses:
            mac_addresses.append(response.address)
        description = descriptions.get(response.location) if response.location else None
        if description is not None:
            facts_by_mac.setdefault(mac, set()).update(description_facts(description))

    if unmapped:
        logger.info("%d of %d SSDP responses have no known MAC", unmapped, len(responses))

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
        logger.warning("Skipping SSDP output: invalid JSON")
        return []
    if not isinstance(payload, dict):
        logger.warning("Skipping SSDP output: expected a JSON object")
        return []
    raw_responses = payload.get("responses", [])
    raw_descriptions = payload.get("descriptions", {})
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_responses, list):
        logger.warning("Skipping SSDP output: 'responses' is not a list")
        return []
    if not isinstance(raw_descriptions, dict):
        logger.warning("Skipping SSDP output: 'descriptions' is not an object")
        return []
    if not isinstance(raw_neighbours, list):
        logger.warning("Skipping SSDP output: 'neighbours' is not a list")
        return []

    parsed_responses: list[SsdpResponse] = []
    for entry in raw_responses:
        if not isinstance(entry, dict):
            logger.warning("Skipping malformed SSDP response %r: expected an object", entry)
            continue
        raw_address = entry.get("address")
        raw_text = entry.get("raw")
        if not isinstance(raw_address, str) or not isinstance(raw_text, str):
            logger.warning("Skipping malformed SSDP response %r: wrong field types", entry)
            continue
        address = _parse_address(raw_address)
        if address is None:
            logger.warning("Skipping unparseable SSDP responder address %r", raw_address)
            continue
        parsed_response = parse_msearch_response(raw_text, address)
        if parsed_response is not None:
            parsed_responses.append(parsed_response)

    parsed_descriptions: dict[str, DeviceDescription] = {}
    for url, xml_text in raw_descriptions.items():
        if not isinstance(url, str) or not isinstance(xml_text, str):
            logger.warning("Skipping malformed SSDP description entry for %r", url)
            continue
        description = parse_description_xml(xml_text)
        if description is not None:
            parsed_descriptions[url] = description

    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    return observations(parsed_responses, parsed_descriptions, neighbours, seen, known)


def _build_msearch_packet(host: str, st: str, mx: int = _MSEARCH_MX) -> bytes:
    return (f'M-SEARCH * HTTP/1.1\r\nHOST: {host}\r\nMAN: "ssdp:discover"\r\nMX: {mx}\r\nST: {st}\r\n\r\n').encode(
        "ascii"
    )


def discover(interface: lan.Link, *, timeout: float = _MSEARCH_WINDOW) -> list[tuple[IPAddress, str]]:
    """Send SSDP ``M-SEARCH`` multicast queries on ``interface`` and collect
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
            for st in SEARCH_TARGETS:
                sock4.sendto(
                    _build_msearch_packet(f"{SSDP_MULTICAST_V4}:{SSDP_PORT}", st),
                    (SSDP_MULTICAST_V4, SSDP_PORT),
                )
            selector.register(sock4, selectors.EVENT_READ)
            registered += 1

        if has_ipv6:
            ifindex = socket.if_nametoindex(interface.name)
            sock6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP))
            sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ifindex)
            sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 2)
            sock6.bind(("::", 0))
            sock6.setblocking(False)
            for st in SEARCH_TARGETS:
                sock6.sendto(
                    _build_msearch_packet(f"[{SSDP_MULTICAST_V6}]:{SSDP_PORT}", st),
                    (SSDP_MULTICAST_V6, SSDP_PORT, 0, ifindex),
                )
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
                sender_ip = _parse_address(str(sender[0]))
                if sender_ip is not None:
                    responses.append((sender_ip, data.decode("utf-8", errors="replace")))

    return responses


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def run(interface: lan.Link, *, timeout: float = 60.0) -> str:
    """Run SSDP ``M-SEARCH`` discovery on ``interface``, fetch validated UPnP
    device descriptions within ``timeout``, read the neighbour table, and
    return everything as JSON."""
    deadline = time.monotonic() + timeout
    allowed_networks = tuple(addr.network for addr in interface.addresses)

    discover_budget = min(_MSEARCH_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    raw_responses = discover(interface, timeout=discover_budget) if discover_budget > 0 else []

    urls_to_fetch: list[str] = []
    seen_urls: set[str] = set()
    for address, raw_text in raw_responses:
        parsed = parse_msearch_response(raw_text, address)
        if parsed is None or not parsed.location:
            continue
        valid_url = validate_location_url(parsed.location, allowed_networks)
        if valid_url is None or valid_url in seen_urls:
            continue
        if len(urls_to_fetch) >= MAX_LOCATIONS:
            logger.warning("SSDP discovery capped at %d unique description URLs", MAX_LOCATIONS)
            break
        seen_urls.add(valid_url)
        urls_to_fetch.append(valid_url)

    descriptions: dict[str, str] = {}
    for url in urls_to_fetch:
        budget = _remaining(deadline, _NEIGH_RESERVE)
        if budget <= 0:
            logger.warning("SSDP description fetch reached timeout budget; stopping early")
            break
        xml_text = fetch_description(url, timeout=min(FETCH_TIMEOUT, budget), interface_name=interface.name)
        if xml_text is not None:
            descriptions[url] = xml_text

    neigh_timeout = max(1.0, _remaining(deadline))
    neigh_raw = neigh.run(interface.name, timeout=neigh_timeout)
    neighbours_data = json.loads(neigh_raw) if neigh_raw.strip() else []
    payload = {
        "responses": [{"address": str(address), "raw": raw_text} for address, raw_text in raw_responses],
        "descriptions": descriptions,
        "neighbours": neighbours_data,
    }
    return json.dumps(payload, indent=2) + "\n"
