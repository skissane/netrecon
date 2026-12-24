"""Source: on-demand ``nmap`` scans against a single LAN device.

Unlike the periodic sources, ``nmap`` runs only when the user clicks "Scan this
device" in the web UI, which inserts a pending ``ScanRequest`` row. The
collector polls for those requests and runs ``nmap --privileged -oX -`` on the
LAN interface, recording the open ports/services, OS guesses and device types
as facts.
"""

import dataclasses
import ipaddress
import logging
import xml.etree.ElementTree as ET
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime

from netrecon.collector import lan, xmlfetch
from netrecon.collector.ingest import Observation
from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import IPAddress, is_unicast_mac, normalize_mac

logger = logging.getLogger(__name__)

SOURCE = "nmap"
PROFILE_STANDARD = "standard"
# Sentinel ScanRequest.target meaning "scan this machine via its Docker bridge
# gateway". Not an IP address, so validate_target() can never accept it.
HOST_TARGET = "host"

MAX_XML_BYTES = 1024 * 1024
MAX_FACT_VALUE_LENGTH = 200
MIN_OS_ACCURACY = 80
MAX_OS_MATCHES = 3
MAX_SUMMARY_PORTS = 5

PROFILE_ARGS: Mapping[str, tuple[str, ...]] = {
    PROFILE_STANDARD: (
        "--privileged",
        "-sS",
        "-sV",
        "-O",
        "--top-ports",
        "100",
        "--osscan-limit",
        "--version-intensity",
        "5",
        "-T4",
        "-n",
        "-oX",
        "-",
    ),
}


@dataclasses.dataclass(frozen=True)
class NmapResult:
    """Parsed outcome of a single nmap XML document."""

    observations: tuple[Observation, ...]
    summary: str
    host_up: bool


def validate_target(
    raw_target: str,
    allowed_networks: Sequence[lan.IPNetwork],
    *,
    host_ips: Collection[IPAddress] = (),
) -> IPAddress:
    """Parse and validate a single literal IPv4 or IPv6 target on the LAN.

    Rejects hostnames, CIDR ranges, option-like strings, loopback/multicast/
    unspecified addresses, the host's own IPs, and addresses outside
    ``allowed_networks`` (unless link-local).
    """
    cleaned = raw_target.strip()
    if not cleaned or "%" in cleaned:
        raise ValueError(f"invalid address: {raw_target!r}")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid address: {raw_target!r}") from exc
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        raise ValueError(f"not scannable: {address}")
    if address in host_ips:
        raise ValueError(f"this machine: {address}")
    if not (address.is_link_local or any(address in network for network in allowed_networks)):
        raise ValueError(f"outside LAN subnets: {address}")
    return address


def run(
    interface: str,
    target: IPAddress,
    *,
    profile: str = PROFILE_STANDARD,
    timeout: float = 180.0,
) -> str:
    """Run ``nmap`` against ``target`` on ``interface`` and return its XML output."""
    profile_args = PROFILE_ARGS.get(profile)
    if profile_args is None:
        raise ValueError(f"unknown profile: {profile!r}")
    host_timeout = max(10, int(timeout) - 10)
    args = [
        "nmap",
        *profile_args,
        "-e",
        interface,
        *(["-6"] if target.version == 6 else []),
        "--host-timeout",
        f"{host_timeout}s",
        "--",
        str(target),
    ]
    return run_tool(args, timeout=timeout)


def _clean_text(value: str | None) -> str:
    if not value:
        return ""
    collapsed = " ".join(value.split())
    if len(collapsed) > MAX_FACT_VALUE_LENGTH:
        return collapsed[: MAX_FACT_VALUE_LENGTH - 1].rstrip() + "…"
    return collapsed


def _valid_mac(raw: str | None) -> str | None:
    if not raw:
        return None
    try:
        mac = normalize_mac(raw)
    except ValueError:
        return None
    return mac if is_unicast_mac(mac) else None


def _format_service(portid: str, protocol: str, service_elem: ET.Element | None) -> str:
    port_label = f"{portid}/{protocol}"
    if service_elem is None:
        return port_label
    name = _clean_text(service_elem.attrib.get("name"))
    detail_parts = [
        part
        for part in (
            _clean_text(service_elem.attrib.get("product")),
            _clean_text(service_elem.attrib.get("version")),
            _clean_text(service_elem.attrib.get("extrainfo")),
        )
        if part
    ]
    detail = " ".join(detail_parts)
    if name and detail:
        return _clean_text(f"{port_label} {name} ({detail})")
    if name:
        return _clean_text(f"{port_label} {name}")
    if detail:
        return _clean_text(f"{port_label} ({detail})")
    return port_label


def _port_sort_key(port_label: str) -> tuple[int, str]:
    port_str, _, proto = port_label.partition("/")
    try:
        port_num = int(port_str)
    except ValueError:
        port_num = 0
    return (port_num, proto)


def _format_summary(host_up: bool, open_ports: Sequence[str], top_os: str) -> str:
    if not host_up:
        return "host down"
    parts: list[str] = []
    if open_ports:
        count = len(open_ports)
        noun = "port" if count == 1 else "ports"
        shown = ", ".join(open_ports[:MAX_SUMMARY_PORTS])
        if count > MAX_SUMMARY_PORTS:
            shown = f"{shown}, ..."
        parts.append(f"{count} open {noun} ({shown})")
    else:
        parts.append("no open ports")
    if top_os:
        parts.append(f"OS: {top_os}")
    return "; ".join(parts)


def _host_addresses(host: ET.Element) -> tuple[IPAddress | None, str | None]:
    """The first IP address and the first MAC address nmap gives for ``host``."""
    address: IPAddress | None = None
    mac: str | None = None
    for elem in host.findall("address"):
        addrtype = elem.attrib.get("addrtype", "")
        raw = elem.attrib.get("addr", "")
        if addrtype in ("ipv4", "ipv6") and address is None:
            address = xmlfetch.parse_address(raw)
        elif addrtype == "mac" and mac is None:
            mac = _valid_mac(raw)
    return address, mac


def _attribute_fact(elem: ET.Element, attribute: str, key: str) -> set[tuple[str, str]]:
    """``elem``'s attribute as a fact, if it has one."""
    value = _clean_text(elem.attrib.get(attribute))
    return {(key, value)} if value else set()


def _open_ports(host: ET.Element) -> tuple[list[str], set[tuple[str, str]]]:
    """The labels of ``host``'s open ports, and facts about the services on them."""
    labels: list[str] = []
    facts: set[tuple[str, str]] = set()
    for port in host.findall("ports/port"):
        state = port.find("state")
        portid = _clean_text(port.attrib.get("portid"))
        if state is None or state.attrib.get("state") != "open" or not portid:
            continue
        protocol = _clean_text(port.attrib.get("protocol")) or "tcp"
        labels.append(f"{portid}/{protocol}")
        service = port.find("service")
        facts.add(("service", _format_service(portid, protocol, service)))
        if service is not None:
            facts |= _attribute_fact(service, "hostname", "hostname")
            facts |= _attribute_fact(service, "devicetype", "device_type")
    return labels, facts


def _os_matches(host: ET.Element) -> list[tuple[int, str, ET.Element]]:
    """The accuracy, label and element of ``host``'s most likely operating systems, best first."""
    matches: list[tuple[int, str, ET.Element]] = []
    for osmatch in host.findall("os/osmatch"):
        name = _clean_text(osmatch.attrib.get("name"))
        try:
            accuracy = int(osmatch.attrib.get("accuracy", "0"))
        except ValueError:
            continue
        if name and accuracy >= MIN_OS_ACCURACY:
            matches.append((accuracy, name, osmatch))
    matches.sort(key=lambda item: (-item[0], item[1]))
    return [
        (accuracy, _clean_text(f"{name} ({accuracy}%)"), osmatch)
        for accuracy, name, osmatch in matches[:MAX_OS_MATCHES]
    ]


@dataclasses.dataclass(frozen=True)
class _HostScan:
    """What nmap found on one host that's up."""

    open_ports: list[str]
    facts: set[tuple[str, str]]
    # The likeliest operating system's accuracy and label.
    best_os: tuple[int, str] | None


def _parse_host(host: ET.Element) -> _HostScan:
    open_ports, facts = _open_ports(host)
    for hostname in host.findall("hostnames/hostname"):
        facts |= _attribute_fact(hostname, "name", "hostname")
    os_matches = _os_matches(host)
    for _accuracy, os_label, osmatch in os_matches:
        facts.add(("os", os_label))
        for osclass in osmatch.findall("osclass"):
            facts |= _attribute_fact(osclass, "type", "device_type")
    return _HostScan(open_ports, facts, best_os=os_matches[0][:2] if os_matches else None)


def parse(
    xml_text: str,
    seen: datetime,
    *,
    fallback_mac: str | None = None,
    known_macs: Mapping[IPAddress, str] = {},
    force_mac: str | None = None,
    drop_addresses: bool = False,
) -> NmapResult:
    """Parse ``nmap -oX -`` XML output into observations and a human-readable summary.

    When ``force_mac`` is set, every host observation is attributed to it and
    any ``<address addrtype="mac">`` in the XML is ignored (used for bridge
    scans of the host itself, where nmap sees the bridge's MAC). When
    ``drop_addresses`` is true, observations carry ``address=None`` so the
    bridge IP is not recorded as an address sighting.

    Raises ``ValueError`` if ``xml_text`` is empty, oversized, malformed, or not
    an ``<nmaprun>`` document.
    """
    root = xmlfetch.parse_xml(xml_text, max_bytes=MAX_XML_BYTES, allow_empty_doctype=True)
    if root is None or xmlfetch.local_name(root.tag) != "nmaprun":
        raise ValueError("invalid nmap XML")

    observations: list[Observation] = []
    any_host_up = False
    all_open_ports: set[str] = set()
    best_os_label = ""
    best_os_accuracy = -1

    for host in root.findall("host"):
        status_elem = host.find("status")
        if status_elem is None or status_elem.attrib.get("state") != "up":
            continue
        any_host_up = True

        scan = _parse_host(host)
        all_open_ports.update(scan.open_ports)
        if scan.best_os is not None and scan.best_os[0] > best_os_accuracy:
            best_os_accuracy, best_os_label = scan.best_os

        address, xml_mac = _host_addresses(host)
        known_mac = known_macs.get(address) if address else None
        candidates = (xml_mac, fallback_mac, known_mac) if force_mac is None else (force_mac,)
        mac = next((mac for raw_mac in candidates if (mac := _valid_mac(raw_mac)) is not None), None)
        if mac is None:
            logger.warning("Skipping nmap host %s: no known MAC address", address or "(unknown)")
            continue

        observations.append(
            Observation(
                mac=mac,
                source=SOURCE,
                seen=seen,
                address=None if drop_addresses else address,
                facts=tuple(sorted(scan.facts)),
            )
        )

    summary = _format_summary(any_host_up, sorted(all_open_ports, key=_port_sort_key), best_os_label)
    return NmapResult(observations=tuple(observations), summary=summary, host_up=any_host_up)
