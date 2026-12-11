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
    all_open_ports: list[str] = []
    best_os_label = ""
    best_os_accuracy = -1

    for host in root.findall("host"):
        status_elem = host.find("status")
        if status_elem is None or status_elem.attrib.get("state") != "up":
            continue
        any_host_up = True

        address: IPAddress | None = None
        xml_mac: str | None = None
        for addr_elem in host.findall("address"):
            addrtype = addr_elem.attrib.get("addrtype", "")
            raw_addr = addr_elem.attrib.get("addr", "")
            if addrtype in ("ipv4", "ipv6") and address is None:
                address = xmlfetch.parse_address(raw_addr)
            elif addrtype == "mac" and xml_mac is None:
                xml_mac = _valid_mac(raw_addr)

        if force_mac is not None:
            mac = _valid_mac(force_mac)
        else:
            mac = xml_mac or _valid_mac(fallback_mac) or (_valid_mac(known_macs.get(address)) if address else None)

        facts_set: set[tuple[str, str]] = set()

        hostnames_elem = host.find("hostnames")
        if hostnames_elem is not None:
            for hostname_elem in hostnames_elem.findall("hostname"):
                hostname = _clean_text(hostname_elem.attrib.get("name"))
                if hostname:
                    facts_set.add(("hostname", hostname))

        ports_elem = host.find("ports")
        if ports_elem is not None:
            for port_elem in ports_elem.findall("port"):
                state_elem = port_elem.find("state")
                if state_elem is None or state_elem.attrib.get("state") != "open":
                    continue
                portid = _clean_text(port_elem.attrib.get("portid"))
                protocol = _clean_text(port_elem.attrib.get("protocol")) or "tcp"
                if not portid:
                    continue
                port_label = f"{portid}/{protocol}"
                if port_label not in all_open_ports:
                    all_open_ports.append(port_label)

                service_elem = port_elem.find("service")
                facts_set.add(("service", _format_service(portid, protocol, service_elem)))
                if service_elem is not None:
                    svc_hostname = _clean_text(service_elem.attrib.get("hostname"))
                    if svc_hostname:
                        facts_set.add(("hostname", svc_hostname))
                    svc_devicetype = _clean_text(service_elem.attrib.get("devicetype"))
                    if svc_devicetype:
                        facts_set.add(("device_type", svc_devicetype))

        os_elem = host.find("os")
        if os_elem is not None:
            os_matches: list[tuple[int, str, ET.Element]] = []
            for osmatch in os_elem.findall("osmatch"):
                os_name = _clean_text(osmatch.attrib.get("name"))
                if not os_name:
                    continue
                try:
                    accuracy = int(osmatch.attrib.get("accuracy", "0"))
                except ValueError:
                    continue
                if accuracy >= MIN_OS_ACCURACY:
                    os_matches.append((accuracy, os_name, osmatch))
            os_matches.sort(key=lambda item: (-item[0], item[1]))
            for accuracy, os_name, osmatch in os_matches[:MAX_OS_MATCHES]:
                os_label = _clean_text(f"{os_name} ({accuracy}%)")
                facts_set.add(("os", os_label))
                if accuracy > best_os_accuracy:
                    best_os_accuracy = accuracy
                    best_os_label = os_label
                for osclass in osmatch.findall("osclass"):
                    device_type = _clean_text(osclass.attrib.get("type"))
                    if device_type:
                        facts_set.add(("device_type", device_type))

        if mac is None:
            logger.warning("Skipping nmap host %s: no known MAC address", address or "(unknown)")
            continue

        observations.append(
            Observation(
                mac=mac,
                source=SOURCE,
                seen=seen,
                address=None if drop_addresses else address,
                facts=tuple(sorted(facts_set)),
            )
        )

    all_open_ports.sort(key=_port_sort_key)
    summary = _format_summary(any_host_up, all_open_ports, best_os_label)
    return NmapResult(observations=tuple(observations), summary=summary, host_up=any_host_up)
