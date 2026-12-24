"""Bounded HTTP fetches and hardened parsing of XML from untrusted LAN devices.

Shared by the sources that read device descriptions (SSDP/UPnP, WS-Discovery).
URLs must be plain ``http`` to a literal LAN or link-local address; fetches have
an overall deadline and a size cap; the parser refuses DTDs and entities.
"""

import http.client
import ipaddress
import logging
import time
import urllib.parse
import xml.etree.ElementTree as ET
import xml.parsers.expat as pyexpat
from collections.abc import Mapping, Sequence
from typing import NoReturn

from netrecon.collector import httpclient, lan
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

MAX_XML_BYTES = 256 * 1024


class _XmlSecurityError(Exception):
    """A document declared a DTD or an entity."""


def _forbid(*_args: object, **_kwargs: object) -> NoReturn:
    raise _XmlSecurityError("DTD or entity declaration")


def _allow_empty_doctype(
    _doctype_name: str, system_id: str | None, public_id: str | None, has_internal_subset: bool
) -> None:
    if system_id is not None or public_id is not None or has_internal_subset:
        raise _XmlSecurityError("DTD or entity declaration")


def local_name(tag: str) -> str:
    """Strip any ``{namespace}`` prefix from an ElementTree tag."""
    return tag.rsplit("}", 1)[-1]


def parse_address(text: str) -> IPAddress | None:
    """Parse an IPv4 or IPv6 address, dropping any ``%zone``; None if it isn't
    one or is unspecified."""
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0].strip())
    except ValueError:
        return None
    return None if address.is_unspecified else address


def parse_xml(
    data: str | bytes, *, max_bytes: int = MAX_XML_BYTES, allow_empty_doctype: bool = False
) -> ET.Element | None:
    """Parse an untrusted XML document, or None if it is empty, too large,
    malformed, or declares a DTD or entity.

    When ``allow_empty_doctype`` is true, an empty ``<!DOCTYPE ...>`` with no
    external IDs and no internal subset (such as nmap's ``<!DOCTYPE nmaprun>``)
    is permitted; entities and external DTDs remain forbidden.
    """
    raw = data if isinstance(data, bytes) else data.encode()
    if not raw.strip():
        return None
    if len(raw) > max_bytes:
        logger.warning("Skipping XML: %d bytes exceeds %d", len(raw), max_bytes)
        return None

    builder = ET.TreeBuilder()
    expat = pyexpat.ParserCreate(namespace_separator="}")
    expat.buffer_text = True
    expat.StartDoctypeDeclHandler = _allow_empty_doctype if allow_empty_doctype else _forbid
    expat.EntityDeclHandler = _forbid
    expat.UnparsedEntityDeclHandler = _forbid
    expat.ExternalEntityRefHandler = _forbid
    expat.StartElementHandler = builder.start
    expat.EndElementHandler = builder.end
    expat.CharacterDataHandler = builder.data
    try:
        expat.Parse(raw, True)
        return builder.close()
    except (pyexpat.ExpatError, _XmlSecurityError) as error:
        logger.warning("Skipping XML: %s", error)
        return None


def validate_url(url: str, allowed_networks: Sequence[lan.IPNetwork]) -> str | None:
    """Return ``url`` stripped if it is safe to fetch, else None.

    Only plain ``http`` to a literal address that is not loopback, multicast or
    unspecified, and is link-local or in ``allowed_networks``. No credentials.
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
    address = parse_address(parsed.hostname)
    if address is None or address.is_loopback or address.is_multicast:
        return None
    if not (address.is_link_local or any(address in network for network in allowed_networks)):
        return None
    return cleaned


def _connect_and_header_hosts(hostname: str, port: int | None, interface_name: str) -> tuple[str, str]:
    """The host to connect to, with a zone if it's link-local, and the ``Host`` header, which has none."""
    address = parse_address(hostname)
    connect_host = header_host = hostname
    if isinstance(address, ipaddress.IPv6Address):
        connect_host = f"{address}%{interface_name}" if address.is_link_local and interface_name else str(address)
        header_host = f"[{address}]"
    return connect_host, f"{header_host}:{port}" if port is not None else header_host


def fetch(
    url: str,
    *,
    timeout: float,
    max_bytes: int = MAX_XML_BYTES,
    interface_name: str = "",
    method: str = "GET",
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
) -> str | None:
    """Fetch ``url`` and return the decoded body, or None on any failure.

    No proxies and no redirects; only a 200 counts. The whole exchange, headers
    included, must finish within ``timeout`` seconds: at the deadline the socket
    is shut down, so a device that trickles bytes can't hold the fetch open.
    The body may not exceed ``max_bytes``. Validate ``url`` with
    ``validate_url`` first.
    """
    if timeout <= 0:
        return None
    deadline = time.monotonic() + timeout
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "http" or not parsed.hostname:
        return None

    connect_host, host_header = _connect_and_header_hosts(parsed.hostname, port, interface_name)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn = http.client.HTTPConnection(connect_host, port or 80, timeout=timeout)
    request_headers = {"Host": host_header, "User-Agent": httpclient.USER_AGENT, "Connection": "close"}
    request_headers.update(headers or {})
    try:
        with httpclient.connected(conn, deadline) as expired:
            conn.request(method, path, body=body, headers=request_headers)
            response = conn.getresponse()
            if response.status != 200:
                logger.debug("%s: HTTP %d", url, response.status)
                return None
            return httpclient.decode_body(
                response, httpclient.read_body(response, max_bytes=max_bytes, expired=expired)
            )
    except httpclient.ResponseTooLarge as error:
        logger.warning("%s: %s", url, error)
        return None
    except (OSError, http.client.HTTPException) as error:
        logger.debug("%s: %s", url, error)
        return None
