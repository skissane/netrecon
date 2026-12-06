"""Source: SSH banner, KEXINIT algorithms and host key fingerprints (TCP 22).

Connects to TCP port 22 on recently seen non-self LAN addresses (IPv4 and IPv6),
reads the cleartext ``SSH-2.0-…`` identification banner and ``SSH_MSG_KEXINIT``
packet, then runs ``ssh-keyscan`` only against addresses that answered with an
SSH-2.0 banner to collect ``SHA256:…`` host key fingerprints.

Never enters the authentication phase: no usernames, no ``none`` auth, and no
failed-login log entries on the target.
"""

import base64
import binascii
import concurrent.futures
import dataclasses
import hashlib
import ipaddress
import json
import logging
import socket
import struct
import time
from collections.abc import Mapping, Sequence
from datetime import datetime

from netrecon.collector import lan
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.collector.tools import ToolError, run_tool
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "ssh"

SSH_PORT = 22
CLIENT_BANNER = b"SSH-2.0-netrecon\r\n"

# RFC 4253 message numbers encountered before authentication.
SSH_MSG_IGNORE = 2
SSH_MSG_DEBUG = 4
SSH_MSG_KEXINIT = 20

# Operational bounds.
MAX_TARGETS = 256
MAX_WORKERS = 32
HOST_TIMEOUT = 3.0
MAX_PRE_BANNER_LINES = 32
MAX_BANNER_LINE_BYTES = 255
MAX_BANNER_BYTES = 4096
MAX_PACKET_BYTES = 35000
MAX_HOST_BYTES = 64 * 1024
MAX_SKIPPED_PACKETS = 8
MAX_KEYSCAN_OUTPUT_BYTES = 512 * 1024
_MAX_FACT_VALUE_CHARS = 2048
_PROBE_WINDOW = 25.0
_KEYSCAN_WINDOW = 25.0
_NEIGH_RESERVE = 5.0
# ssh-keyscan opens one connection per key type, so each host is scanned for
# one type only: the first of these its KEXINIT offers.
_KEYSCAN_TYPES = ("ed25519", "ecdsa", "rsa")


class ProtocolError(Exception):
    """An SSH peer sent malformed or oversized pre-authentication bytes."""


@dataclasses.dataclass(frozen=True)
class KexInit:
    """Algorithm lists from an ``SSH_MSG_KEXINIT`` packet (RFC 4253 §7.1)."""

    kex_algorithms: str
    server_host_key_algorithms: str
    encryption_c2s: str
    encryption_s2c: str
    mac_c2s: str
    mac_s2c: str
    compression_c2s: str
    compression_s2c: str


@dataclasses.dataclass(frozen=True)
class HostKey:
    """One host key fingerprint in OpenSSH's ``SHA256:…`` format."""

    key_type: str
    fingerprint: str


@dataclasses.dataclass(frozen=True)
class SshResponse:
    """One host's parsed pre-authentication SSH metadata."""

    address: IPAddress
    banner: str
    kexinit: KexInit | None = None
    host_keys: tuple[HostKey, ...] = ()


def _is_clean_text(text: str, *, max_chars: int) -> bool:
    return bool(text) and len(text) <= max_chars and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def parse_banner(data: bytes) -> str | None:
    """Extract the ``SSH-…`` identification string from raw pre-banner bytes.

    Scans up to ``MAX_PRE_BANNER_LINES`` lines (RFC 4253 §4.2 allows extra lines
    before the version string), rejects control characters, and enforces the
    255-byte length cap.
    """
    for raw_line in data.split(b"\n")[:MAX_PRE_BANNER_LINES]:
        line = raw_line[:-1] if raw_line.endswith(b"\r") else raw_line
        if not line.startswith(b"SSH-"):
            continue
        if len(line) > MAX_BANNER_LINE_BYTES:
            return None
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not _is_clean_text(text, max_chars=MAX_BANNER_LINE_BYTES):
            return None
        return text
    return None


def is_ssh2_banner(banner: str) -> bool:
    """Whether ``banner`` advertises SSH-2.0 (including 1.99 compatibility)."""
    return banner.startswith(("SSH-2.0-", "SSH-1.99-"))


def extract_packet_payload(data: bytes) -> tuple[bytes, bytes] | None:
    """Decode one cleartext RFC 4253 §6 binary packet from ``data``.

    Returns ``(payload, remaining_bytes)`` or ``None`` if ``data`` is incomplete
    or violates packet length / padding bounds.
    """
    if len(data) < 5:
        return None
    (packet_length,) = struct.unpack(">I", data[:4])
    if packet_length < 6 or packet_length > MAX_PACKET_BYTES:
        return None
    total_length = 4 + packet_length
    if len(data) < total_length:
        return None
    padding_length = data[4]
    if padding_length < 4 or 1 + padding_length > packet_length:
        return None
    payload_end = total_length - padding_length
    return data[5:payload_end], data[total_length:]


def parse_kexinit(payload: bytes) -> KexInit | None:
    """Parse an ``SSH_MSG_KEXINIT`` payload (RFC 4253 §7.1)."""
    # 1 (msg type) + 16 (cookie) + 10 * 4 (name-list lengths) + 1 (first_kex) + 4 (reserved)
    if len(payload) < 62 or payload[0] != SSH_MSG_KEXINIT:
        return None
    offset = 17
    lists: list[str] = []
    for _ in range(10):
        if offset + 4 > len(payload):
            return None
        (length,) = struct.unpack(">I", payload[offset : offset + 4])
        offset += 4
        if offset + length > len(payload):
            return None
        try:
            name_list = payload[offset : offset + length].decode("ascii")
        except UnicodeDecodeError:
            return None
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name_list):
            return None
        lists.append(name_list)
        offset += length
    if offset + 5 > len(payload):
        return None
    return KexInit(
        kex_algorithms=lists[0],
        server_host_key_algorithms=lists[1],
        encryption_c2s=lists[2],
        encryption_s2c=lists[3],
        mac_c2s=lists[4],
        mac_s2c=lists[5],
        compression_c2s=lists[6],
        compression_s2c=lists[7],
    )


def compute_hassh(kex: KexInit) -> str:
    """Compute the ``hasshServer`` fingerprint: MD5 of
    ``kex;encryption_s2c;mac_s2c;compression_s2c``."""
    raw = f"{kex.kex_algorithms};{kex.encryption_s2c};{kex.mac_s2c};{kex.compression_s2c}".encode("ascii")
    return hashlib.md5(raw, usedforsecurity=False).hexdigest()


def normalize_key_type(raw_type: str) -> str | None:
    """Map an OpenSSH public key type name to a short fact suffix."""
    if raw_type == "ssh-ed25519":
        return "ed25519"
    if raw_type == "ssh-rsa":
        return "rsa"
    if raw_type == "ssh-dss":
        return "dsa"
    if raw_type.startswith("ecdsa-sha2-"):
        return "ecdsa"
    return None


def preferred_key_type(kex: KexInit | None) -> str:
    """The ``ssh-keyscan -t`` type to scan for: the first of ``_KEYSCAN_TYPES``
    the server offers, or ed25519 if it offers none or sent no KEXINIT."""
    offered: set[str] = set()
    if kex is not None:
        for algorithm in kex.server_host_key_algorithms.split(","):
            if algorithm == "ssh-ed25519":
                offered.add("ed25519")
            elif algorithm.startswith("ecdsa-sha2-") and "-cert-" not in algorithm:
                offered.add("ecdsa")
            elif algorithm in ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"):
                offered.add("rsa")
    return next((key_type for key_type in _KEYSCAN_TYPES if key_type in offered), _KEYSCAN_TYPES[0])


def _parse_keyscan_host(token: str) -> IPAddress | None:
    host = token.strip()
    if host.startswith("["):
        end = host.find("]")
        if end == -1:
            return None
        host = host[1:end]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def parse_keyscan(text: str) -> dict[IPAddress, list[HostKey]]:
    """Parse ``ssh-keyscan`` standard output into ``SHA256:…`` fingerprints per IP."""
    keys_by_ip: dict[IPAddress, list[HostKey]] = {}
    seen: dict[IPAddress, set[HostKey]] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            logger.warning("ssh: skipping malformed keyscan line %r", stripped)
            continue
        address = _parse_keyscan_host(parts[0])
        key_type = normalize_key_type(parts[1])
        if address is None or key_type is None:
            logger.warning("ssh: skipping unsupported keyscan line %r", stripped)
            continue
        try:
            raw_key = base64.b64decode(parts[2], validate=True)
        except binascii.Error, ValueError:
            logger.warning("ssh: skipping invalid base64 key for %s", address)
            continue
        if not raw_key:
            logger.warning("ssh: skipping empty key for %s", address)
            continue
        digest = hashlib.sha256(raw_key).digest()
        fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
        host_key = HostKey(key_type=key_type, fingerprint=fingerprint)
        ip_seen = seen.setdefault(address, set())
        if host_key not in ip_seen:
            ip_seen.add(host_key)
            keys_by_ip.setdefault(address, []).append(host_key)
    return keys_by_ip


def response_facts(response: SshResponse) -> tuple[tuple[str, str], ...]:
    """Sorted ``(key, value)`` facts from one host's SSH pre-auth response."""
    facts: set[tuple[str, str]] = set()
    if _is_clean_text(response.banner, max_chars=MAX_BANNER_LINE_BYTES):
        facts.add(("banner", response.banner))
    if response.kexinit is not None:
        kex = response.kexinit
        facts.add(("hassh", compute_hassh(kex)))
        for fact_key, value in (
            ("kex_algorithms", kex.kex_algorithms),
            ("host_key_algorithms", kex.server_host_key_algorithms),
            ("ciphers", kex.encryption_s2c),
            ("macs", kex.mac_s2c),
            ("compression", kex.compression_s2c),
        ):
            if _is_clean_text(value, max_chars=_MAX_FACT_VALUE_CHARS):
                facts.add((fact_key, value))
    for host_key in response.host_keys:
        facts.add((f"hostkey_{host_key.key_type}", host_key.fingerprint))
    return tuple(sorted(facts))


def observations(
    responses: Sequence[SshResponse],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate SSH responses with neighbour-table entries and recent sightings.
    Responses from addresses with no known MAC are dropped."""
    ip_to_mac: dict[IPAddress, str] = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            ip_to_mac[neighbour.address] = neighbour.mac

    result: list[Observation] = []
    unmapped = 0
    for response in responses:
        mac = ip_to_mac.get(response.address)
        if mac is None:
            unmapped += 1
            continue
        facts = response_facts(response)
        if not facts:
            continue
        result.append(
            Observation(
                mac=mac,
                source=SOURCE,
                seen=seen,
                address=response.address,
                facts=facts,
            )
        )
    if unmapped:
        logger.info("ssh: %d of %d replies have no known MAC", unmapped, len(responses))
    return result


def _parse_ip(value: object) -> IPAddress | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _b64(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error, ValueError:
        return None


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("ssh: invalid JSON output")
        return []
    if not isinstance(payload, dict):
        logger.warning("ssh: output is not a JSON object")
        return []
    raw_replies = payload.get("replies", [])
    raw_keyscan = payload.get("keyscan", "")
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_replies, list) or not isinstance(raw_keyscan, str) or not isinstance(raw_neighbours, list):
        logger.warning("ssh: malformed output")
        return []

    host_keys_by_ip = parse_keyscan(raw_keyscan)
    responses: list[SshResponse] = []
    for entry in raw_replies:
        if not isinstance(entry, dict):
            continue
        address = _parse_ip(entry.get("address"))
        raw_banner = _b64(entry.get("banner"))
        raw_kexinit = _b64(entry.get("kexinit")) if entry.get("kexinit") is not None else None
        if address is None or raw_banner is None:
            logger.warning("ssh: skipping malformed reply %r", entry)
            continue
        banner = parse_banner(raw_banner)
        if banner is None:
            continue
        kexinit = parse_kexinit(raw_kexinit) if raw_kexinit is not None else None
        host_keys = tuple(host_keys_by_ip.get(address, ()))
        responses.append(SshResponse(address=address, banner=banner, kexinit=kexinit, host_keys=host_keys))

    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    return observations(responses, neighbours, seen, known)


def _recv_chunk(sock: socket.socket, limit: int, deadline: float) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out")
    sock.settimeout(remaining)
    return sock.recv(limit)


def _read_banner(sock: socket.socket, deadline: float) -> tuple[bytes, bytes, int]:
    """Read until the ``SSH-`` identification line ends with LF.

    Returns ``(banner_bytes, leftover_bytes, total_bytes_read)``.
    """
    buf = bytearray()
    while len(buf) < MAX_BANNER_BYTES:
        chunk = _recv_chunk(sock, min(4096, MAX_BANNER_BYTES - len(buf)), deadline)
        if not chunk:
            break
        buf.extend(chunk)
        lines = buf.split(b"\n")
        complete_count = len(lines) - 1
        offset = 0
        for index in range(min(complete_count, MAX_PRE_BANNER_LINES)):
            line = lines[index]
            offset += len(line) + 1
            if line.startswith(b"SSH-"):
                return bytes(buf[:offset]), bytes(buf[offset:]), len(buf)
        if complete_count >= MAX_PRE_BANNER_LINES:
            raise ProtocolError("too many pre-banner lines")
    return bytes(buf), b"", len(buf)


def _read_kexinit(sock: socket.socket, leftover: bytes, bytes_read: int, deadline: float) -> bytes | None:
    """Read cleartext binary packets until ``SSH_MSG_KEXINIT`` (type 20)."""
    buf = bytearray(leftover)
    skipped = 0
    while skipped <= MAX_SKIPPED_PACKETS:
        while len(buf) < 4:
            if bytes_read >= MAX_HOST_BYTES:
                raise ProtocolError("exceeded byte cap")
            chunk = _recv_chunk(sock, min(4096, MAX_HOST_BYTES - bytes_read), deadline)
            if not chunk:
                return None
            bytes_read += len(chunk)
            buf.extend(chunk)
        (packet_length,) = struct.unpack(">I", buf[:4])
        if packet_length < 6 or packet_length > MAX_PACKET_BYTES:
            raise ProtocolError(f"packet length {packet_length}")
        needed = 4 + packet_length
        while len(buf) < needed:
            if bytes_read >= MAX_HOST_BYTES:
                raise ProtocolError("exceeded byte cap")
            chunk = _recv_chunk(sock, min(needed - len(buf), MAX_HOST_BYTES - bytes_read), deadline)
            if not chunk:
                return None
            bytes_read += len(chunk)
            buf.extend(chunk)
        extracted = extract_packet_payload(bytes(buf))
        if extracted is None:
            raise ProtocolError("invalid packet framing")
        payload, rest = extracted
        buf = bytearray(rest)
        if not payload:
            raise ProtocolError("empty payload")
        msg_type = payload[0]
        if msg_type == SSH_MSG_KEXINIT:
            return payload
        if msg_type in (SSH_MSG_IGNORE, SSH_MSG_DEBUG):
            skipped += 1
            continue
        return None
    return None


def _connect(
    address: IPAddress,
    timeout: float,
    *,
    source_v4: ipaddress.IPv4Address | None = None,
    ifindex: int = 0,
) -> socket.socket:
    if isinstance(address, ipaddress.IPv4Address):
        bind = (str(source_v4), 0) if source_v4 is not None else None
        return socket.create_connection((str(address), SSH_PORT), timeout=timeout, source_address=bind)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        scope = ifindex if address.is_link_local else 0
        sock.connect((str(address), SSH_PORT, 0, scope))
    except OSError:
        sock.close()
        raise
    return sock


def probe(
    address: IPAddress,
    deadline: float,
    *,
    source_v4: ipaddress.IPv4Address | None = None,
    ifindex: int = 0,
) -> tuple[bytes, bytes | None] | None:
    """Connect to TCP port 22 on ``address``, read the SSH banner, and for
    SSH-2.0 peers read ``SSH_MSG_KEXINIT``. Closes immediately after."""
    host_deadline = min(deadline, time.monotonic() + HOST_TIMEOUT)
    remaining = host_deadline - time.monotonic()
    if remaining <= 0:
        return None
    try:
        with _connect(address, remaining, source_v4=source_v4, ifindex=ifindex) as sock:
            banner_bytes, leftover, bytes_read = _read_banner(sock, host_deadline)
            banner = parse_banner(banner_bytes)
            if banner is None:
                return None
            if not is_ssh2_banner(banner):
                return banner_bytes, None
            kexinit_payload: bytes | None = None
            try:
                send_remaining = host_deadline - time.monotonic()
                if send_remaining > 0:
                    sock.settimeout(send_remaining)
                    sock.sendall(CLIENT_BANNER)
                    kexinit_payload = _read_kexinit(sock, leftover, bytes_read, host_deadline)
            except (OSError, ProtocolError) as error:
                logger.debug("ssh: KEXINIT %s: %s", address, error)
            return banner_bytes, kexinit_payload
    except (OSError, ProtocolError) as error:
        logger.debug("ssh: %s: %s", address, error)
        return None


def _filter_targets(interface: lan.Link, targets: Sequence[IPAddress]) -> list[IPAddress]:
    """Deduplicated IPv4 and IPv6 targets reachable on ``interface``, without
    its own addresses, network/broadcast or non-unicast addresses, capped at
    ``MAX_TARGETS``."""
    v4 = [addr for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)]
    v6 = [addr for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv6Address)]
    own: set[IPAddress] = {addr.ip for addr in interface.addresses}
    v4_nets = [addr.network for addr in v4]
    v6_nets = [addr.network for addr in v6]
    has_v6 = bool(v6_nets)

    result: list[IPAddress] = []
    for target in dict.fromkeys(targets):
        if target in own:
            continue
        if isinstance(target, ipaddress.IPv4Address):
            if not any(target in net and target not in (net.network_address, net.broadcast_address) for net in v4_nets):
                continue
        else:
            if not has_v6 or target.is_multicast or target.is_loopback or target.is_unspecified:
                continue
            if not target.is_link_local and not any(target in net for net in v6_nets):
                continue
        if len(result) >= MAX_TARGETS:
            logger.warning("ssh: over %d targets; probing the first %d", MAX_TARGETS, MAX_TARGETS)
            break
        result.append(target)
    return result


def query(
    interface: lan.Link,
    targets: Sequence[IPAddress],
    *,
    timeout: float = _PROBE_WINDOW,
) -> list[tuple[IPAddress, bytes, bytes | None]]:
    """Probe ``targets`` on ``interface`` concurrently, all within ``timeout`` seconds."""
    filtered = _filter_targets(interface, targets)
    if not filtered:
        return []
    source_v4 = next((addr.ip for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)), None)
    ifindex = 0
    if any(isinstance(t, ipaddress.IPv6Address) and t.is_link_local for t in filtered):
        try:
            ifindex = socket.if_nametoindex(interface.name)
        except OSError as error:
            logger.warning("ssh: cannot resolve interface index for %s: %s", interface.name, error)
            filtered = [t for t in filtered if not (isinstance(t, ipaddress.IPv6Address) and t.is_link_local)]
            if not filtered:
                return []

    deadline = time.monotonic() + timeout
    results: list[tuple[IPAddress, bytes, bytes | None]] = []
    # Every probe ends by ``deadline``, so the pool's shutdown can't outlast it.
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="ssh") as pool:
        futures = {
            pool.submit(probe, target, deadline, source_v4=source_v4, ifindex=ifindex): target for target in filtered
        }
        for future, target in futures.items():
            reply = future.result()
            if reply is not None:
                results.append((target, *reply))
    return results


def _truncate_lines(text: str, max_bytes: int) -> str:
    encoded = text.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return text
    cut = encoded[:max_bytes].rfind(b"\n")
    if cut == -1:
        return ""
    return encoded[: cut + 1].decode("utf-8", errors="ignore")


def keyscan(
    interface: lan.Link,
    targets: Sequence[IPAddress],
    key_type: str,
    *,
    timeout: float = _KEYSCAN_WINDOW,
) -> str:
    """Run ``ssh-keyscan -t key_type`` for ``targets`` (confirmed SSH-2.0
    hosts) within ``timeout``."""
    if not targets or timeout <= 1.0:
        return ""
    lines = [
        f"{addr}%{interface.name}" if isinstance(addr, ipaddress.IPv6Address) and addr.is_link_local else str(addr)
        for addr in targets
    ]
    per_host = max(1, min(int(HOST_TIMEOUT), int(timeout)))
    output = run_tool(
        ["ssh-keyscan", "-T", str(per_host), "-t", key_type, "-f", "-"],
        timeout=timeout,
        ok_returncodes=(0, 1),
        input="\n".join(lines) + "\n",
    )
    if len(output.encode("utf-8", errors="ignore")) > MAX_KEYSCAN_OUTPUT_BYTES:
        logger.warning("ssh: truncating ssh-keyscan output to %d bytes", MAX_KEYSCAN_OUTPUT_BYTES)
        output = _truncate_lines(output, MAX_KEYSCAN_OUTPUT_BYTES)
    return output


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def run(
    interface: lan.Link,
    targets: Sequence[IPAddress],
    *,
    timeout: float = 60.0,
) -> str:
    """Probe ``targets`` for SSH banners and KEXINIT, run ``ssh-keyscan`` on
    confirmed SSH-2.0 hosts, read the neighbour table, and return all as JSON."""
    deadline = time.monotonic() + timeout
    probe_budget = min(_PROBE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    replies = query(interface, targets, timeout=probe_budget) if probe_budget > 0 else []

    targets_by_type: dict[str, list[IPAddress]] = {}
    for address, raw_banner, raw_kex in replies:
        banner = parse_banner(raw_banner)
        if banner is not None and is_ssh2_banner(banner):
            kex = parse_kexinit(raw_kex) if raw_kex is not None else None
            targets_by_type.setdefault(preferred_key_type(kex), []).append(address)

    keyscan_outputs: list[str] = []
    keyscan_deadline = time.monotonic() + min(_KEYSCAN_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    for key_type in _KEYSCAN_TYPES:
        type_targets = targets_by_type.get(key_type)
        keyscan_budget = _remaining(keyscan_deadline)
        if not type_targets or keyscan_budget <= 1.0:
            continue
        try:
            keyscan_outputs.append(keyscan(interface, type_targets, key_type, timeout=keyscan_budget))
        except ToolError as error:
            if "not found" in str(error):
                raise
            logger.warning("ssh: ssh-keyscan -t %s: %s", key_type, error)
    keyscan_output = "".join(keyscan_outputs)

    neigh_raw = neigh.run(interface.name, timeout=max(1.0, _remaining(deadline)))
    payload = {
        "replies": [
            {
                "address": str(address),
                "banner": base64.b64encode(raw_banner).decode("ascii"),
                "kexinit": base64.b64encode(raw_kex).decode("ascii") if raw_kex is not None else None,
            }
            for address, raw_banner, raw_kex in replies
        ],
        "keyscan": keyscan_output,
        "neighbours": json.loads(neigh_raw) if neigh_raw.strip() else [],
    }
    return json.dumps(payload, indent=2) + "\n"
