"""Source: SSH banner, KEXINIT algorithms and host key fingerprints (TCP 22).

Connects to TCP port 22 on recently seen non-self LAN addresses (IPv4 and IPv6),
reads the cleartext ``SSH-2.0-…`` identification banner and ``SSH_MSG_KEXINIT``
packet, then sends a key exchange init and reads the server's reply, which
carries its host key. Disconnects before ``SSH_MSG_NEWKEYS``: one connection
per address, never reaching authentication, so no failed-login log entries.
"""

import base64
import binascii
import concurrent.futures
import dataclasses
import hashlib
import ipaddress
import json
import logging
import os
import socket
import struct
import time
from collections.abc import Mapping, Sequence
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from netrecon.collector import lan
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "ssh"

SSH_PORT = 22
CLIENT_BANNER = b"SSH-2.0-netrecon\r\n"

# RFC 4253 message numbers encountered before authentication.
SSH_MSG_DISCONNECT = 1
SSH_MSG_IGNORE = 2
SSH_MSG_DEBUG = 4
SSH_MSG_KEXINIT = 20
# Key exchange messages (RFC 4253 §8, RFC 4419, RFC 5656, RFC 8731).
SSH_MSG_KEXDH_INIT = 30  # also SSH_MSG_KEX_ECDH_INIT
SSH_MSG_KEXDH_REPLY = 31  # also SSH_MSG_KEX_ECDH_REPLY and SSH_MSG_KEX_DH_GEX_GROUP
SSH_MSG_KEX_DH_GEX_INIT = 32
SSH_MSG_KEX_DH_GEX_REPLY = 33
SSH_MSG_KEX_DH_GEX_REQUEST = 34

# Key exchange methods we can run as far as the server's reply, most preferred
# first. The first one the server also offers is used.
KEX_ALGORITHMS = (
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
)
# Host key algorithms, most preferred first. The signature is never checked,
# so any type will do.
HOST_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-rsa",
    "ssh-dss",
)
_ECDH_CURVES: dict[str, ec.EllipticCurve] = {
    "ecdh-sha2-nistp256": ec.SECP256R1(),
    "ecdh-sha2-nistp384": ec.SECP384R1(),
    "ecdh-sha2-nistp521": ec.SECP521R1(),
}
# RFC 4419 group exchange: minimum, preferred and maximum modulus bits.
_GEX_BITS = (1024, 2048, 8192)

# Operational bounds.
MAX_TARGETS = 256
MAX_WORKERS = 32
HOST_TIMEOUT = 5.0
MAX_PRE_BANNER_LINES = 32
MAX_BANNER_LINE_BYTES = 255
MAX_BANNER_BYTES = 4096
MAX_PACKET_BYTES = 35000
MAX_HOST_BYTES = 64 * 1024
MAX_SKIPPED_PACKETS = 8
MAX_HOST_KEY_BYTES = 16 * 1024
_MAX_FACT_VALUE_CHARS = 2048
_PROBE_WINDOW = 50.0
_NEIGH_RESERVE = 5.0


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


def host_key(blob: bytes) -> HostKey | None:
    """The ``SHA256:…`` fingerprint of an RFC 4253 §6.6 public key blob."""
    if not blob or len(blob) > MAX_HOST_KEY_BYTES:
        return None
    try:
        raw_type, _offset = _read_string(blob, 0)
        key_type = normalize_key_type(raw_type.decode("ascii"))
    except ProtocolError, UnicodeDecodeError:
        return None
    if key_type is None:
        return None
    digest = hashlib.sha256(blob).digest()
    return HostKey(key_type=key_type, fingerprint="SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("="))


def _read_string(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise ProtocolError("truncated string")
    (length,) = struct.unpack(">I", data[offset : offset + 4])
    start = offset + 4
    if start + length > len(data):
        raise ProtocolError("truncated string")
    return data[start : start + length], start + length


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _name_list(names: Sequence[str]) -> bytes:
    return _string(",".join(names).encode("ascii"))


def _mpint(value: int) -> bytes:
    return _string(value.to_bytes(value.bit_length() // 8 + 1, "big") if value else b"")


def choose_algorithms(server: KexInit) -> tuple[str, str] | None:
    """The key exchange and host key algorithms to use with ``server``, or
    ``None`` if it offers none we can use."""
    offered_kex = server.kex_algorithms.split(",")
    offered_host_keys = server.server_host_key_algorithms.split(",")
    kex = next((name for name in KEX_ALGORITHMS if name in offered_kex), None)
    host_key_algorithm = next((name for name in HOST_KEY_ALGORITHMS if name in offered_host_keys), None)
    if kex is None or host_key_algorithm is None:
        return None
    return kex, host_key_algorithm


def build_kexinit(kex: str, host_key_algorithm: str, server: KexInit, cookie: bytes) -> bytes:
    """Our ``SSH_MSG_KEXINIT`` payload: the chosen methods, and the server's
    own cipher, MAC and compression lists so that negotiation can't fail."""
    return (
        bytes([SSH_MSG_KEXINIT])
        + cookie
        + _name_list([kex])
        + _name_list([host_key_algorithm])
        + _string(server.encryption_c2s.encode("ascii"))
        + _string(server.encryption_s2c.encode("ascii"))
        + _string(server.mac_c2s.encode("ascii"))
        + _string(server.mac_s2c.encode("ascii"))
        + _string(server.compression_c2s.encode("ascii"))
        + _string(server.compression_s2c.encode("ascii"))
        + _string(b"")
        + _string(b"")
        + b"\x00"
        + struct.pack(">I", 0)
    )


def frame_packet(payload: bytes) -> bytes:
    """Wrap ``payload`` in an unencrypted RFC 4253 §6 binary packet."""
    padding = 8 - (5 + len(payload)) % 8
    if padding < 4:
        padding += 8
    return struct.pack(">IB", 1 + len(payload) + padding, padding) + payload + bytes(padding)


def ecdh_public_key(kex: str) -> bytes:
    """A fresh ephemeral public key for ``kex``, a curve25519 or ECDH method."""
    if kex.startswith("curve25519-"):
        return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    key = ec.generate_private_key(_ECDH_CURVES[kex])
    return key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def dh_public_value() -> int:
    """A Diffie-Hellman public value ``e`` for any of the offered groups.

    The shared secret is never derived, so ``e`` needn't be ``g^x mod p``; it
    only has to pass the server's checks: ``1 < e < p - 1`` (every group's
    ``p`` is at least 1024 bits) and enough bits set.
    """
    return int.from_bytes(os.urandom(32), "big") | (1 << 255) | 1


def reply_host_key(payload: bytes, expected_type: int) -> bytes | None:
    """The host key blob ``K_S`` from a key exchange reply payload."""
    if not payload or payload[0] != expected_type:
        return None
    try:
        blob, _offset = _read_string(payload, 1)
    except ProtocolError:
        return None
    return blob if 0 < len(blob) <= MAX_HOST_KEY_BYTES else None


def parse_gex_group(payload: bytes) -> int | None:
    """The modulus ``p`` from ``SSH_MSG_KEX_DH_GEX_GROUP``, if within bounds."""
    if not payload or payload[0] != SSH_MSG_KEXDH_REPLY:
        return None
    try:
        raw_p, _offset = _read_string(payload, 1)
    except ProtocolError:
        return None
    modulus = int.from_bytes(raw_p, "big")
    if not _GEX_BITS[0] <= modulus.bit_length() <= _GEX_BITS[2]:
        return None
    return modulus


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


def host_observation(response: SshResponse, host_mac: str, seen: datetime) -> Observation | None:
    """One SSH observation attributed directly to the host's primary MAC, with
    no address sighting (the probe used the bridge gateway, not a LAN IP)."""
    facts = response_facts(response)
    if not facts:
        return None
    return Observation(
        mac=host_mac,
        source=SOURCE,
        seen=seen,
        address=None,
        facts=facts,
    )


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


def _parse_reply_entry(entry: object) -> SshResponse | None:
    if not isinstance(entry, dict):
        logger.warning("ssh: skipping malformed reply %r", entry)
        return None
    address = _parse_ip(entry.get("address"))
    raw_banner = _b64(entry.get("banner"))
    raw_kexinit = _b64(entry.get("kexinit")) if entry.get("kexinit") is not None else None
    raw_host_key = _b64(entry.get("hostkey")) if entry.get("hostkey") is not None else None
    if address is None or raw_banner is None:
        logger.warning("ssh: skipping malformed reply %r", entry)
        return None
    banner = parse_banner(raw_banner)
    if banner is None:
        return None
    kexinit = parse_kexinit(raw_kexinit) if raw_kexinit is not None else None
    key = host_key(raw_host_key) if raw_host_key is not None else None
    host_keys = (key,) if key is not None else ()
    return SshResponse(address=address, banner=banner, kexinit=kexinit, host_keys=host_keys)


def parse(
    text: str,
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
    *,
    host_mac: str | None = None,
) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table; ``host_mac`` receives any
    ``"host"`` probe reply without recording an address sighting."""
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
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_replies, list) or not isinstance(raw_neighbours, list):
        logger.warning("ssh: malformed output")
        return []

    responses: list[SshResponse] = []
    for entry in raw_replies:
        if not isinstance(entry, dict):
            continue
        parsed = _parse_reply_entry(entry)
        if parsed is not None:
            responses.append(parsed)

    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    result = observations(responses, neighbours, seen, known)
    raw_host = payload.get("host")
    if raw_host is not None and host_mac is not None:
        host_response = _parse_reply_entry(raw_host)
        if host_response is not None:
            obs = host_observation(host_response, host_mac, seen)
            if obs is not None:
                result.append(obs)
    return result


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


class _PacketReader:
    """Reads unencrypted binary packets from ``sock``, within ``deadline``
    and the per-host byte cap."""

    def __init__(self, sock: socket.socket, leftover: bytes, bytes_read: int, deadline: float) -> None:
        self._sock = sock
        self._buf = bytearray(leftover)
        self._bytes_read = bytes_read
        self._deadline = deadline
        self._skipped = 0

    def _fill(self, size: int) -> None:
        while len(self._buf) < size:
            if self._bytes_read >= MAX_HOST_BYTES:
                raise ProtocolError("exceeded byte cap")
            chunk = _recv_chunk(
                self._sock, min(4096, size - len(self._buf), MAX_HOST_BYTES - self._bytes_read), self._deadline
            )
            if not chunk:
                raise ProtocolError("connection closed")
            self._bytes_read += len(chunk)
            self._buf.extend(chunk)

    def packet(self) -> bytes:
        """The next payload, skipping ``SSH_MSG_IGNORE`` and ``SSH_MSG_DEBUG``."""
        while True:
            self._fill(4)
            (packet_length,) = struct.unpack(">I", self._buf[:4])
            if packet_length < 6 or packet_length > MAX_PACKET_BYTES:
                raise ProtocolError(f"packet length {packet_length}")
            self._fill(4 + packet_length)
            extracted = extract_packet_payload(bytes(self._buf))
            if extracted is None:
                raise ProtocolError("invalid packet framing")
            payload, rest = extracted
            self._buf = bytearray(rest)
            if not payload:
                raise ProtocolError("empty payload")
            if payload[0] == SSH_MSG_DISCONNECT:
                raise ProtocolError("disconnected")
            if payload[0] not in (SSH_MSG_IGNORE, SSH_MSG_DEBUG):
                return payload
            self._skipped += 1
            if self._skipped > MAX_SKIPPED_PACKETS:
                raise ProtocolError("too many skipped packets")


def _send(sock: socket.socket, data: bytes, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out")
    sock.settimeout(remaining)
    sock.sendall(data)


def _exchange(sock: socket.socket, reader: _PacketReader, server: KexInit, deadline: float) -> bytes | None:
    """Run the key exchange up to the server's reply and return its host key
    blob. Stops before ``SSH_MSG_NEWKEYS``, so no keys are ever derived."""
    chosen = choose_algorithms(server)
    if chosen is None:
        return None
    kex, host_key_algorithm = chosen
    _send(sock, frame_packet(build_kexinit(kex, host_key_algorithm, server, os.urandom(16))), deadline)
    if kex.startswith("diffie-hellman-group-exchange-"):
        request = bytes([SSH_MSG_KEX_DH_GEX_REQUEST]) + struct.pack(">III", *_GEX_BITS)
        _send(sock, frame_packet(request), deadline)
        if parse_gex_group(reader.packet()) is None:
            raise ProtocolError("invalid group")
        _send(sock, frame_packet(bytes([SSH_MSG_KEX_DH_GEX_INIT]) + _mpint(dh_public_value())), deadline)
        return reply_host_key(reader.packet(), SSH_MSG_KEX_DH_GEX_REPLY)
    if kex.startswith("diffie-hellman-"):
        init = bytes([SSH_MSG_KEXDH_INIT]) + _mpint(dh_public_value())
    else:
        init = bytes([SSH_MSG_KEXDH_INIT]) + _string(ecdh_public_key(kex))
    _send(sock, frame_packet(init), deadline)
    return reply_host_key(reader.packet(), SSH_MSG_KEXDH_REPLY)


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


@dataclasses.dataclass(frozen=True)
class RawReply:
    """What one host sent: banner bytes, ``SSH_MSG_KEXINIT`` payload and host key blob."""

    banner: bytes
    kexinit: bytes | None = None
    host_key: bytes | None = None


def probe(
    address: IPAddress,
    deadline: float,
    *,
    source_v4: ipaddress.IPv4Address | None = None,
    ifindex: int = 0,
) -> RawReply | None:
    """Connect to TCP port 22 on ``address``, read the SSH banner, and for
    SSH-2.0 peers read ``SSH_MSG_KEXINIT`` and the host key. Closes immediately after."""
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
                return RawReply(banner_bytes)
            kexinit_payload: bytes | None = None
            host_key_blob: bytes | None = None
            try:
                _send(sock, CLIENT_BANNER, host_deadline)
                reader = _PacketReader(sock, leftover, bytes_read, host_deadline)
                payload = reader.packet()
                if payload[0] != SSH_MSG_KEXINIT:
                    return RawReply(banner_bytes)
                kexinit_payload = payload
                server = parse_kexinit(payload)
                if server is not None:
                    host_key_blob = _exchange(sock, reader, server, host_deadline)
            except (OSError, ProtocolError) as error:
                logger.debug("ssh: %s: key exchange: %s", address, error)
            return RawReply(banner_bytes, kexinit_payload, host_key_blob)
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
) -> list[tuple[IPAddress, RawReply]]:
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
    results: list[tuple[IPAddress, RawReply]] = []
    # Every probe ends by ``deadline``, so the pool's shutdown can't outlast it.
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="ssh") as pool:
        futures = {
            pool.submit(probe, target, deadline, source_v4=source_v4, ifindex=ifindex): target for target in filtered
        }
        for future, target in futures.items():
            reply = future.result()
            if reply is not None:
                results.append((target, reply))
    return results


def query_host(address: ipaddress.IPv4Address, *, timeout: float = HOST_TIMEOUT) -> RawReply | None:
    """Probe the host's own SSH daemon over the Docker bridge gateway, with
    no source address bind."""
    if timeout <= 0:
        return None
    return probe(address, time.monotonic() + timeout, source_v4=None)


def _b64_or_none(data: bytes | None) -> str | None:
    return base64.b64encode(data).decode("ascii") if data is not None else None


def _encode_reply(address: IPAddress, reply: RawReply) -> dict[str, str | None]:
    return {
        "address": str(address),
        "banner": _b64_or_none(reply.banner),
        "kexinit": _b64_or_none(reply.kexinit),
        "hostkey": _b64_or_none(reply.host_key),
    }


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def run(
    interface: lan.Link,
    targets: Sequence[IPAddress],
    *,
    host: ipaddress.IPv4Address | None = None,
    timeout: float = 60.0,
) -> str:
    """Probe ``targets`` for SSH banners, KEXINIT and host keys, optionally
    also probing the host via ``host`` (its Docker bridge gateway), read the
    neighbour table, and return all as JSON."""
    deadline = time.monotonic() + timeout
    probe_budget = min(_PROBE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    host_reply: RawReply | None = None
    if host is not None and probe_budget > 0:
        host_reply = query_host(host, timeout=min(HOST_TIMEOUT, probe_budget))
    lan_budget = min(_PROBE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    replies = query(interface, targets, timeout=lan_budget) if lan_budget > 0 else []
    neigh_raw = neigh.run(interface.name, timeout=max(1.0, _remaining(deadline)))
    payload: dict[str, object] = {
        "replies": [_encode_reply(address, reply) for address, reply in replies],
        "host": _encode_reply(host, host_reply) if host is not None and host_reply is not None else None,
        "neighbours": json.loads(neigh_raw) if neigh_raw.strip() else [],
    }
    return json.dumps(payload, indent=2) + "\n"
