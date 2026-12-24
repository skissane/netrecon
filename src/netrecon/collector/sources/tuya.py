"""Source: Tuya smart-home devices (active TCP 6668 probe and passive UDP broadcasts).

Identifies Tuya devices on the LAN without a device's local key and without
changing device state, using two complementary mechanisms:

- **Active probe (TCP 6668):** connects to recently seen non-self IPv4
  addresses, sends a fixed ``55AA``-framed ``DP_QUERY`` (command ``0x0a``,
  sequence 0) with a 32-byte zero dummy payload and an unkeyed CRC32, and reads
  one reply frame. A Tuya device on protocol 3.1–3.4 answers with a ``55AA``
  frame echoing ``0x0a`` with a non-zero return code; a protocol 3.5 device
  answers with ``6699`` framing (or not at all).
- **Passive broadcasts (UDP 6666, 6667, 7000):** parsed from frames captured by
  the passive LAN sniffer (``packets.py``). Port 6666 carries plaintext JSON in
  a ``55AA`` frame (v3.1); port 6667 carries AES-128-ECB encrypted JSON in a
  ``55AA`` frame (v3.3/3.4) or AES-128-GCM encrypted JSON in a ``6699`` frame
  (v3.5); port 7000 carries the Tuya app's ``6699`` discovery requests, which
  are ignored. Encrypted broadcasts use the fixed key
  ``md5(b"yGAdlopoPVldABfn")``. The framing, not the port, decides how a
  datagram is decoded.

Protocol framing and decryption are pure functions with no socket or database
I/O, tested directly against synthetic bytes and fixtures.
"""

import base64
import dataclasses
import hashlib
import ipaddress
import json
import logging
import socket
import struct
import time
import zlib
from collections.abc import Mapping, Sequence
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netrecon.collector import correlate, lan, probing
from netrecon.collector.ingest import Observation
from netrecon.collector.probing import ProtocolError
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "tuya"

PROBE_PORT = 6668
BROADCAST_PORT_V31 = 6666
BROADCAST_PORT_V33 = 6667
BROADCAST_PORT_V35 = 7000
BROADCAST_PORTS = frozenset({BROADCAST_PORT_V31, BROADCAST_PORT_V33, BROADCAST_PORT_V35})

PREFIX_55AA = 0x000055AA
SUFFIX_55AA = 0x0000AA55
PREFIX_6699 = 0x00006699
SUFFIX_6699 = 0x00009966

CMD_DP_QUERY = 0x0A

# Well-known fixed key used by Tuya devices for LAN discovery broadcasts.
BROADCAST_KEY = hashlib.md5(b"yGAdlopoPVldABfn", usedforsecurity=False).digest()

_HEADER_55AA_LEN = 16
_HEADER_6699_LEN = 18
_MIN_55AA_LENGTH_FIELD = 8  # 4-byte CRC32 + 4-byte suffix
_HMAC_55AA_TRAILER_LEN = 36  # 32-byte HMAC-SHA256 + 4-byte suffix
_GCM_IV_LEN = 12
_GCM_TAG_LEN = 16
_MIN_6699_LENGTH_FIELD = _GCM_IV_LEN + _GCM_TAG_LEN

# Operational bounds.
MAX_FRAME_BYTES = 4096
MAX_TARGETS = 256
MAX_WORKERS = 32
HOST_TIMEOUT = 3.0
_PROBE_WINDOW = 20.0
_NEIGH_RESERVE = 5.0
_MAX_VALUE_CHARS = 128


@dataclasses.dataclass(frozen=True)
class Frame55AA:
    """A parsed Tuya ``55AA`` frame."""

    seqno: int
    cmd: int
    retcode: int | None
    payload: bytes
    body: bytes
    crc_valid: bool
    hmac_trailer: bool = False


@dataclasses.dataclass(frozen=True)
class Frame6699:
    """A parsed Tuya ``6699`` (protocol 3.5) frame."""

    reserved: int
    seqno: int
    cmd: int
    aad: bytes
    iv: bytes
    ciphertext: bytes
    tag: bytes


@dataclasses.dataclass(frozen=True)
class TuyaBroadcast:
    """Fields extracted from a Tuya UDP discovery broadcast."""

    framing: str
    device_id: str | None = None
    product_key: str | None = None
    protocol_version: str | None = None
    ip: str | None = None
    ability: int | None = None


@dataclasses.dataclass(frozen=True)
class TuyaProbeReply:
    """A validated Tuya TCP 6668 probe reply."""

    address: ipaddress.IPv4Address
    framing: str
    protocol_version: str | None = None


def pack_55aa(cmd: int, payload: bytes, *, seqno: int = 0) -> bytes:
    """Pack a ``55AA`` frame with a ``>4I`` header, payload, CRC32 and ``0x0000AA55`` suffix."""
    header = struct.pack(">4I", PREFIX_55AA, seqno, cmd, len(payload) + _MIN_55AA_LENGTH_FIELD)
    crc = zlib.crc32(header + payload) & 0xFFFFFFFF
    return header + payload + struct.pack(">2I", crc, SUFFIX_55AA)


def _parse_55aa(data: bytes) -> Frame55AA | None:
    if len(data) < _HEADER_55AA_LEN + _MIN_55AA_LENGTH_FIELD:
        return None
    prefix, seqno, cmd, length = struct.unpack_from(">4I", data, 0)
    if prefix != PREFIX_55AA or length < _MIN_55AA_LENGTH_FIELD:
        return None
    total = _HEADER_55AA_LEN + length
    if total > len(data) or total > MAX_FRAME_BYTES:
        return None
    (suffix,) = struct.unpack_from(">I", data, total - 4)
    if suffix != SUFFIX_55AA:
        return None

    (crc_wire,) = struct.unpack_from(">I", data, total - 8)
    crc_calc = zlib.crc32(data[: total - 8]) & 0xFFFFFFFF
    crc_valid = crc_wire == crc_calc

    hmac_trailer = False
    if crc_valid:
        body = data[_HEADER_55AA_LEN : total - 8]
    elif length >= _HMAC_55AA_TRAILER_LEN:
        hmac_trailer = True
        body = data[_HEADER_55AA_LEN : total - _HMAC_55AA_TRAILER_LEN]
    else:
        body = data[_HEADER_55AA_LEN : total - 8]

    if len(body) >= 4:
        (retcode,) = struct.unpack_from(">I", body, 0)
        payload = body[4:]
    else:
        retcode = None
        payload = body
    return Frame55AA(
        seqno=seqno,
        cmd=cmd,
        retcode=retcode,
        payload=payload,
        body=body,
        crc_valid=crc_valid,
        hmac_trailer=hmac_trailer,
    )


def _parse_6699(data: bytes) -> Frame6699 | None:
    if len(data) < _HEADER_6699_LEN + _MIN_6699_LENGTH_FIELD + 4:
        return None
    prefix, reserved, seqno, cmd, length = struct.unpack_from(">IHIII", data, 0)
    if prefix != PREFIX_6699 or length < _MIN_6699_LENGTH_FIELD:
        return None
    total = _HEADER_6699_LEN + length + 4
    if total > len(data) or total > MAX_FRAME_BYTES:
        return None
    (suffix,) = struct.unpack_from(">I", data, total - 4)
    if suffix != SUFFIX_6699:
        return None

    aad = data[4:_HEADER_6699_LEN]
    iv_end = _HEADER_6699_LEN + _GCM_IV_LEN
    tag_start = _HEADER_6699_LEN + length - _GCM_TAG_LEN
    iv = data[_HEADER_6699_LEN:iv_end]
    ciphertext = data[iv_end:tag_start]
    tag = data[tag_start : _HEADER_6699_LEN + length]
    return Frame6699(
        reserved=reserved,
        seqno=seqno,
        cmd=cmd,
        aad=aad,
        iv=iv,
        ciphertext=ciphertext,
        tag=tag,
    )


def parse_frame(data: bytes) -> Frame55AA | Frame6699 | None:
    """Parse one ``55AA`` or ``6699`` Tuya frame, returning ``None`` on any
    framing error or oversized input."""
    if len(data) < 4 or len(data) > MAX_FRAME_BYTES:
        return None
    (prefix,) = struct.unpack_from(">I", data, 0)
    if prefix == PREFIX_55AA:
        return _parse_55aa(data)
    if prefix == PREFIX_6699:
        return _parse_6699(data)
    return None


def _clean_text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > _MAX_VALUE_CHARS:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    return text


def _decrypt_ecb(ciphertext: bytes) -> bytes | None:
    if not ciphertext or len(ciphertext) % 16 != 0:
        return None
    try:
        decryptor = Cipher(algorithms.AES(BROADCAST_KEY), modes.ECB()).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError:
        return None


def _decrypt_gcm(frame: Frame6699) -> bytes | None:
    try:
        return AESGCM(BROADCAST_KEY).decrypt(frame.iv, frame.ciphertext + frame.tag, frame.aad)
    except InvalidTag, ValueError:
        return None


def _decode_json_object(raw: bytes) -> dict[str, object] | None:
    try:
        text = raw.decode("utf-8")
        obj = json.loads(text)
    except UnicodeDecodeError, json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def _broadcast_json(frame: Frame55AA | Frame6699) -> dict[str, object] | None:
    """The JSON object in a broadcast frame, decrypted if need be."""
    if isinstance(frame, Frame6699):
        plaintext = _decrypt_gcm(frame)
        if plaintext is None:
            return None
        # Some senders pad the plaintext with NULs.
        plaintext = plaintext.rstrip(b"\x00")
        return _decode_json_object(plaintext if plaintext.startswith(b"{") else plaintext[4:])
    if not frame.crc_valid:
        return None
    # The 4-byte return code is optional, and the JSON is plaintext (v3.1)
    # or AES-128-ECB (v3.3/3.4): try each reading.
    for raw in (frame.payload, frame.body):
        plaintext = raw if raw.startswith(b"{") else _decrypt_ecb(raw)
        obj = _decode_json_object(plaintext) if plaintext is not None else None
        if obj is not None:
            return obj
    return None


def parse_broadcast(port: int, data: bytes) -> TuyaBroadcast | None:
    """Parse and (where encrypted) decrypt a Tuya UDP broadcast on port 6666,
    6667 or 7000. Returns ``None`` on garbage, bad framing, bad padding/tag, or
    non-JSON payloads."""
    if port not in BROADCAST_PORTS:
        return None
    # Framing, not port, decides how to decode: protocol 3.5 devices send
    # ``6699`` frames on 6667, and either framing may appear on any of the ports.
    frame = parse_frame(data)
    obj = _broadcast_json(frame) if frame is not None else None
    if obj is None:
        return None

    device_id = _clean_text(obj.get("gwId"))
    product_key = _clean_text(obj.get("productKey"))
    protocol_version = _clean_text(obj.get("version"))
    ip = _clean_text(obj.get("ip"))

    # Real Tuya firmware misspells "ability" as "ablilty"; accept both spellings.
    raw_ability = obj.get("ablilty") if "ablilty" in obj else obj.get("ability")
    ability = raw_ability if isinstance(raw_ability, int) and not isinstance(raw_ability, bool) else None

    if device_id is None and product_key is None and protocol_version is None:
        return None

    return TuyaBroadcast(
        framing="6699" if isinstance(frame, Frame6699) else "55aa",
        device_id=device_id,
        product_key=product_key,
        protocol_version=protocol_version,
        ip=ip,
        ability=ability,
    )


def broadcast_facts(broadcast: TuyaBroadcast) -> tuple[tuple[str, str], ...]:
    """Sorted ``(key, value)`` facts extracted from a parsed Tuya broadcast."""
    facts: list[tuple[str, str]] = [
        ("discovery_method", "broadcast"),
        ("framing", broadcast.framing),
    ]
    if broadcast.device_id is not None:
        facts.append(("device_id", broadcast.device_id))
    if broadcast.product_key is not None:
        facts.append(("product_key", broadcast.product_key))
    if broadcast.protocol_version is not None:
        facts.append(("protocol_version", broadcast.protocol_version))
    return tuple(sorted(facts))


def parse_probe_reply(address: ipaddress.IPv4Address, data: bytes) -> TuyaProbeReply | None:
    """Validate one raw TCP 6668 reply frame to our ``DP_QUERY`` probe."""
    frame = parse_frame(data)
    if isinstance(frame, Frame55AA):
        if frame.cmd != CMD_DP_QUERY:
            return None
        if frame.crc_valid:
            if frame.retcode is None or frame.retcode == 0:
                return None
            return TuyaProbeReply(address=address, framing="55aa")
        if frame.hmac_trailer and frame.retcode is not None and frame.retcode != 0:
            if len(frame.payload) >= 16 and len(frame.payload) % 16 == 0:
                return TuyaProbeReply(address=address, framing="55aa")
        return None
    if isinstance(frame, Frame6699):
        return TuyaProbeReply(address=address, framing="6699", protocol_version="3.5")
    return None


def probe_facts(reply: TuyaProbeReply) -> tuple[tuple[str, str], ...]:
    """Sorted ``(key, value)`` facts extracted from a validated TCP 6668 probe reply."""
    facts: list[tuple[str, str]] = [
        ("discovery_method", "probe"),
        ("framing", reply.framing),
    ]
    if reply.protocol_version is not None:
        facts.append(("protocol_version", reply.protocol_version))
    return tuple(sorted(facts))


def observations(
    replies: Sequence[TuyaProbeReply],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate TCP probe replies with neighbour-table entries and recent sightings.
    Replies from addresses with no known MAC are dropped."""
    return correlate.observe_each(
        [(reply.address, probe_facts(reply)) for reply in replies],
        correlate.macs_by_address(neighbours, known),
        source=SOURCE,
        seen=seen,
    )


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    payload = probing.load_output(text, "tuya", {"replies": list, "neighbours": list})

    replies: list[TuyaProbeReply] = []
    for entry in payload["replies"]:
        if not isinstance(entry, dict):
            continue
        address = probing.parse_ipv4(entry.get("address"))
        raw_frame = probing.decode_base64(entry.get("frame"))
        if address is None or raw_frame is None:
            logger.warning("tuya: skipping malformed reply %r", entry)
            continue
        reply = parse_probe_reply(address, raw_frame)
        if reply is not None:
            replies.append(reply)

    neighbours = neigh.parse(json.dumps(payload["neighbours"]), seen)
    return observations(replies, neighbours, seen, known)


def _read_frame(sock: socket.socket, deadline: float) -> bytes:
    """Read one length-bounded ``55AA`` or ``6699`` frame from ``sock``."""
    prefix_bytes = probing.recv_exact(sock, 4, deadline)
    (prefix,) = struct.unpack(">I", prefix_bytes)
    if prefix == PREFIX_55AA:
        rest_header = probing.recv_exact(sock, _HEADER_55AA_LEN - 4, deadline)
        header = prefix_bytes + rest_header
        _prefix, _seqno, _cmd, length = struct.unpack(">4I", header)
        if length < _MIN_55AA_LENGTH_FIELD or _HEADER_55AA_LEN + length > MAX_FRAME_BYTES:
            raise ProtocolError(f"55AA frame length {length}")
        return header + probing.recv_exact(sock, length, deadline)
    if prefix == PREFIX_6699:
        rest_header = probing.recv_exact(sock, _HEADER_6699_LEN - 4, deadline)
        header = prefix_bytes + rest_header
        _prefix, _reserved, _seqno, _cmd, length = struct.unpack(">IHIII", header)
        if length < _MIN_6699_LENGTH_FIELD or _HEADER_6699_LEN + length + 4 > MAX_FRAME_BYTES:
            raise ProtocolError(f"6699 frame length {length}")
        return header + probing.recv_exact(sock, length + 4, deadline)
    raise ProtocolError(f"unexpected frame prefix 0x{prefix:08x}")


def probe(
    address: ipaddress.IPv4Address,
    deadline: float,
    source: ipaddress.IPv4Address | None = None,
) -> bytes | None:
    """Send a fixed ``55AA`` ``DP_QUERY`` with a 32-byte zero payload to TCP
    6668 on ``address`` and return the raw reply frame if it validates as Tuya."""
    host_deadline = min(deadline, time.monotonic() + HOST_TIMEOUT)
    remaining = host_deadline - time.monotonic()
    if remaining <= 0:
        return None
    bind = (str(source), 0) if source is not None else None
    request = pack_55aa(CMD_DP_QUERY, bytes(32), seqno=0)
    try:
        with socket.create_connection((str(address), PROBE_PORT), timeout=remaining, source_address=bind) as sock:
            probing.send(sock, request, host_deadline)
            raw_frame = _read_frame(sock, host_deadline)
    except (OSError, ProtocolError) as error:
        logger.debug("tuya: %s: %s", address, error)
        return None
    if parse_probe_reply(address, raw_frame) is None:
        return None
    return raw_frame


def query(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    timeout: float = _PROBE_WINDOW,
) -> list[tuple[ipaddress.IPv4Address, bytes]]:
    """Probe ``targets`` on ``interface`` concurrently, all within ``timeout`` seconds."""
    source = probing.ipv4_address(interface)
    if source is None:
        return []
    filtered = probing.ipv4_targets(interface, targets, limit=MAX_TARGETS, label="tuya")
    if not filtered:
        return []
    deadline = time.monotonic() + timeout
    return probing.probe_all(
        lambda target: probe(target, deadline, source), filtered, max_workers=MAX_WORKERS, name="tuya"
    )


def run(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    timeout: float = 30.0,
) -> str:
    """Probe ``targets`` within ``timeout``, read the neighbour table, and
    return both as JSON."""
    deadline = time.monotonic() + timeout
    budget = min(_PROBE_WINDOW, probing.remaining(deadline, _NEIGH_RESERVE))
    replies = query(interface, targets, timeout=budget) if budget > 0 else []

    neighbours = neigh.table(interface.name, timeout=max(1.0, probing.remaining(deadline)))
    payload = {
        "replies": [
            {
                "address": str(address),
                "frame": base64.b64encode(raw_frame).decode("ascii"),
            }
            for address, raw_frame in replies
        ],
        "neighbours": neighbours,
    }
    return json.dumps(payload, indent=2) + "\n"
