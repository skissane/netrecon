import base64
import ipaddress
import json
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netrecon.collector import lan
from netrecon.collector.sources import neigh, tuya
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR = ipaddress.IPv4Address("192.0.2.50")


def build_55aa_reply(*, cmd: int = tuya.CMD_DP_QUERY, retcode: int = 1, payload: bytes = b"\x11" * 16) -> bytes:
    return tuya.pack_55aa(cmd, struct.pack(">I", retcode) + payload, seqno=0)


def build_55aa_hmac_reply(*, cmd: int = tuya.CMD_DP_QUERY, retcode: int = 1, payload: bytes = b"\x11" * 16) -> bytes:
    body = struct.pack(">I", retcode) + payload
    hmac_bytes = b"\xab" * 32
    length = len(body) + len(hmac_bytes) + 4
    header = struct.pack(">4I", tuya.PREFIX_55AA, 0, cmd, length)
    return header + body + hmac_bytes + struct.pack(">I", tuya.SUFFIX_55AA)


def build_6699_frame(
    plaintext: bytes,
    *,
    cmd: int = tuya.CMD_DP_QUERY,
    seqno: int = 0,
    iv: bytes = bytes(range(12)),
    key: bytes = tuya.BROADCAST_KEY,
) -> bytes:
    length = len(iv) + len(plaintext) + 16
    header = struct.pack(">IHIII", tuya.PREFIX_6699, 0, seqno, cmd, length)
    aad = header[4:18]
    ct_and_tag = AESGCM(key).encrypt(iv, plaintext, aad)
    return header + iv + ct_and_tag + struct.pack(">I", tuya.SUFFIX_6699)


def build_6667_broadcast(obj: dict[str, object], *, retcode: bool = True) -> bytes:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(raw) + padder.finalize()
    encryptor = Cipher(algorithms.AES(tuya.BROADCAST_KEY), modes.ECB()).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    prefix = struct.pack(">I", 0) if retcode else b""
    return tuya.pack_55aa(0x13, prefix + ciphertext, seqno=0)


def test_pack_and_parse_55aa_roundtrip() -> None:
    raw = build_55aa_reply(cmd=tuya.CMD_DP_QUERY, retcode=1, payload=b"\xaa" * 16)
    frame = tuya.parse_frame(raw)
    assert isinstance(frame, tuya.Frame55AA)
    assert frame.seqno == 0
    assert frame.cmd == tuya.CMD_DP_QUERY
    assert frame.retcode == 1
    assert frame.payload == b"\xaa" * 16
    assert frame.crc_valid is True
    assert frame.hmac_trailer is False


def test_parse_55aa_bad_crc_and_hmac_trailer() -> None:
    # Bad CRC on a short frame -> crc_valid=False, hmac_trailer=False.
    raw = bytearray(tuya.pack_55aa(tuya.CMD_DP_QUERY, b"\x00\x00\x00\x01abcd"))
    raw[-5] ^= 0xFF
    frame = tuya.parse_frame(bytes(raw))
    assert isinstance(frame, tuya.Frame55AA)
    assert frame.crc_valid is False
    assert frame.hmac_trailer is False

    # 3.4-style 32-byte HMAC trailer -> crc_valid=False, hmac_trailer=True.
    hmac_raw = build_55aa_hmac_reply(cmd=tuya.CMD_DP_QUERY, retcode=1, payload=b"\x55" * 16)
    hmac_frame = tuya.parse_frame(hmac_raw)
    assert isinstance(hmac_frame, tuya.Frame55AA)
    assert hmac_frame.crc_valid is False
    assert hmac_frame.hmac_trailer is True
    assert hmac_frame.retcode == 1
    assert hmac_frame.payload == b"\x55" * 16


def test_parse_6699_frame() -> None:
    raw = build_6699_frame(b"\x00\x00\x00\x00hello")
    frame = tuya.parse_frame(raw)
    assert isinstance(frame, tuya.Frame6699)
    assert frame.cmd == tuya.CMD_DP_QUERY
    assert len(frame.aad) == 14
    assert len(frame.iv) == 12
    assert len(frame.tag) == 16


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\x00\x00\x55",
        b"\x00\x00\x12\x34" + b"\x00" * 32,
        b"\x00" * (tuya.MAX_FRAME_BYTES + 1),
        # 55AA length too small (< 8)
        struct.pack(">4I", tuya.PREFIX_55AA, 0, 0x0A, 4) + b"\x00" * 16,
        # 55AA truncated
        build_55aa_reply()[:-2],
        # 55AA bad suffix
        build_55aa_reply()[:-4] + b"\x00\x00\x00\x00",
        # 6699 length too small (< 28)
        struct.pack(">IHIII", tuya.PREFIX_6699, 0, 0, 0x0A, 16) + b"\x00" * 20,
        # 6699 truncated
        build_6699_frame(b"test")[:-1],
        # 6699 bad suffix
        build_6699_frame(b"test")[:-4] + b"\x00\x00\x00\x00",
    ],
)
def test_parse_frame_rejects_malformed_and_oversized(data: bytes) -> None:
    assert tuya.parse_frame(data) is None


def test_parse_broadcast_6666_plaintext() -> None:
    body = json.dumps(
        {
            "ip": "192.0.2.50",
            "gwId": "0123456789abcdef0123",
            "productKey": "keyexample31",
            "version": "3.1",
            "ability": 5,
        }
    ).encode("utf-8")
    # Both with a 4-byte return code and starting directly with '{'.
    for payload in (struct.pack(">I", 0) + body, body):
        frame = tuya.pack_55aa(0x00, payload, seqno=0)
        parsed = tuya.parse_broadcast(6666, frame)
        assert parsed == tuya.TuyaBroadcast(
            framing="55aa",
            device_id="0123456789abcdef0123",
            product_key="keyexample31",
            protocol_version="3.1",
            ip="192.0.2.50",
            ability=5,
        )
        assert tuya.broadcast_facts(parsed) == (
            ("device_id", "0123456789abcdef0123"),
            ("discovery_method", "broadcast"),
            ("framing", "55aa"),
            ("product_key", "keyexample31"),
            ("protocol_version", "3.1"),
        )


def test_parse_broadcast_6667_aes_ecb_with_ablilty_typo() -> None:
    frame = build_6667_broadcast(
        {
            "ip": "192.0.2.50",
            "gwId": "bfexampledeviceid001",
            "active": 2,
            "ablilty": 0,
            "encrypt": True,
            "productKey": "keyexample33",
            "version": "3.3",
        }
    )
    parsed = tuya.parse_broadcast(6667, frame)
    assert parsed == tuya.TuyaBroadcast(
        framing="55aa",
        device_id="bfexampledeviceid001",
        product_key="keyexample33",
        protocol_version="3.3",
        ip="192.0.2.50",
        ability=0,
    )


def test_parse_broadcast_6667_aes_ecb_without_retcode() -> None:
    frame = build_6667_broadcast({"gwId": "bfexampledeviceid001", "version": "3.3"}, retcode=False)
    parsed = tuya.parse_broadcast(6667, frame)
    assert parsed == tuya.TuyaBroadcast(framing="55aa", device_id="bfexampledeviceid001", protocol_version="3.3")


@pytest.mark.parametrize("retcode", [b"", struct.pack(">I", 0)])
def test_parse_broadcast_6667_aes_gcm_with_nul_padding(retcode: bytes) -> None:
    body = json.dumps({"gwId": "bfexampledeviceid002", "version": "3.5"}).encode("utf-8")
    frame = build_6699_frame(retcode + body + b"\x00\x00", cmd=0x13)
    parsed = tuya.parse_broadcast(6667, frame)
    assert parsed == tuya.TuyaBroadcast(framing="6699", device_id="bfexampledeviceid002", protocol_version="3.5")


def test_parse_broadcast_ignores_app_request() -> None:
    frame = build_6699_frame(json.dumps({"from": "app", "ip": "192.0.2.10"}).encode("utf-8"), cmd=0x25)
    assert tuya.parse_broadcast(7000, frame) is None


def test_parse_broadcast_7000_aes_gcm() -> None:
    body = json.dumps(
        {
            "ip": "192.0.2.51",
            "gwId": "bfexampledeviceid002",
            "productKey": "keyexample35",
            "version": "3.5",
            "ablilty": 1,
        }
    ).encode("utf-8")
    frame = build_6699_frame(struct.pack(">I", 0) + body, cmd=0x13)
    parsed = tuya.parse_broadcast(7000, frame)
    assert parsed == tuya.TuyaBroadcast(
        framing="6699",
        device_id="bfexampledeviceid002",
        product_key="keyexample35",
        protocol_version="3.5",
        ip="192.0.2.51",
        ability=1,
    )
    assert tuya.broadcast_facts(parsed) == (
        ("device_id", "bfexampledeviceid002"),
        ("discovery_method", "broadcast"),
        ("framing", "6699"),
        ("product_key", "keyexample35"),
        ("protocol_version", "3.5"),
    )


def test_parse_broadcast_rejects_garbage_bad_crypto_and_control_chars() -> None:
    assert tuya.parse_broadcast(9999, build_6667_broadcast({"gwId": "abc"})) is None
    assert tuya.parse_broadcast(6667, b"not a tuya packet") is None
    # Bad GCM tag on 7000
    good_7000 = bytearray(build_6699_frame(struct.pack(">I", 0) + b'{"gwId":"abc"}'))
    good_7000[-6] ^= 0xFF
    assert tuya.parse_broadcast(7000, bytes(good_7000)) is None
    # Bad PKCS7 padding on 6667
    bad_ecb = tuya.pack_55aa(0x13, struct.pack(">I", 0) + b"\x00" * 16)
    assert tuya.parse_broadcast(6667, bad_ecb) is None
    # Non-dict JSON
    assert tuya.parse_broadcast(6666, tuya.pack_55aa(0x00, b"[1, 2, 3]")) is None
    # Invalid UTF-8
    assert tuya.parse_broadcast(6666, tuya.pack_55aa(0x00, struct.pack(">I", 0) + b"\xff\xfe")) is None
    # Control chars and no usable fields
    assert (
        tuya.parse_broadcast(6667, build_6667_broadcast({"gwId": "bad\nid", "productKey": " ", "version": "x" * 200}))
        is None
    )


def test_parse_probe_reply() -> None:
    reply_55 = tuya.parse_probe_reply(ADDR, build_55aa_reply())
    assert reply_55 == tuya.TuyaProbeReply(address=ADDR, framing="55aa")
    assert tuya.probe_facts(reply_55) == (("discovery_method", "probe"), ("framing", "55aa"))

    # 3.4 HMAC-sized reply
    reply_34 = tuya.parse_probe_reply(ADDR, build_55aa_hmac_reply())
    assert reply_34 == tuya.TuyaProbeReply(address=ADDR, framing="55aa")

    # 3.5 6699 reply
    reply_35 = tuya.parse_probe_reply(ADDR, build_6699_frame(b"\x00" * 16))
    assert reply_35 == tuya.TuyaProbeReply(address=ADDR, framing="6699", protocol_version="3.5")
    assert tuya.probe_facts(reply_35) == (
        ("discovery_method", "probe"),
        ("framing", "6699"),
        ("protocol_version", "3.5"),
    )

    # Wrong command or zero return code rejected
    assert tuya.parse_probe_reply(ADDR, build_55aa_reply(cmd=0x07)) is None
    assert tuya.parse_probe_reply(ADDR, build_55aa_reply(retcode=0)) is None


def test_parse_fixture_and_known_macs() -> None:
    raw = read_fixture("tuya.json")
    observations = tuya.parse(raw, SEEN)
    by_mac = {obs.mac: obs for obs in observations}
    assert sorted(by_mac) == ["02:00:5e:00:00:32", "02:00:5e:00:00:33"]
    assert by_mac["02:00:5e:00:00:32"].facts == (("discovery_method", "probe"), ("framing", "55aa"))
    assert by_mac["02:00:5e:00:00:33"].facts == (
        ("discovery_method", "probe"),
        ("framing", "6699"),
        ("protocol_version", "3.5"),
    )

    known = {ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63"}
    with_known = {obs.mac: obs for obs in tuya.parse(raw, SEEN, known)}
    assert "02:00:5e:00:00:63" in with_known
    assert with_known["02:00:5e:00:00:63"].facts == (("discovery_method", "probe"), ("framing", "55aa"))


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        '{"replies": {}}',
        '{"replies": [1, {"address": "nonsense", "frame": ""}, {"address": "192.0.2.50", "frame": "!"}]}',
    ],
)
def test_parse_malformed(text: str) -> None:
    assert tuya.parse(text, SEEN) == []


def link(*addresses: str) -> lan.Link:
    return lan.Link(name="lo", mac=None, addresses=tuple(ipaddress.ip_interface(a) for a in addresses))


def test_filter_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    interface = link("192.0.2.248/24", "2001:db8::1/64")
    targets = [ipaddress.IPv4Address(a) for a in ("192.0.2.50", "192.0.2.50", "192.0.2.248", "192.0.2.255")]
    targets += [ipaddress.IPv4Address(a) for a in ("192.0.2.0", "198.51.100.1", "192.0.2.51", "192.0.2.52")]
    monkeypatch.setattr(tuya, "MAX_TARGETS", 2)
    assert tuya._filter_targets(interface, targets) == [
        ipaddress.IPv4Address("192.0.2.50"),
        ipaddress.IPv4Address("192.0.2.51"),
    ]


Handler = Callable[[socket.socket], None]


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Handler], ipaddress.IPv4Address]]:
    """Start a one-connection TCP server on loopback and point tuya.PROBE_PORT at it."""
    listeners: list[socket.socket] = []
    threads: list[threading.Thread] = []

    def start(handler: Handler) -> ipaddress.IPv4Address:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.2", 0))
        listener.listen(1)
        listeners.append(listener)
        monkeypatch.setattr(tuya, "PROBE_PORT", listener.getsockname()[1])

        def serve() -> None:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    handler(conn)
                except OSError:
                    pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return ipaddress.IPv4Address("127.0.0.2")

    yield start
    for listener in listeners:
        listener.close()
    for thread in threads:
        thread.join(5)


def test_probe_55aa_and_6699(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    expected_req = tuya.pack_55aa(tuya.CMD_DP_QUERY, bytes(32), seqno=0)
    reply_55 = build_55aa_reply()

    def tuya_55aa(conn: socket.socket) -> None:
        assert conn.recv(len(expected_req), socket.MSG_WAITALL) == expected_req
        conn.sendall(reply_55)

    assert tuya.probe(server(tuya_55aa), time.monotonic() + 5) == reply_55

    reply_6699 = build_6699_frame(b"\x00" * 16)

    def tuya_6699(conn: socket.socket) -> None:
        conn.recv(len(expected_req), socket.MSG_WAITALL)
        conn.sendall(reply_6699)

    assert tuya.probe(server(tuya_6699), time.monotonic() + 5) == reply_6699


def test_probe_rejects_garbage_and_oversized(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def http_banner(conn: socket.socket) -> None:
        conn.recv(64)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    assert tuya.probe(server(http_banner), time.monotonic() + 5) is None

    def huge(conn: socket.socket) -> None:
        conn.recv(64)
        conn.sendall(struct.pack(">4I", tuya.PREFIX_55AA, 0, tuya.CMD_DP_QUERY, tuya.MAX_FRAME_BYTES))

    assert tuya.probe(server(huge), time.monotonic() + 5) is None


def test_probe_stops_trickling_peer(
    server: Callable[[Handler], ipaddress.IPv4Address], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tuya, "HOST_TIMEOUT", 0.5)
    done = threading.Event()

    def trickle(conn: socket.socket) -> None:
        conn.recv(64)
        conn.sendall(struct.pack(">4I", tuya.PREFIX_55AA, 0, tuya.CMD_DP_QUERY, 100))
        while not done.wait(0.1):
            conn.sendall(b"\x00")

    started = time.monotonic()
    try:
        assert tuya.probe(server(trickle), started + 5) is None
    finally:
        done.set()
    assert time.monotonic() - started < 2


def test_probe_connection_refused_and_past_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unused:
        unused.bind(("127.0.0.2", 0))
        monkeypatch.setattr(tuya, "PROBE_PORT", unused.getsockname()[1])
    assert tuya.probe(ipaddress.IPv4Address("127.0.0.2"), time.monotonic() + 5) is None
    assert tuya.probe(ADDR, time.monotonic() - 1) is None


def test_query_and_run(server: Callable[[Handler], ipaddress.IPv4Address], monkeypatch: pytest.MonkeyPatch) -> None:
    reply_55 = build_55aa_reply()

    def handler(conn: socket.socket) -> None:
        conn.recv(64)
        conn.sendall(reply_55)

    address = server(handler)
    results = tuya.query(link("127.0.0.1/8"), [address], timeout=5)
    assert results == [(address, reply_55)]
    assert tuya.query(link("2001:db8::1/64"), [address], timeout=5) == []
    assert tuya.query(link("192.0.2.248/24"), [address], timeout=5) == []

    monkeypatch.setattr(tuya, "query", lambda iface, targets, *, timeout: [(ADDR, reply_55)])
    monkeypatch.setattr(
        neigh, "run", lambda name, *, timeout: json.dumps([{"dst": "192.0.2.50", "lladdr": "02:00:5e:00:00:32"}])
    )
    text = tuya.run(link("192.0.2.248/24"), [ADDR], timeout=30)
    payload = json.loads(text)
    assert payload["replies"] == [{"address": "192.0.2.50", "frame": base64.b64encode(reply_55).decode()}]
    [obs] = tuya.parse(text, SEEN)
    assert obs.facts == (("discovery_method", "probe"), ("framing", "55aa"))
