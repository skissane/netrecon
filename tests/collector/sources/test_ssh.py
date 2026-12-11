import base64
import hashlib
import ipaddress
import json
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime

import pytest

from netrecon.collector import lan
from netrecon.collector.sources import neigh, ssh
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR4 = ipaddress.IPv4Address("192.0.2.40")
ADDR6 = ipaddress.IPv6Address("2001:db8:0:1::41")


def build_kexinit_payload(
    kex: str = "curve25519-sha256",
    host_keys: str = "ssh-ed25519",
    enc_c2s: str = "aes128-ctr",
    enc_s2c: str = "aes128-ctr",
    mac_c2s: str = "hmac-sha2-256",
    mac_s2c: str = "hmac-sha2-256",
    comp_c2s: str = "none",
    comp_s2c: str = "none",
) -> bytes:
    buf = bytearray([ssh.SSH_MSG_KEXINIT]) + bytes(range(16))
    for item in (kex, host_keys, enc_c2s, enc_s2c, mac_c2s, mac_s2c, comp_c2s, comp_s2c, "", ""):
        encoded = item.encode("ascii")
        buf += struct.pack(">I", len(encoded)) + encoded
    buf += b"\x00" + struct.pack(">I", 0)
    return bytes(buf)


def frame_packet(payload: bytes, padding_length: int = 8) -> bytes:
    packet_length = 1 + len(payload) + padding_length
    return struct.pack(">IB", packet_length, padding_length) + payload + (b"\x00" * padding_length)


def test_parse_banner() -> None:
    assert ssh.parse_banner(b"SSH-2.0-OpenSSH_9.9\r\n") == "SSH-2.0-OpenSSH_9.9"
    assert ssh.parse_banner(b"SSH-2.0-dropbear_2024.85\n") == "SSH-2.0-dropbear_2024.85"
    assert ssh.parse_banner(b"Welcome to Example Switch\r\nAuthorized only\r\nSSH-1.99-Cisco-1.25\r\n") == (
        "SSH-1.99-Cisco-1.25"
    )
    assert ssh.parse_banner(b"SSH-1.5-Legacy_1.0\r\n") == "SSH-1.5-Legacy_1.0"
    assert ssh.parse_banner(b"HTTP/1.1 400 Bad Request\r\n\r\n") is None
    assert ssh.parse_banner(b"SSH-2.0-" + b"a" * 260 + b"\r\n") is None
    assert ssh.parse_banner(b"SSH-2.0-OpenSSH\x00_9.9\r\n") is None
    assert ssh.parse_banner(b"SSH-2.0-OpenSSH\x7f\r\n") is None
    assert ssh.parse_banner(b"SSH-2.0-\xff\xfe\r\n") is None
    # Banner past MAX_PRE_BANNER_LINES is ignored.
    too_many = b"line\r\n" * ssh.MAX_PRE_BANNER_LINES + b"SSH-2.0-OpenSSH_9.9\r\n"
    assert ssh.parse_banner(too_many) is None


def test_is_ssh2_banner() -> None:
    assert ssh.is_ssh2_banner("SSH-2.0-OpenSSH_9.9")
    assert ssh.is_ssh2_banner("SSH-1.99-Cisco-1.25")
    assert not ssh.is_ssh2_banner("SSH-1.5-Legacy")


def test_extract_packet_payload() -> None:
    payload = build_kexinit_payload()
    framed = frame_packet(payload, padding_length=6) + b"trailing"
    extracted = ssh.extract_packet_payload(framed)
    assert extracted == (payload, b"trailing")

    # Truncated
    assert ssh.extract_packet_payload(framed[:3]) is None
    assert ssh.extract_packet_payload(framed[:10]) is None
    # Invalid padding (< 4)
    assert ssh.extract_packet_payload(frame_packet(payload, padding_length=3)) is None
    # Padding larger than packet length
    bad_pad = struct.pack(">IB", 8, 10) + b"\x00" * 7
    assert ssh.extract_packet_payload(bad_pad) is None
    # Oversized packet length
    oversized = struct.pack(">IB", ssh.MAX_PACKET_BYTES + 1, 8) + b"\x00" * 32
    assert ssh.extract_packet_payload(oversized) is None


def test_parse_kexinit_and_hassh() -> None:
    payload = build_kexinit_payload(
        kex="curve25519-sha256,diffie-hellman-group14-sha256",
        host_keys="rsa-sha2-512,ssh-ed25519",
        enc_c2s="chacha20-poly1305@openssh.com",
        enc_s2c="aes256-gcm@openssh.com",
        mac_c2s="hmac-sha2-256",
        mac_s2c="hmac-sha2-512",
        comp_c2s="none",
        comp_s2c="none,zlib@openssh.com",
    )
    kex = ssh.parse_kexinit(payload)
    assert kex == ssh.KexInit(
        kex_algorithms="curve25519-sha256,diffie-hellman-group14-sha256",
        server_host_key_algorithms="rsa-sha2-512,ssh-ed25519",
        encryption_c2s="chacha20-poly1305@openssh.com",
        encryption_s2c="aes256-gcm@openssh.com",
        mac_c2s="hmac-sha2-256",
        mac_s2c="hmac-sha2-512",
        compression_c2s="none",
        compression_s2c="none,zlib@openssh.com",
    )
    expected_hassh = hashlib.md5(
        b"curve25519-sha256,diffie-hellman-group14-sha256;aes256-gcm@openssh.com;hmac-sha2-512;none,zlib@openssh.com",
        usedforsecurity=False,
    ).hexdigest()
    assert ssh.compute_hassh(kex) == expected_hassh

    # Non-KEXINIT type, truncated payload, truncated name-list, non-ASCII
    assert ssh.parse_kexinit(b"\x02" + payload[1:]) is None
    assert ssh.parse_kexinit(payload[:20]) is None
    assert ssh.parse_kexinit(payload[:-2]) is None
    bad_len = bytearray([ssh.SSH_MSG_KEXINIT]) + bytes(16) + struct.pack(">I", 9999) + b"abc"
    assert ssh.parse_kexinit(bytes(bad_len)) is None


def ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


ED25519_BLOB = ssh_string(b"ssh-ed25519") + ssh_string(b"\x11" * 32)


@pytest.mark.parametrize(
    ("blob", "expected"),
    [
        (ED25519_BLOB, ssh.HostKey("ed25519", fingerprint(ED25519_BLOB))),
        (ssh_string(b"ecdsa-sha2-nistp384") + b"\x22" * 8, ssh.HostKey("ecdsa", "")),
        (ssh_string(b"ssh-rsa") + b"\x33" * 8, ssh.HostKey("rsa", "")),
        (ssh_string(b"ssh-dss") + b"\x44" * 8, ssh.HostKey("dsa", "")),
        (ssh_string(b"x-unknown") + b"\x55", None),
        (b"\x00\x00\x00\xffssh", None),
        (b"", None),
        (ssh_string(b"ssh-ed25519") + bytes(ssh.MAX_HOST_KEY_BYTES), None),
    ],
)
def test_host_key(blob: bytes, expected: ssh.HostKey | None) -> None:
    if expected is not None and not expected.fingerprint:
        expected = ssh.HostKey(expected.key_type, fingerprint(blob))
    assert ssh.host_key(blob) == expected


def test_choose_algorithms() -> None:
    def server(kex: str, host_keys: str) -> ssh.KexInit:
        return ssh.KexInit(kex, host_keys, "", "", "", "", "", "")

    modern = server(
        "sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,kex-strict-s-v00@openssh.com",
        "rsa-sha2-512,ecdsa-sha2-nistp256,ssh-ed25519",
    )
    assert ssh.choose_algorithms(modern) == ("curve25519-sha256", "ssh-ed25519")
    legacy = server("diffie-hellman-group1-sha1,diffie-hellman-group14-sha1", "ssh-dss,ssh-rsa")
    assert ssh.choose_algorithms(legacy) == ("diffie-hellman-group14-sha1", "ssh-rsa")
    assert ssh.choose_algorithms(server("sntrup761x25519-sha512@openssh.com", "ssh-ed25519")) is None
    assert ssh.choose_algorithms(server("curve25519-sha256", "sk-ssh-ed25519@openssh.com")) is None


def test_build_kexinit_and_frame_packet() -> None:
    server = ssh.KexInit("x", "y", "aes128-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha1", "none", "none,zlib")
    payload = ssh.build_kexinit("curve25519-sha256", "ssh-ed25519", server, bytes(16))
    assert ssh.parse_kexinit(payload) == ssh.KexInit(
        "curve25519-sha256",
        "ssh-ed25519",
        "aes128-ctr",
        "aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha1",
        "none",
        "none,zlib",
    )
    for size in range(0, 20):
        packet = ssh.frame_packet(bytes([7]) * size)
        assert len(packet) % 8 == 0
        assert ssh.extract_packet_payload(packet) == (bytes([7]) * size, b"")


@pytest.mark.parametrize(
    ("kex", "length"),
    [
        ("curve25519-sha256", 32),
        ("curve25519-sha256@libssh.org", 32),
        ("ecdh-sha2-nistp256", 65),
        ("ecdh-sha2-nistp384", 97),
        ("ecdh-sha2-nistp521", 133),
    ],
)
def test_ecdh_public_key(kex: str, length: int) -> None:
    assert len(ssh.ecdh_public_key(kex)) == length


def test_dh_public_value() -> None:
    value = ssh.dh_public_value()
    assert value.bit_length() == 256
    assert value.bit_count() > 4


def test_reply_host_key() -> None:
    reply = bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh_string(ED25519_BLOB) + ssh_string(b"f") + ssh_string(b"sig")
    assert ssh.reply_host_key(reply, ssh.SSH_MSG_KEXDH_REPLY) == ED25519_BLOB
    assert ssh.reply_host_key(reply, ssh.SSH_MSG_KEX_DH_GEX_REPLY) is None
    assert ssh.reply_host_key(bytes([ssh.SSH_MSG_KEXDH_REPLY]) + b"\x00\x00\x01\x00ab", ssh.SSH_MSG_KEXDH_REPLY) is None
    assert ssh.reply_host_key(bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh_string(b""), ssh.SSH_MSG_KEXDH_REPLY) is None
    assert ssh.reply_host_key(b"", ssh.SSH_MSG_KEXDH_REPLY) is None


def test_parse_gex_group() -> None:
    modulus = (1 << 2047) | 1
    group = bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh._mpint(modulus) + ssh._mpint(2)
    assert ssh.parse_gex_group(group) == modulus
    small = bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh._mpint((1 << 511) | 1) + ssh._mpint(2)
    assert ssh.parse_gex_group(small) is None
    assert ssh.parse_gex_group(bytes([ssh.SSH_MSG_KEXDH_REPLY]) + b"\x00\x00") is None
    assert ssh.parse_gex_group(b"") is None


def test_parse_fixture() -> None:
    observations = ssh.parse(read_fixture("ssh.json"), SEEN)
    by_mac = {obs.mac: obs for obs in observations}
    # 192.0.2.99 has no known MAC.
    assert sorted(by_mac) == ["02:00:5e:00:00:28", "02:00:5e:00:00:29", "02:00:5e:00:00:2a"]

    openssh = by_mac["02:00:5e:00:00:28"]
    assert (openssh.source, openssh.seen, openssh.address) == ("ssh", SEEN, ADDR4)
    openssh_facts = dict(openssh.facts)
    assert openssh_facts["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert openssh_facts["hostkey_ed25519"].startswith("SHA256:")
    assert len(openssh_facts["hassh"]) == 32
    assert "curve25519-sha256" in openssh_facts["kex_algorithms"]

    dropbear = by_mac["02:00:5e:00:00:29"]
    assert dropbear.address == ADDR6
    dropbear_facts = dict(dropbear.facts)
    assert dropbear_facts["banner"] == "SSH-2.0-dropbear_2024.85"
    assert dropbear_facts["hostkey_ed25519"].startswith("SHA256:")

    legacy = by_mac["02:00:5e:00:00:2a"]
    assert legacy.address == ipaddress.IPv6Address("fe80::42")
    assert legacy.facts == (("banner", "SSH-1.5-LegacySwitch_1.0"),)


def test_parse_uses_known_macs() -> None:
    known = {ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63"}
    observations = ssh.parse(read_fixture("ssh.json"), SEEN, known)
    unmapped = next(obs for obs in observations if obs.mac == "02:00:5e:00:00:63")
    facts = dict(unmapped.facts)
    assert facts["banner"] == "SSH-2.0-OpenSSH_9.6"
    assert facts["hostkey_ed25519"].startswith("SHA256:")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[]",
        '{"replies": {}}',
        '{"replies": [], "neighbours": 123}',
        '{"replies": [1, {"address": "nonsense", "banner": ""}, {"address": "192.0.2.40", "banner": "!"}]}',
    ],
)
def test_parse_malformed(text: str) -> None:
    assert ssh.parse(text, SEEN) == []


def link(*addresses: str, name: str = "lo") -> lan.Link:
    return lan.Link(name=name, mac=None, addresses=tuple(ipaddress.ip_interface(a) for a in addresses))


def test_filter_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    interface = link("192.0.2.248/24", "2001:db8:0:1::f8/64")
    targets = [
        ipaddress.ip_address(a)
        for a in (
            "192.0.2.40",
            "192.0.2.40",  # duplicate
            "192.0.2.248",  # own v4
            "192.0.2.255",  # broadcast
            "192.0.2.0",  # network
            "198.51.100.1",  # outside v4 subnet
            "2001:db8:0:1::f8",  # own v6
            "2001:db8:0:1::41",  # in v6 subnet
            "fe80::42",  # link-local allowed
            "ff02::1",  # multicast excluded
            "::1",  # loopback excluded
            "2001:db8:9:9::1",  # outside v6 subnet
            "192.0.2.41",
        )
    ]
    monkeypatch.setattr(ssh, "MAX_TARGETS", 3)
    assert ssh._filter_targets(interface, targets) == [
        ipaddress.IPv4Address("192.0.2.40"),
        ipaddress.IPv6Address("2001:db8:0:1::41"),
        ipaddress.IPv6Address("fe80::42"),
    ]

    # Without an IPv6 address on the interface, IPv6 targets are excluded.
    v4_only = link("192.0.2.248/24")
    assert ssh._filter_targets(v4_only, [ipaddress.ip_address("fe80::42"), ipaddress.ip_address("192.0.2.40")]) == [
        ipaddress.IPv4Address("192.0.2.40")
    ]


Handler = Callable[[socket.socket], None]


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Handler], ipaddress.IPv4Address]]:
    """Start a one-connection TCP server on loopback and point ssh.SSH_PORT at it."""
    listeners: list[socket.socket] = []
    threads: list[threading.Thread] = []

    def start(handler: Handler) -> ipaddress.IPv4Address:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.2", 0))
        listener.listen(1)
        listeners.append(listener)
        monkeypatch.setattr(ssh, "SSH_PORT", listener.getsockname()[1])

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


def read_packet(conn: socket.socket, buf: bytearray) -> bytes:
    while True:
        extracted = ssh.extract_packet_payload(bytes(buf))
        if extracted is not None:
            payload, rest = extracted
            buf[:] = rest
            return payload
        chunk = conn.recv(4096)
        if not chunk:
            raise OSError("closed")
        buf.extend(chunk)


def read_banner(conn: socket.socket, buf: bytearray) -> bytes:
    while b"\n" not in buf:
        buf.extend(conn.recv(256))
    line, _, rest = bytes(buf).partition(b"\n")
    buf[:] = rest
    return line + b"\n"


def test_probe_banner_kexinit_and_host_key(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    received: list[bytes] = []
    kex_payload = build_kexinit_payload(
        kex="curve25519-sha256,ecdh-sha2-nistp256", host_keys="rsa-sha2-512,ssh-ed25519"
    )

    def handle(conn: socket.socket) -> None:
        conn.sendall(b"Authorized access only\r\nSSH-2.0-OpenSSH_9.9\r\n")
        buf = bytearray()
        received.append(read_banner(conn, buf))
        ignore_pkt = frame_packet(bytes([ssh.SSH_MSG_IGNORE]) + b"\x00\x00\x00\x00")
        conn.sendall(ignore_pkt + frame_packet(kex_payload))
        received.append(read_packet(conn, buf))
        received.append(read_packet(conn, buf))
        reply = bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh_string(ED25519_BLOB) + ssh_string(b"q") + ssh_string(b"sig")
        conn.sendall(frame_packet(reply))

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result is not None
    assert ssh.parse_banner(result.banner) == "SSH-2.0-OpenSSH_9.9"
    assert result.kexinit == kex_payload
    assert result.host_key == ED25519_BLOB
    client_banner, client_kexinit, client_init = received
    assert client_banner == ssh.CLIENT_BANNER
    chosen = ssh.parse_kexinit(client_kexinit)
    assert chosen is not None
    assert (chosen.kex_algorithms, chosen.server_host_key_algorithms) == ("curve25519-sha256", "ssh-ed25519")
    assert chosen.encryption_s2c == "aes128-ctr"
    assert client_init[0] == ssh.SSH_MSG_KEXDH_INIT
    assert len(client_init) == 1 + 4 + 32


def test_probe_group_exchange(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    received: list[bytes] = []
    kex_payload = build_kexinit_payload(kex="diffie-hellman-group-exchange-sha256", host_keys="ssh-rsa")
    rsa_blob = ssh_string(b"ssh-rsa") + ssh_string(b"\x01\x00\x01") + ssh_string(b"\x33" * 16)

    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_6.6\r\n")
        buf = bytearray()
        read_banner(conn, buf)
        conn.sendall(frame_packet(kex_payload))
        read_packet(conn, buf)
        received.append(read_packet(conn, buf))
        group = bytes([ssh.SSH_MSG_KEXDH_REPLY]) + ssh._mpint((1 << 2047) | 1) + ssh._mpint(2)
        conn.sendall(frame_packet(group))
        received.append(read_packet(conn, buf))
        reply = bytes([ssh.SSH_MSG_KEX_DH_GEX_REPLY]) + ssh_string(rsa_blob) + ssh_string(b"f") + ssh_string(b"sig")
        conn.sendall(frame_packet(reply))

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result is not None
    assert result.host_key == rsa_blob
    request, init = received
    assert request == bytes([ssh.SSH_MSG_KEX_DH_GEX_REQUEST]) + struct.pack(">III", 1024, 2048, 8192)
    assert init[0] == ssh.SSH_MSG_KEX_DH_GEX_INIT


def test_probe_keeps_kexinit_if_server_disconnects(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    kex_payload = build_kexinit_payload()

    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
        buf = bytearray()
        read_banner(conn, buf)
        conn.sendall(frame_packet(kex_payload))
        read_packet(conn, buf)
        read_packet(conn, buf)
        conn.sendall(frame_packet(bytes([ssh.SSH_MSG_DISCONNECT]) + bytes(12)))

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == ssh.RawReply(b"SSH-2.0-OpenSSH_9.9\r\n", kex_payload, None)


def test_probe_keeps_banner_if_server_closes_before_kexinit(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == ssh.RawReply(b"SSH-2.0-OpenSSH_9.9\r\n")


def test_probe_ssh1_does_not_send_client_banner(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-1.5-Legacy\r\n")

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == ssh.RawReply(b"SSH-1.5-Legacy\r\n")


def test_probe_handles_oversized_kexinit_packet(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
        conn.recv(256)
        conn.sendall(struct.pack(">IB", ssh.MAX_PACKET_BYTES + 10, 8) + b"\x00" * 16)

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == ssh.RawReply(b"SSH-2.0-OpenSSH_9.9\r\n")


def test_probe_rejects_non_ssh_and_respects_deadline(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def http_server(conn: socket.socket) -> None:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    address = server(http_server)
    assert ssh.probe(address, time.monotonic() + 5) is None
    assert ssh.probe(address, time.monotonic() - 1) is None


def test_probe_enforces_timeout_on_silent_peer(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    release = threading.Event()

    def silent(conn: socket.socket) -> None:
        release.wait(5)

    address = server(silent)
    start = time.monotonic()
    try:
        assert ssh.probe(address, start + 0.15) is None
    finally:
        release.set()
    assert time.monotonic() - start < 2.0


def test_run_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    interface = link("192.0.2.248/24", name="eth1")
    kex = build_kexinit_payload()
    monkeypatch.setattr(
        ssh,
        "query",
        lambda iface, targets, *, timeout: [
            (ADDR4, ssh.RawReply(b"SSH-2.0-OpenSSH_9.9\r\n", kex, ED25519_BLOB)),
            (ipaddress.IPv4Address("192.0.2.42"), ssh.RawReply(b"SSH-1.5-Legacy\r\n")),
        ],
    )
    monkeypatch.setattr(
        neigh,
        "run",
        lambda iface_name, *, timeout: (
            '[{"dst": "192.0.2.40", "lladdr": "02:00:5e:00:00:28", "state": ["REACHABLE"]},'
            ' {"dst": "192.0.2.42", "lladdr": "02:00:5e:00:00:2a", "state": ["REACHABLE"]}]'
        ),
    )

    raw = ssh.run(interface, [ADDR4, ipaddress.IPv4Address("192.0.2.42")], timeout=30.0)
    by_mac = {obs.mac: dict(obs.facts) for obs in ssh.parse(raw, SEEN)}
    assert by_mac["02:00:5e:00:00:28"]["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert by_mac["02:00:5e:00:00:28"]["hostkey_ed25519"] == fingerprint(ED25519_BLOB)
    assert by_mac["02:00:5e:00:00:2a"] == {"banner": "SSH-1.5-Legacy"}


def test_parse_host_entry_and_malformed(caplog: pytest.LogCaptureFixture) -> None:
    kex = build_kexinit_payload()
    payload = {
        "replies": [],
        "host": {
            "address": "198.51.100.1",
            "banner": base64.b64encode(b"SSH-2.0-OpenSSH_9.9\r\n").decode("ascii"),
            "kexinit": base64.b64encode(kex).decode("ascii"),
            "hostkey": base64.b64encode(ED25519_BLOB).decode("ascii"),
        },
        "neighbours": [],
    }
    raw = json.dumps(payload)
    # Without host_mac, the host entry is ignored.
    assert ssh.parse(raw, SEEN) == []

    # With host_mac, one observation is emitted on host_mac with address=None.
    [obs] = ssh.parse(raw, SEEN, host_mac="02:00:5e:00:00:01")
    assert obs.mac == "02:00:5e:00:00:01"
    assert obs.address is None
    facts = dict(obs.facts)
    assert facts["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert facts["hostkey_ed25519"] == fingerprint(ED25519_BLOB)
    assert "hassh" in facts

    # "host": null is fine.
    assert (
        ssh.parse(json.dumps({"replies": [], "host": None, "neighbours": []}), SEEN, host_mac="02:00:5e:00:00:01") == []
    )

    # Malformed host entry is skipped with a warning.
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert (
            ssh.parse(
                json.dumps({"replies": [], "host": {"address": "not-an-ip"}, "neighbours": []}),
                SEEN,
                host_mac="02:00:5e:00:00:01",
            )
            == []
        )
    assert "skipping malformed reply" in caplog.text


def test_query_host_uses_no_source_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[tuple[tuple[str, int], tuple[str, int] | None]] = []

    def fake_create_connection(
        address: tuple[str, int],
        timeout: float | None = None,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        captured.append((address, source_address))
        raise OSError("refused")

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    assert ssh.query_host(ipaddress.IPv4Address("198.51.100.1"), timeout=1.0) is None
    assert captured == [(("198.51.100.1", ssh.SSH_PORT), None)]


def test_run_with_host_bypasses_lan_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    interface = link("192.0.2.248/24", name="eth1")
    host_ip = ipaddress.IPv4Address("198.51.100.1")
    kex = build_kexinit_payload()
    probed_hosts: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address | None]] = []

    def fake_probe(
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
        deadline: float,
        *,
        source_v4: ipaddress.IPv4Address | None = None,
        ifindex: int = 0,
    ) -> ssh.RawReply | None:
        if isinstance(address, ipaddress.IPv4Address):
            probed_hosts.append((address, source_v4))
        return ssh.RawReply(b"SSH-2.0-OpenSSH_9.9\r\n", kex, ED25519_BLOB)

    monkeypatch.setattr(ssh, "probe", fake_probe)
    monkeypatch.setattr(neigh, "run", lambda iface_name, *, timeout: "[]")

    raw = ssh.run(interface, [], host=host_ip, timeout=30.0)
    assert probed_hosts == [(host_ip, None)]
    payload = json.loads(raw)
    assert payload["host"]["address"] == "198.51.100.1"
    [obs] = ssh.parse(raw, SEEN, host_mac="02:00:5e:00:00:01")
    assert obs.mac == "02:00:5e:00:00:01"
    assert obs.address is None
    assert dict(obs.facts)["banner"] == "SSH-2.0-OpenSSH_9.9"
