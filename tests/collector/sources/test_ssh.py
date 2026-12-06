import base64
import hashlib
import ipaddress
import socket
import struct
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime

import pytest

from netrecon.collector import lan
from netrecon.collector.sources import neigh, ssh
from netrecon.collector.tools import ToolError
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


def test_parse_keyscan() -> None:
    raw_ed = b"\x00\x00\x00\x0bssh-ed25519" + b"\x11" * 32
    raw_ecdsa = b"\x00\x00\x00\x13ecdsa-sha2-nistp256" + b"\x22" * 32
    raw_rsa = b"\x00\x00\x00\x07ssh-rsa" + b"\x33" * 32
    b64_ed = base64.b64encode(raw_ed).decode("ascii")
    b64_ecdsa = base64.b64encode(raw_ecdsa).decode("ascii")
    b64_rsa = base64.b64encode(raw_rsa).decode("ascii")

    text = "\n".join(
        [
            "# 192.0.2.40:22 SSH-2.0-OpenSSH_9.9",
            "",
            f"192.0.2.40 ssh-ed25519 {b64_ed}",
            f"192.0.2.40 ssh-ed25519 {b64_ed}",  # duplicate ignored
            f"192.0.2.40:22 ecdsa-sha2-nistp256 {b64_ecdsa}",
            f"[2001:db8:0:1::41]:22 ssh-rsa {b64_rsa}",
            f"fe80::42%eth1 ssh-ed25519 {b64_ed}",
            "192.0.2.40 unknown-keytype " + b64_ed,
            "192.0.2.40 ssh-ed25519 !!!not-base64!!!",
            "incomplete-line",
            "not-an-ip ssh-ed25519 " + b64_ed,
        ]
    )
    parsed = ssh.parse_keyscan(text)

    fp_ed = "SHA256:" + base64.b64encode(hashlib.sha256(raw_ed).digest()).decode("ascii").rstrip("=")
    fp_ecdsa = "SHA256:" + base64.b64encode(hashlib.sha256(raw_ecdsa).digest()).decode("ascii").rstrip("=")
    fp_rsa = "SHA256:" + base64.b64encode(hashlib.sha256(raw_rsa).digest()).decode("ascii").rstrip("=")

    assert parsed == {
        ADDR4: [ssh.HostKey("ed25519", fp_ed), ssh.HostKey("ecdsa", fp_ecdsa)],
        ADDR6: [ssh.HostKey("rsa", fp_rsa)],
        ipaddress.IPv6Address("fe80::42"): [ssh.HostKey("ed25519", fp_ed)],
    }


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
    assert openssh_facts["hostkey_ecdsa"].startswith("SHA256:")
    assert openssh_facts["hostkey_rsa"].startswith("SHA256:")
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
        '{"replies": [], "keyscan": 123}',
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


def test_probe_banner_and_kexinit(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    received: list[bytes] = []
    kex_payload = build_kexinit_payload()

    def handle(conn: socket.socket) -> None:
        conn.sendall(b"Authorized access only\r\nSSH-2.0-OpenSSH_9.9\r\n")
        received.append(conn.recv(256))
        ignore_pkt = frame_packet(bytes([ssh.SSH_MSG_IGNORE]) + b"\x00\x00\x00\x00")
        conn.sendall(ignore_pkt + frame_packet(kex_payload))

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result is not None
    raw_banner, raw_kex = result
    assert ssh.parse_banner(raw_banner) == "SSH-2.0-OpenSSH_9.9"
    assert raw_kex == kex_payload
    assert received == [ssh.CLIENT_BANNER]


def test_probe_keeps_banner_if_server_closes_before_kexinit(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == (b"SSH-2.0-OpenSSH_9.9\r\n", None)


def test_probe_ssh1_does_not_send_client_banner(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-1.5-Legacy\r\n")

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == (b"SSH-1.5-Legacy\r\n", None)


def test_probe_handles_oversized_kexinit_packet(server: Callable[[Handler], ipaddress.IPv4Address]) -> None:
    def handle(conn: socket.socket) -> None:
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
        conn.recv(256)
        conn.sendall(struct.pack(">IB", ssh.MAX_PACKET_BYTES + 10, 8) + b"\x00" * 16)

    address = server(handle)
    result = ssh.probe(address, time.monotonic() + 5)
    assert result == (b"SSH-2.0-OpenSSH_9.9\r\n", None)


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


@pytest.mark.parametrize(
    ("host_key_algorithms", "expected"),
    [
        ("rsa-sha2-512,ecdsa-sha2-nistp256,ssh-ed25519", "ed25519"),
        ("ecdsa-sha2-nistp256-cert-v01@openssh.com,rsa-sha2-256,ecdsa-sha2-nistp384", "ecdsa"),
        ("ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512", "rsa"),
        ("ssh-dss", "ed25519"),
    ],
)
def test_preferred_key_type(host_key_algorithms: str, expected: str) -> None:
    kex = ssh.KexInit(host_key_algorithms, host_key_algorithms, "", "", "", "", "", "")
    assert ssh.preferred_key_type(kex) == expected


def test_preferred_key_type_without_kexinit() -> None:
    assert ssh.preferred_key_type(None) == "ed25519"


def test_keyscan_formats_targets_and_truncates(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake_run_tool(
        args: list[str], *, timeout: float, ok_returncodes: tuple[int, ...] = (0,), input: str | None = None
    ) -> str:
        calls.append((list(args), input))
        return "192.0.2.40 ssh-ed25519 AAAA\nfe80::42%eth1 ssh-ed25519 BBBB\n"

    monkeypatch.setattr(ssh, "run_tool", fake_run_tool)
    interface = link("192.0.2.248/24", "fe80::f8/64", name="eth1")
    out = ssh.keyscan(interface, [ADDR4, ipaddress.IPv6Address("fe80::42")], "ed25519", timeout=10.0)
    assert "192.0.2.40" in out
    assert calls[0][0] == ["ssh-keyscan", "-T", "3", "-t", "ed25519", "-f", "-"]
    assert calls[0][1] == "192.0.2.40\nfe80::42%eth1\n"

    assert ssh.keyscan(interface, [], "ed25519", timeout=10.0) == ""
    assert ssh.keyscan(interface, [ADDR4], "ed25519", timeout=0.5) == ""

    monkeypatch.setattr(ssh, "MAX_KEYSCAN_OUTPUT_BYTES", 30)
    truncated = ssh.keyscan(interface, [ADDR4], "ed25519", timeout=10.0)
    assert truncated == "192.0.2.40 ssh-ed25519 AAAA\n"


def test_run_round_trip_and_keyscan_resilience(monkeypatch: pytest.MonkeyPatch) -> None:
    kex = build_kexinit_payload()
    raw_ed = b"\x00\x00\x00\x0bssh-ed25519" + b"\x11" * 32
    b64_ed = base64.b64encode(raw_ed).decode("ascii")
    interface = link("192.0.2.248/24", name="eth1")

    monkeypatch.setattr(
        ssh,
        "query",
        lambda iface, targets, *, timeout: [
            (ADDR4, b"SSH-2.0-OpenSSH_9.9\r\n", kex),
            (ipaddress.IPv4Address("192.0.2.42"), b"SSH-1.5-Legacy\r\n", None),
        ],
    )
    keyscan_targets: list[tuple[list[object], str]] = []

    def fake_keyscan(iface: lan.Link, targets: list[object], key_type: str, *, timeout: float) -> str:
        keyscan_targets.append((list(targets), key_type))
        return f"192.0.2.40 ssh-ed25519 {b64_ed}\n"

    monkeypatch.setattr(ssh, "keyscan", fake_keyscan)
    monkeypatch.setattr(
        neigh,
        "run",
        lambda iface_name, *, timeout: '[{"dst": "192.0.2.40", "lladdr": "02:00:5e:00:00:28", "state": ["REACHABLE"]}]',
    )

    raw = ssh.run(interface, [ADDR4, ipaddress.IPv4Address("192.0.2.42")], timeout=30.0)
    # Only SSH-2.0 hosts are passed to ssh-keyscan.
    assert keyscan_targets == [([ADDR4], "ed25519")]
    [obs] = ssh.parse(raw, SEEN)
    facts = dict(obs.facts)
    assert obs.mac == "02:00:5e:00:00:28"
    assert facts["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert facts["hostkey_ed25519"].startswith("SHA256:")

    # Non-fatal ssh-keyscan timeout preserves Stage 1 banner/KEXINIT data.
    def timeout_keyscan(iface: lan.Link, targets: list[object], key_type: str, *, timeout: float) -> str:
        raise ToolError("ssh-keyscan timed out after 10s")

    monkeypatch.setattr(ssh, "keyscan", timeout_keyscan)
    raw_fallback = ssh.run(interface, [ADDR4], timeout=30.0)
    [obs_fallback] = ssh.parse(raw_fallback, SEEN)
    assert dict(obs_fallback.facts)["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert "hostkey_ed25519" not in dict(obs_fallback.facts)

    # Missing ssh-keyscan binary surfaces as ToolError.
    def missing_keyscan(iface: lan.Link, targets: list[object], key_type: str, *, timeout: float) -> str:
        raise ToolError("ssh-keyscan not found")

    monkeypatch.setattr(ssh, "keyscan", missing_keyscan)
    with pytest.raises(ToolError, match="not found"):
        ssh.run(interface, [ADDR4], timeout=30.0)


def test_run_scans_each_host_for_one_key_type(monkeypatch: pytest.MonkeyPatch) -> None:
    rsa_host = ipaddress.IPv4Address("192.0.2.43")
    interface = link("192.0.2.248/24", name="eth1")
    monkeypatch.setattr(
        ssh,
        "query",
        lambda iface, targets, *, timeout: [
            (ADDR4, b"SSH-2.0-OpenSSH_9.9\r\n", build_kexinit_payload(host_keys="rsa-sha2-512,ssh-ed25519")),
            (rsa_host, b"SSH-2.0-dropbear\r\n", build_kexinit_payload(host_keys="rsa-sha2-256,ssh-rsa")),
        ],
    )
    calls: list[tuple[list[object], str]] = []

    def fake_keyscan(iface: lan.Link, targets: list[object], key_type: str, *, timeout: float) -> str:
        calls.append((list(targets), key_type))
        return ""

    monkeypatch.setattr(ssh, "keyscan", fake_keyscan)
    monkeypatch.setattr(neigh, "run", lambda iface_name, *, timeout: "[]")
    ssh.run(interface, [ADDR4, rsa_host], timeout=30.0)
    assert calls == [([ADDR4], "ed25519"), ([rsa_host], "rsa")]
