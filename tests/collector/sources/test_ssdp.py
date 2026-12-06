import contextlib
import http.server
import ipaddress
import json
import selectors
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, override

import pytest

from netrecon.collector import lan
from netrecon.collector.sources import neigh, ssdp
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR4 = ipaddress.ip_address("192.0.2.20")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://192.0.2.20:8008/ssdp/device-desc.xml\r\n"
            "ST: urn:dial-multiscreen-org:service:dial:1\r\n"
            "USN: uuid:1234::urn:dial-multiscreen-org:service:dial:1\r\n"
            "SERVER: Linux/5.15 UPnP/1.1\r\n"
            "\r\n",
            ssdp.SsdpResponse(
                address=ADDR4,
                location="http://192.0.2.20:8008/ssdp/device-desc.xml",
                usn="uuid:1234::urn:dial-multiscreen-org:service:dial:1",
                st="urn:dial-multiscreen-org:service:dial:1",
                server="Linux/5.15 UPnP/1.1",
            ),
        ),
        (
            "http/1.0 200 OK\n"
            "location:   http://192.0.2.20:8080/desc.xml  \n"
            "bad-header-without-colon\n"
            "\n"
            "LOCATION: http://192.0.2.99/ignored-body-line\n",
            ssdp.SsdpResponse(address=ADDR4, location="http://192.0.2.20:8080/desc.xml"),
        ),
        ("HTTP/1.1 404 Not Found\r\nLOCATION: http://192.0.2.20/desc.xml\r\n\r\n", None),
        ("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n", None),
        ("", None),
        ("garbage", None),
    ],
)
def test_parse_msearch_response(text: str, expected: ssdp.SsdpResponse | None) -> None:
    assert ssdp.parse_msearch_response(text, ADDR4) == expected


@pytest.mark.parametrize(
    ("xml_text", "expected"),
    [
        (
            '<?xml version="1.0"?>'
            '<root xmlns="urn:schemas-upnp-org:device-1-0">'
            "<device>"
            "<friendlyName>  Living Room TV </friendlyName>"
            "<manufacturer>Example Electronics</manufacturer>"
            "<modelName>OLED55</modelName>"
            "<modelNumber>OLED55-2026</modelNumber>"
            "</device>"
            "</root>",
            ssdp.DeviceDescription(
                friendly_name="Living Room TV",
                manufacturer="Example Electronics",
                model_name="OLED55",
                model_number="OLED55-2026",
            ),
        ),
        # Prefixed namespace.
        (
            '<upnp:root xmlns:upnp="urn:schemas-upnp-org:device-1-0">'
            "<upnp:device>"
            "<upnp:friendlyName>Media Box</upnp:friendlyName>"
            "<upnp:manufacturer>Example Corp</upnp:manufacturer>"
            "<upnp:modelName>Box1</upnp:modelName>"
            "</upnp:device>"
            "</upnp:root>",
            ssdp.DeviceDescription(friendly_name="Media Box", manufacturer="Example Corp", model_name="Box1"),
        ),
        # Unnamespaced XML and nested <deviceList> sub-devices ignored.
        (
            "<root>"
            "<device>"
            "<friendlyName>Gateway</friendlyName>"
            "<modelNumber>GW-100</modelNumber>"
            "<deviceList>"
            "<device>"
            "<friendlyName>WANDevice</friendlyName>"
            "<manufacturer>SubVendor</manufacturer>"
            "<modelName>SubModel</modelName>"
            "</device>"
            "</deviceList>"
            "</device>"
            "</root>",
            ssdp.DeviceDescription(friendly_name="Gateway", model_number="GW-100"),
        ),
        # Bytes input.
        (
            b"<root><device><friendlyName>Bytes Device</friendlyName></device></root>",
            ssdp.DeviceDescription(friendly_name="Bytes Device"),
        ),
        # Invalid / missing cases.
        ("", None),
        ("<root><notdevice/></root>", None),
        ("<other><device><friendlyName>X</friendlyName></device></other>", None),
        ("<root><device><unclosed></root>", None),
    ],
)
def test_parse_description_xml(xml_text: str | bytes, expected: ssdp.DeviceDescription | None) -> None:
    assert ssdp.parse_description_xml(xml_text) == expected


def test_parse_description_xml_rejects_oversized(caplog: pytest.LogCaptureFixture) -> None:
    oversized = "<root><device><friendlyName>" + ("A" * ssdp.MAX_XML_BYTES) + "</friendlyName></device></root>"
    assert ssdp.parse_description_xml(oversized) is None
    assert "exceeds" in caplog.text


@pytest.mark.parametrize(
    "payload",
    [
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<root><device><friendlyName>&xxe;</friendlyName></device></root>",
        '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
        "<root><device><friendlyName>&lol2;</friendlyName></device></root>",
    ],
)
def test_parse_description_xml_rejects_dtd_and_entities(payload: str, caplog: pytest.LogCaptureFixture) -> None:
    assert ssdp.parse_description_xml(payload) is None
    assert "DTD and entity declarations are not allowed" in caplog.text


@pytest.mark.parametrize(
    ("description", "expected"),
    [
        (
            ssdp.DeviceDescription(
                friendly_name="Living Room TV",
                manufacturer="Example Electronics",
                model_name="OLED55",
                model_number="OLED55-2026",
            ),
            (
                ("friendly_name", "Living Room TV"),
                ("manufacturer", "Example Electronics"),
                ("model", "OLED55"),
                ("model_number", "OLED55-2026"),
            ),
        ),
        # model_number equal to model_name (case-insensitively) is not duplicated.
        (
            ssdp.DeviceDescription(model_name="ModelX", model_number="modelx"),
            (("model", "ModelX"),),
        ),
        # model_number falls back to model when model_name is empty.
        (
            ssdp.DeviceDescription(manufacturer="Example", model_number="GW-100"),
            (("manufacturer", "Example"), ("model", "GW-100")),
        ),
        (ssdp.DeviceDescription(), ()),
    ],
)
def test_description_facts(description: ssdp.DeviceDescription, expected: tuple[tuple[str, str], ...]) -> None:
    assert ssdp.description_facts(description) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://192.0.2.20:8008/ssdp/device-desc.xml", "http://192.0.2.20:8008/ssdp/device-desc.xml"),
        ("  http://[2001:db8:0:1::30]:49152/desc.xml  ", "http://[2001:db8:0:1::30]:49152/desc.xml"),
        ("http://[fe80::14]:8080/desc.xml", "http://[fe80::14]:8080/desc.xml"),
        ("http://169.254.1.2:8080/desc.xml", "http://169.254.1.2:8080/desc.xml"),
        # Rejected schemes, hostnames, and non-LAN/special IPs.
        ("https://192.0.2.20:8443/desc.xml", None),
        ("file:///etc/passwd", None),
        ("http://device.local:8080/desc.xml", None),
        ("http://127.0.0.1:8000/desc.xml", None),
        ("http://[::1]:8000/desc.xml", None),
        ("http://239.255.255.250:1900/desc.xml", None),
        ("http://0.0.0.0:8080/desc.xml", None),
        ("http://198.51.100.10:8080/desc.xml", None),
        ("http://user:pass@192.0.2.20:8080/desc.xml", None),
        ("http://192.0.2.20:99999/desc.xml", None),
        ("", None),
    ],
)
def test_validate_location_url(url: str, expected: str | None) -> None:
    allowed = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8:0:1::/64"))
    assert ssdp.validate_location_url(url, allowed) == expected


@contextlib.contextmanager
def _http_server(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_fetch_description_bounds() -> None:
    release_slow = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        @override
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/ok.xml":
                body = b"<root><device><friendlyName>OK</friendlyName></device></root>"
                self.send_response(200)
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/ok.xml")
                self.end_headers()
            elif self.path == "/missing":
                self.send_response(404)
                self.end_headers()
            elif self.path == "/too-large-header":
                self.send_response(200)
                self.send_header("Content-Length", "1024")
                self.end_headers()
            elif self.path == "/too-large-stream":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * 200)
            elif self.path == "/slow":
                release_slow.wait(timeout=5)
                try:
                    self.send_response(200)
                    self.end_headers()
                except OSError:
                    pass

    try:
        with _http_server(Handler) as base:
            assert ssdp.fetch_description(f"{base}/ok.xml", timeout=5.0) == (
                "<root><device><friendlyName>OK</friendlyName></device></root>"
            )
            assert ssdp.fetch_description(f"{base}/redirect", timeout=5.0) is None
            assert ssdp.fetch_description(f"{base}/missing", timeout=5.0) is None
            assert ssdp.fetch_description(f"{base}/too-large-header", timeout=5.0, max_bytes=100) is None
            assert ssdp.fetch_description(f"{base}/too-large-stream", timeout=5.0, max_bytes=100) is None
            assert ssdp.fetch_description(f"{base}/slow", timeout=0.1) is None
            assert ssdp.fetch_description(f"{base}/ok.xml", timeout=0.0) is None
    finally:
        release_slow.set()


def test_parse_fixture(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    observations = ssdp.parse(read_fixture("ssdp.json"), SEEN)
    assert [(o.mac, str(o.address), o.facts) for o in observations] == [
        (
            "02:00:5e:00:00:01",
            "192.0.2.1",
            (
                ("friendly_name", "Example Gateway"),
                ("manufacturer", "Example Networks"),
                ("model", "EdgeRouter"),
                ("model_number", "ER-X"),
            ),
        ),
        (
            "02:00:5e:00:00:14",
            "192.0.2.20",
            (
                ("friendly_name", "Living Room TV"),
                ("manufacturer", "Example Electronics"),
                ("model", "OLED55"),
                ("model_number", "OLED55-2026"),
            ),
        ),
        ("02:00:5e:00:00:14", "fe80::14", ()),
        (
            "02:00:5e:00:00:19",
            "192.0.2.25",
            (
                ("friendly_name", "Lounge Cast"),
                ("manufacturer", "Example Inc."),
                ("model", "Cast Dongle"),
            ),
        ),
        ("02:00:5e:00:00:1e", "2001:db8:0:1::30", ()),
    ]
    assert all(o.source == "ssdp" and o.seen == SEEN for o in observations)
    assert "1 of 7 SSDP responses have no known MAC" in caplog.text


def test_parse_falls_back_to_known_macs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    known = {
        ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63",
        # The neighbour table wins over known.
        ipaddress.ip_address("192.0.2.25"): "02:00:5e:00:00:ff",
    }
    observations = ssdp.parse(read_fixture("ssdp.json"), SEEN, known)
    by_address = {str(o.address): o for o in observations}
    assert by_address["192.0.2.99"].mac == "02:00:5e:00:00:63"
    assert by_address["192.0.2.99"].facts == (
        ("friendly_name", "Unmapped Media Box"),
        ("manufacturer", "Example Media"),
        ("model", "StreamBox"),
    )
    assert by_address["192.0.2.25"].mac == "02:00:5e:00:00:19"
    assert "no known MAC" not in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n",
        "not json",
        "[]",
        '{"responses": {}}',
        '{"descriptions": []}',
        '{"neighbours": {}}',
    ],
)
def test_parse_empty_or_malformed_top_level(text: str) -> None:
    assert ssdp.parse(text, SEEN) == []


def test_parse_skips_malformed_entries(caplog: pytest.LogCaptureFixture) -> None:
    payload = {
        "responses": [
            "not-a-dict",
            {"address": 123, "raw": "HTTP/1.1 200 OK\r\n\r\n"},
            {"address": "not-an-ip", "raw": "HTTP/1.1 200 OK\r\n\r\n"},
            {
                "address": "192.0.2.20",
                "raw": "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20:8080/desc.xml\r\n\r\n",
            },
        ],
        "descriptions": {
            "http://192.0.2.20:8080/desc.xml": "<root><device><friendlyName>Good TV</friendlyName></device></root>",
            "http://192.0.2.21:8080/desc.xml": 123,
        },
        "neighbours": [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}],
    }
    [observation] = ssdp.parse(json.dumps(payload), SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.facts == (("friendly_name", "Good TV"),)
    assert "Skipping malformed SSDP response" in caplog.text
    assert "Skipping unparseable SSDP responder address" in caplog.text
    assert "Skipping malformed SSDP description entry" in caplog.text


def test_discover_without_addresses() -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=())
    with pytest.raises(ValueError, match="no IPv4 or IPv6 addresses"):
        ssdp.discover(link, timeout=1.0)


def test_discover_sends_multicast_and_collects_responses(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"), ipaddress.ip_interface("2001:db8:0:1::f8/64")),
    )
    created: list[Any] = []

    class FakeSocket:
        def __init__(self, family: int, sock_type: int, proto: int) -> None:
            self.family = family
            self.options: list[tuple[int, int, Any]] = []
            self.bound: Any = None
            self.sent: list[tuple[bytes, Any]] = []
            self.closed = False
            self.reply_sent = False
            created.append(self)

        def setsockopt(self, level: int, optname: int, value: Any) -> None:
            self.options.append((level, optname, value))

        def bind(self, address: Any) -> None:
            self.bound = address

        def setblocking(self, flag: bool) -> None:
            pass

        def sendto(self, data: bytes, address: Any) -> int:
            self.sent.append((data, address))
            return len(data)

        def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[Any, ...]]:
            if self.family == socket.AF_INET:
                return b"HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20:8080/desc.xml\r\n\r\n", ("192.0.2.20", 1900)
            return (
                b"HTTP/1.1 200 OK\r\nLOCATION: http://[fe80::14]:8080/desc.xml\r\n\r\n",
                ("fe80::14%eth1", 1900, 0, 7),
            )

        def close(self) -> None:
            self.closed = True

        def __enter__(self) -> FakeSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            self.close()

    class FakeSelector:
        def __init__(self) -> None:
            self.registered: list[FakeSocket] = []
            self.calls = 0
            self.closed = False

        def register(self, fileobj: FakeSocket, _events: int) -> None:
            self.registered.append(fileobj)

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            self.calls += 1
            if self.calls == 1:
                return [(type("Key", (), {"fileobj": sock})(), selectors.EVENT_READ) for sock in self.registered]
            return []

        def close(self) -> None:
            self.closed = True

        def __enter__(self) -> FakeSelector:
            return self

        def __exit__(self, *_exc: object) -> None:
            self.close()

    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(socket, "if_nametoindex", lambda _name: 7)
    monkeypatch.setattr(selectors, "DefaultSelector", FakeSelector)

    responses = ssdp.discover(link, timeout=2.0)
    assert len(responses) == 2
    assert responses[0][0] == ipaddress.ip_address("192.0.2.20")
    assert responses[1][0] == ipaddress.ip_address("fe80::14")
    assert all(sock.closed for sock in created)
    sock4, sock6 = created
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("192.0.2.248")) in sock4.options
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2) in sock4.options
    assert (socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, 7) in sock6.options
    assert (socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 2) in sock6.options
    assert len(sock4.sent) == len(ssdp.SEARCH_TARGETS)
    assert len(sock6.sent) == len(ssdp.SEARCH_TARGETS)


def test_run_deduplicates_and_filters_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    fetched: list[str] = []

    monkeypatch.setattr(
        ssdp,
        "discover",
        lambda interface, *, timeout: [
            (
                ipaddress.ip_address("192.0.2.20"),
                "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20:8080/desc.xml\r\n\r\n",
            ),
            # Duplicate LOCATION from the same device.
            (
                ipaddress.ip_address("192.0.2.20"),
                "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20:8080/desc.xml\r\n\r\n",
            ),
            # Disallowed loopback LOCATION (SSRF attempt) must not be fetched.
            (
                ipaddress.ip_address("192.0.2.21"),
                "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:8000/admin/\r\n\r\n",
            ),
        ],
    )

    def fake_fetch(url: str, *, timeout: float, max_bytes: int = ssdp.MAX_XML_BYTES, interface_name: str = "") -> str:
        fetched.append(url)
        return "<root><device><friendlyName>Living Room TV</friendlyName><modelName>OLED55</modelName></device></root>"

    monkeypatch.setattr(ssdp, "fetch_description", fake_fetch)
    monkeypatch.setattr(
        neigh,
        "run",
        lambda interface, *, timeout: json.dumps(
            [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}]
        ),
    )

    raw = ssdp.run(link, timeout=30.0)
    assert fetched == ["http://192.0.2.20:8080/desc.xml"]
    [observation] = ssdp.parse(raw, SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.facts == (("friendly_name", "Living Room TV"), ("model", "OLED55"))


def test_run_stops_fetching_when_timeout_budget_exhausted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    fetched: list[str] = []
    # deadline=10, discover budget check at t=1.0 -> 4.0, fetch check at t=8.0 -> 0.0 (reserve=5).
    ticks = iter([0.0, 1.0, 8.0, 8.0])

    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(
        ssdp,
        "discover",
        lambda interface, *, timeout: [
            (
                ipaddress.ip_address("192.0.2.20"),
                "HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.20:8080/desc.xml\r\n\r\n",
            )
        ],
    )

    def fake_fetch(url: str, **_kwargs: object) -> None:
        fetched.append(url)

    monkeypatch.setattr(ssdp, "fetch_description", fake_fetch)
    monkeypatch.setattr(neigh, "run", lambda interface, *, timeout: "[]")

    raw = ssdp.run(link, timeout=10.0)
    assert fetched == []
    assert json.loads(raw)["descriptions"] == {}
    assert "reached timeout budget" in caplog.text
