import ipaddress
import json
import selectors
import socket
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from netrecon.collector import lan, xmlfetch
from netrecon.collector.sources import neigh, wsd
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
ADDR4 = ipaddress.ip_address("192.0.2.20")


def _probe_matches_xml(endpoint: str, xaddrs: str, types: str = "wsdp:Device pub:Computer") -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        ' xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        "<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>"
        f"<wsa:EndpointReference><wsa:Address>{endpoint}</wsa:Address></wsa:EndpointReference>"
        f"<wsd:Types>{types}</wsd:Types>"
        f"<wsd:XAddrs>{xaddrs}</wsd:XAddrs>"
        "</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>"
    )


def test_build_probe_packet() -> None:
    packet = wsd.build_probe_packet(message_id="urn:uuid:11111111-1111-1111-1111-111111111111")
    root = xmlfetch.parse_xml(packet)
    assert root is not None
    assert xmlfetch.local_name(root.tag) == "Envelope"
    header = wsd._find_child(root, "Header")
    body = wsd._find_child(root, "Body")
    assert header is not None
    assert body is not None
    assert wsd._child_text(header, "Action") == "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
    assert wsd._child_text(header, "MessageID") == "urn:uuid:11111111-1111-1111-1111-111111111111"
    assert wsd._child_text(header, "To") == "urn:schemas-xmlsoap-org:ws:2005:04:discovery"
    assert wsd._find_child(body, "Probe") is not None


def test_build_probe_packet_generates_uuid_message_id() -> None:
    packet = wsd.build_probe_packet()
    root = xmlfetch.parse_xml(packet)
    assert root is not None
    header = wsd._find_child(root, "Header")
    assert header is not None
    assert wsd._child_text(header, "MessageID").startswith("urn:uuid:")


def test_build_get_request() -> None:
    endpoint = "urn:uuid:00000000-0000-0000-0000-000000000014"
    packet = wsd.build_get_request(endpoint, message_id="urn:uuid:22222222-2222-2222-2222-222222222222")
    root = xmlfetch.parse_xml(packet)
    assert root is not None
    header = wsd._find_child(root, "Header")
    body = wsd._find_child(root, "Body")
    assert header is not None
    assert body is not None
    assert wsd._child_text(header, "Action") == "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
    assert wsd._child_text(header, "MessageID") == "urn:uuid:22222222-2222-2222-2222-222222222222"
    # wsa:To must be the urn:uuid endpoint address, not an HTTP URL.
    assert wsd._child_text(header, "To") == endpoint
    reply_to = wsd._find_child(header, "ReplyTo")
    assert reply_to is not None
    assert wsd._child_text(reply_to, "Address") == "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
    assert list(body) == []


def test_build_get_request_escapes_special_characters() -> None:
    endpoint = "urn:example:a&b<c>"
    packet = wsd.build_get_request(endpoint)
    root = xmlfetch.parse_xml(packet)
    assert root is not None
    header = wsd._find_child(root, "Header")
    assert header is not None
    assert wsd._child_text(header, "To") == endpoint


@pytest.mark.parametrize(
    ("xml_text", "expected"),
    [
        # WS-Discovery 2005/04 with multiple XAddrs and Types.
        (
            _probe_matches_xml(
                "urn:uuid:00000000-0000-0000-0000-000000000014",
                "http://192.0.2.20:5357/ep1 http://[fe80::14]:5357/ep1",
                "wsdp:Device pub:Computer",
            ),
            [
                wsd.ProbeMatch(
                    address=ADDR4,
                    endpoint_address="urn:uuid:00000000-0000-0000-0000-000000000014",
                    types=("wsdp:Device", "pub:Computer"),
                    xaddrs=("http://192.0.2.20:5357/ep1", "http://[fe80::14]:5357/ep1"),
                )
            ],
        ),
        # WS-Discovery 2009/01 (OASIS namespaces) and multiple ProbeMatch elements.
        (
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
            ' xmlns:a="http://www.w3.org/2005/08/addressing"'
            ' xmlns:d="http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01">'
            "<s:Body><d:ProbeMatches>"
            "<d:ProbeMatch>"
            "<a:EndpointReference><a:Address>urn:uuid:1</a:Address></a:EndpointReference>"
            "<d:XAddrs>http://192.0.2.20:5357/1</d:XAddrs>"
            "</d:ProbeMatch>"
            "<d:ProbeMatch>"
            "<a:EndpointReference><a:Address>urn:uuid:2</a:Address></a:EndpointReference>"
            "<d:Types>wprt:PrintDeviceType</d:Types>"
            "<d:XAddrs>http://192.0.2.20:5357/2</d:XAddrs>"
            "</d:ProbeMatch>"
            "</d:ProbeMatches></s:Body></s:Envelope>",
            [
                wsd.ProbeMatch(
                    address=ADDR4,
                    endpoint_address="urn:uuid:1",
                    types=(),
                    xaddrs=("http://192.0.2.20:5357/1",),
                ),
                wsd.ProbeMatch(
                    address=ADDR4,
                    endpoint_address="urn:uuid:2",
                    types=("wprt:PrintDeviceType",),
                    xaddrs=("http://192.0.2.20:5357/2",),
                ),
            ],
        ),
        # Bytes input.
        (
            b"<Envelope><Body><ProbeMatches><ProbeMatch>"
            b"<EndpointReference><Address>urn:uuid:3</Address></EndpointReference>"
            b"</ProbeMatch></ProbeMatches></Body></Envelope>",
            [wsd.ProbeMatch(address=ADDR4, endpoint_address="urn:uuid:3")],
        ),
        # Non-ProbeMatches SOAP or malformed XML.
        ("", []),
        ("<Envelope><Body><Hello/></Body></Envelope>", []),
        ("<Envelope/>", []),
        ("<Other/>", []),
        ("<Envelope><Body><unclosed></Envelope>", []),
    ],
)
def test_parse_probe_matches(xml_text: str | bytes, expected: list[wsd.ProbeMatch]) -> None:
    assert wsd.parse_probe_matches(xml_text, ADDR4) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("DESK-PC/Workgroup:WORKGROUP", ("DESK-PC", "WORKGROUP", "")),
        ("LAPTOP-01/Domain:corp.example", ("LAPTOP-01", "", "corp.example")),
        ("  DESK-PC / workgroup: HOMEGROUP ", ("DESK-PC", "HOMEGROUP", "")),
        ("SERVER-02/DOMAIN:ad.example", ("SERVER-02", "", "ad.example")),
        ("BARE-HOST", ("BARE-HOST", "", "")),
        ("DESK-PC/Workgroup:", ("DESK-PC", "", "")),
        ("DESK-PC/Other:value", ("DESK-PC", "", "")),
        ("", ("", "", "")),
        ("   ", ("", "", "")),
    ],
)
def test_parse_computer(text: str, expected: tuple[str, str, str]) -> None:
    assert wsd.parse_computer(text) == expected


@pytest.mark.parametrize(
    ("xml_text", "expected"),
    [
        # Windows host with pub:Computer under Relationship/Host plus ThisModel and ThisDevice.
        (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
            ' xmlns:wsx="http://schemas.xmlsoap.org/ws/2004/09/mex"'
            ' xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"'
            ' xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">'
            "<soap:Body><wsx:Metadata>"
            "<wsx:MetadataSection><wsdp:ThisModel>"
            "<wsdp:Manufacturer>Example Systems</wsdp:Manufacturer>"
            "<wsdp:ModelName>Tower</wsdp:ModelName>"
            "<wsdp:ModelNumber>T-100</wsdp:ModelNumber>"
            "</wsdp:ThisModel></wsx:MetadataSection>"
            "<wsx:MetadataSection><wsdp:ThisDevice>"
            "<wsdp:FriendlyName>Study PC</wsdp:FriendlyName>"
            "</wsdp:ThisDevice></wsx:MetadataSection>"
            "<wsx:MetadataSection><wsdp:Relationship>"
            "<wsdp:Host><pub:Computer>DESK-PC/Workgroup:WORKGROUP</pub:Computer></wsdp:Host>"
            "</wsdp:Relationship></wsx:MetadataSection>"
            "</wsx:Metadata></soap:Body></soap:Envelope>",
            wsd.DeviceMetadata(
                computer_name="DESK-PC",
                workgroup="WORKGROUP",
                friendly_name="Study PC",
                manufacturer="Example Systems",
                model_name="Tower",
                model_number="T-100",
            ),
        ),
        # Fallback to Relationship/Hosted when Host has no pub:Computer.
        (
            "<Envelope><Body><Metadata><MetadataSection><Relationship>"
            "<Hosted><Computer>HOSTED-PC/Domain:corp.example</Computer></Hosted>"
            "</Relationship></MetadataSection></Metadata></Body></Envelope>",
            wsd.DeviceMetadata(computer_name="HOSTED-PC", domain="corp.example"),
        ),
        # Printer with only ThisDevice and ThisModel (bytes input).
        (
            b"<Envelope><Body><Metadata>"
            b"<MetadataSection><ThisDevice><FriendlyName>Office Printer</FriendlyName></ThisDevice></MetadataSection>"
            b"<MetadataSection><ThisModel><Manufacturer>Example Print</Manufacturer>"
            b"<ModelName>Laser 400</ModelName></ThisModel></MetadataSection>"
            b"</Metadata></Body></Envelope>",
            wsd.DeviceMetadata(
                friendly_name="Office Printer",
                manufacturer="Example Print",
                model_name="Laser 400",
            ),
        ),
        # SOAP Fault on HTTP 200 -> None.
        (
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            "<s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code></s:Fault></s:Body>"
            "</s:Envelope>",
            None,
        ),
        # DTD / entity declaration rejected.
        (
            '<!DOCTYPE Envelope [<!ENTITY xxe "bad">]><Envelope><Body><Metadata/></Body></Envelope>',
            None,
        ),
        # Invalid / missing cases.
        ("", None),
        ("<Other><Body><Metadata/></Body></Other>", None),
        ("<Envelope/>", None),
        ("<Envelope><Body><unclosed></Envelope>", None),
    ],
)
def test_parse_metadata_xml(xml_text: str | bytes, expected: wsd.DeviceMetadata | None) -> None:
    assert wsd.parse_metadata_xml(xml_text) == expected


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        (
            wsd.DeviceMetadata(
                computer_name="DESK-PC",
                workgroup="WORKGROUP",
                friendly_name="Study PC",
                manufacturer="Example Systems",
                model_name="Tower",
                model_number="T-100",
            ),
            (
                ("friendly_name", "Study PC"),
                ("hostname", "DESK-PC"),
                ("manufacturer", "Example Systems"),
                ("model", "Tower"),
                ("model_number", "T-100"),
                ("workgroup", "WORKGROUP"),
            ),
        ),
        (
            wsd.DeviceMetadata(computer_name="LAPTOP-01", domain="corp.example"),
            (("domain", "corp.example"), ("hostname", "LAPTOP-01")),
        ),
        # model_number equal to model_name (case-insensitively) is not duplicated.
        (
            wsd.DeviceMetadata(model_name="ModelX", model_number="modelx"),
            (("model", "ModelX"),),
        ),
        # model_number falls back to model when model_name is empty.
        (
            wsd.DeviceMetadata(manufacturer="Example", model_number="LJ-400"),
            (("manufacturer", "Example"), ("model", "LJ-400")),
        ),
        (wsd.DeviceMetadata(), ()),
    ],
)
def test_metadata_facts(metadata: wsd.DeviceMetadata, expected: tuple[tuple[str, str], ...]) -> None:
    assert wsd.metadata_facts(metadata) == expected


def test_parse_fixture(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    observations = wsd.parse(read_fixture("wsd.json"), SEEN)
    assert [(o.mac, str(o.address), o.facts) for o in observations] == [
        (
            "02:00:5e:00:00:14",
            "192.0.2.20",
            (
                ("friendly_name", "Study PC"),
                ("hostname", "DESK-PC"),
                ("manufacturer", "Example Systems"),
                ("model", "Desktop Tower"),
                ("workgroup", "WORKGROUP"),
            ),
        ),
        ("02:00:5e:00:00:14", "fe80::14", ()),
        (
            "02:00:5e:00:00:19",
            "192.0.2.25",
            (
                ("domain", "corp.example"),
                ("hostname", "LAPTOP-01"),
            ),
        ),
        (
            "02:00:5e:00:00:1e",
            "192.0.2.30",
            (
                ("friendly_name", "Office Printer"),
                ("manufacturer", "Example Print Co"),
                ("model", "LaserJet Example"),
                ("model_number", "LJ-400"),
            ),
        ),
        ("02:00:5e:00:00:28", "2001:db8:0:1::40", ()),
    ]
    assert all(o.source == "wsd" and o.seen == SEEN for o in observations)
    assert "1 of 6 WSD responses have no known MAC" in caplog.text


def test_parse_falls_back_to_known_macs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    known = {
        ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63",
        # The neighbour table wins over known.
        ipaddress.ip_address("192.0.2.25"): "02:00:5e:00:00:ff",
    }
    observations = wsd.parse(read_fixture("wsd.json"), SEEN, known)
    by_address = {str(o.address): o for o in observations}
    assert by_address["192.0.2.99"].mac == "02:00:5e:00:00:63"
    assert by_address["192.0.2.99"].facts == (
        ("hostname", "UNMAPPED-PC"),
        ("workgroup", "WORKGROUP"),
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
        '{"metadata": []}',
        '{"neighbours": {}}',
    ],
)
def test_parse_empty_or_malformed_top_level(text: str) -> None:
    assert wsd.parse(text, SEEN) == []


def test_parse_skips_malformed_entries(caplog: pytest.LogCaptureFixture) -> None:
    payload = {
        "responses": [
            "not-a-dict",
            {"address": 123, "raw": "<Envelope/>"},
            {"address": "not-an-ip", "raw": "<Envelope/>"},
            {
                "address": "192.0.2.20",
                "raw": _probe_matches_xml(
                    "urn:uuid:00000000-0000-0000-0000-000000000014",
                    "http://192.0.2.20:5357/ep",
                ),
            },
        ],
        "metadata": {
            "urn:uuid:00000000-0000-0000-0000-000000000014": (
                "<Envelope><Body><Metadata><MetadataSection>"
                "<ThisDevice><FriendlyName>Good PC</FriendlyName></ThisDevice>"
                "</MetadataSection></Metadata></Body></Envelope>"
            ),
            "urn:uuid:bad": 123,
        },
        "neighbours": [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}],
    }
    [observation] = wsd.parse(json.dumps(payload), SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.facts == (("friendly_name", "Good PC"),)
    assert "Skipping malformed WSD response" in caplog.text
    assert "Skipping unparseable WSD responder address" in caplog.text
    assert "Skipping malformed WSD metadata entry" in caplog.text


def test_discover_without_addresses() -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=())
    with pytest.raises(ValueError, match="no IPv4 or IPv6 addresses"):
        wsd.discover(link, timeout=1.0)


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
                return b"<Envelope/>", ("192.0.2.20", 3702)
            return b"<Envelope/>", ("fe80::14%eth1", 3702, 0, 7)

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

    responses = wsd.discover(link, timeout=2.0)
    assert len(responses) == 2
    assert responses[0][0] == ipaddress.ip_address("192.0.2.20")
    assert responses[1][0] == ipaddress.ip_address("fe80::14")
    assert all(sock.closed for sock in created)
    sock4, sock6 = created
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("192.0.2.248")) in sock4.options
    assert (socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2) in sock4.options
    assert (socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, 7) in sock6.options
    assert (socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 2) in sock6.options
    # The Probe goes out twice, with the same MessageID.
    assert [address for _data, address in sock4.sent] == [(wsd.WSD_MULTICAST_V4, wsd.WSD_PORT)] * 2
    assert sock4.sent[0][0] == sock4.sent[1][0]
    assert [address for _data, address in sock6.sent] == [(wsd.WSD_MULTICAST_V6, wsd.WSD_PORT, 0, 7)] * 2
    assert sock6.sent[0][0] == sock6.sent[1][0]


def test_discover_stops_at_max_responses(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))

    class FloodSocket:
        def __init__(self, *_args: object) -> None:
            pass

        def setsockopt(self, *_args: object) -> None:
            pass

        def bind(self, _address: object) -> None:
            pass

        def setblocking(self, _flag: bool) -> None:
            pass

        def sendto(self, data: bytes, _address: object) -> int:
            return len(data)

        def recvfrom(self, _bufsize: int) -> tuple[bytes, tuple[str, int]]:
            return b"<Envelope/>", ("192.0.2.20", 3702)

        def __enter__(self) -> FloodSocket:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    class AlwaysReady:
        def __init__(self) -> None:
            self.sock: Any = None

        def register(self, fileobj: Any, _events: int) -> None:
            self.sock = fileobj

        def select(self, timeout: float | None = None) -> list[tuple[Any, int]]:
            return [(type("Key", (), {"fileobj": self.sock})(), selectors.EVENT_READ)]

        def __enter__(self) -> AlwaysReady:
            return self

        def __exit__(self, *_exc: object) -> None:
            pass

    monkeypatch.setattr(socket, "socket", FloodSocket)
    monkeypatch.setattr(selectors, "DefaultSelector", AlwaysReady)
    monkeypatch.setattr(wsd, "MAX_RESPONSES", 5)

    assert len(wsd.discover(link, timeout=60.0)) == 5
    assert "stopped at 5 responses" in caplog.text


def test_run_filters_urls_uses_urn_to_and_falls_back_across_xaddrs(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
    )
    endpoint = "urn:uuid:00000000-0000-0000-0000-000000000014"
    calls: list[tuple[str, dict[str, Any]]] = []

    monkeypatch.setattr(
        wsd,
        "discover",
        lambda interface, *, timeout: [
            # Valid endpoint with two XAddrs: first fails, second succeeds; third should not be tried.
            (
                ipaddress.ip_address("192.0.2.20"),
                _probe_matches_xml(
                    endpoint,
                    "http://[fe80::14]:5357/ep http://192.0.2.20:5357/ep http://192.0.2.20:5358/unused",
                ),
            ),
            # Duplicate endpoint from the same device over IPv6; already-seen URLs are deduplicated.
            (
                ipaddress.ip_address("fe80::14"),
                _probe_matches_xml(endpoint, "http://192.0.2.20:5357/ep"),
            ),
            # SSRF attempt to loopback must not be fetched.
            (
                ipaddress.ip_address("192.0.2.21"),
                _probe_matches_xml("urn:uuid:ssrf", "http://127.0.0.1:8000/admin/"),
            ),
            # Control character in endpoint address must be rejected.
            (
                ipaddress.ip_address("192.0.2.22"),
                _probe_matches_xml("urn:uuid:bad\naddr", "http://192.0.2.22:5357/ep"),
            ),
            # Oversized endpoint address must be rejected.
            (
                ipaddress.ip_address("192.0.2.23"),
                _probe_matches_xml("urn:uuid:" + "a" * 300, "http://192.0.2.23:5357/ep"),
            ),
        ],
    )

    def fake_fetch(url: str, **kwargs: Any) -> str | None:
        calls.append((url, kwargs))
        if url == "http://[fe80::14]:5357/ep":
            return None
        return (
            "<Envelope><Body><Metadata><MetadataSection><Relationship>"
            "<Host><Computer>DESK-PC/Workgroup:WORKGROUP</Computer></Host>"
            "</Relationship></MetadataSection></Metadata></Body></Envelope>"
        )

    monkeypatch.setattr(xmlfetch, "fetch", fake_fetch)
    monkeypatch.setattr(
        neigh,
        "run",
        lambda interface, *, timeout: json.dumps(
            [
                {"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]},
                {"dst": "fe80::14", "lladdr": "02:00:5e:00:00:14", "state": ["STALE"]},
            ]
        ),
    )

    raw = wsd.run(link, timeout=30.0)
    assert [url for url, _ in calls] == ["http://[fe80::14]:5357/ep", "http://192.0.2.20:5357/ep"]
    for _url, kwargs in calls:
        assert kwargs["method"] == "POST"
        assert kwargs["interface_name"] == "eth1"
        assert kwargs["headers"] == {"Content-Type": "application/soap+xml; charset=utf-8"}
        body_root = xmlfetch.parse_xml(kwargs["body"])
        assert body_root is not None
        header = wsd._find_child(body_root, "Header")
        assert header is not None
        assert wsd._child_text(header, "To") == endpoint

    observations = wsd.parse(raw, SEEN)
    assert [(o.mac, str(o.address), o.facts) for o in observations] == [
        ("02:00:5e:00:00:14", "192.0.2.20", (("hostname", "DESK-PC"), ("workgroup", "WORKGROUP"))),
        ("02:00:5e:00:00:14", "fe80::14", ()),
    ]


def test_run_caps_at_max_endpoints(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    fetched: list[str] = []

    monkeypatch.setattr(wsd, "MAX_ENDPOINTS", 2)
    monkeypatch.setattr(
        wsd,
        "discover",
        lambda interface, *, timeout: [
            (
                ipaddress.ip_address(f"192.0.2.{i}"),
                _probe_matches_xml(f"urn:uuid:00000000-0000-0000-0000-00000000000{i}", f"http://192.0.2.{i}:5357/ep"),
            )
            for i in range(1, 5)
        ],
    )

    def fake_fetch(url: str, **_kwargs: object) -> str:
        fetched.append(url)
        return "<Envelope><Body><Metadata/></Body></Envelope>"

    monkeypatch.setattr(xmlfetch, "fetch", fake_fetch)
    monkeypatch.setattr(neigh, "run", lambda interface, *, timeout: "[]")

    wsd.run(link, timeout=30.0)
    assert fetched == ["http://192.0.2.1:5357/ep", "http://192.0.2.2:5357/ep"]
    assert "more than 2 endpoints; fetching the first 2" in caplog.text


def test_run_stops_fetching_when_timeout_budget_exhausted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    fetched: list[str] = []
    # deadline=10, discover budget check at t=1.0 -> 4.0, fetch check at t=8.0 -> 0.0 (reserve=5).
    ticks = iter([0.0, 1.0, 8.0, 8.0])

    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(
        wsd,
        "discover",
        lambda interface, *, timeout: [
            (
                ipaddress.ip_address("192.0.2.20"),
                _probe_matches_xml("urn:uuid:00000000-0000-0000-0000-000000000014", "http://192.0.2.20:5357/ep"),
            )
        ],
    )

    def fake_fetch(url: str, **_kwargs: object) -> None:
        fetched.append(url)

    monkeypatch.setattr(xmlfetch, "fetch", fake_fetch)
    monkeypatch.setattr(neigh, "run", lambda interface, *, timeout: "[]")

    raw = wsd.run(link, timeout=10.0)
    assert fetched == []
    assert json.loads(raw)["metadata"] == {}
    assert "out of time" in caplog.text
