import ipaddress
import json
import socket
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest
from zeroconf import IPVersion, ServiceInfo, ServiceListener

from netrecon.collector import lan
from netrecon.collector.sources import mdns, neigh
from tests.fixtures import read_fixture

SEEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("properties", "expected"),
    [
        ({}, ()),
        ({b"model": b"MacBookPro18,3", b"fn": b"Living Room"}, (("model", "MacBookPro18,3"), ("fn", "Living Room"))),
        ({b"  Model ": b" AppleTV14,1 "}, (("model", "AppleTV14,1"),)),
        ({b"flag": None, b"empty": b"", b"blank": b"   ", b"": b"value"}, ()),
        ({b"bin": b"\xff\xfe", b"\xff": b"ok", b"good": b"val"}, (("good", "val"),)),
        ({b"fn": "Caf\u00e9 Speaker".encode()}, (("fn", "Caf\u00e9 Speaker"),)),
    ],
)
def test_decode_txt(properties: Mapping[bytes, bytes | None], expected: tuple[tuple[str, str], ...]) -> None:
    assert mdns.decode_txt(properties) == expected


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (
            mdns.MdnsRecord(
                service_type="_device-info._tcp.local.",
                hostname="Workstation.LOCAL.",
                txt=(("MODEL", "MacBookPro18,3"),),
            ),
            (("hostname", "workstation.local"), ("model", "MacBookPro18,3"), ("service", "_device-info._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_googlecast._tcp.local.",
                hostname="speaker.local.",
                txt=(("fn", "Living Room"), ("md", "Nest Audio"), ("id", "ignored")),
            ),
            (
                ("friendly_name", "Living Room"),
                ("hostname", "speaker.local"),
                ("model", "Nest Audio"),
                ("service", "_googlecast._tcp"),
            ),
        ),
        (
            mdns.MdnsRecord(
                service_type="_airplay._tcp.local.",
                txt=(("model", "AppleTV14,1"), ("manufacturer", "Apple")),
            ),
            (("manufacturer", "Apple"), ("model", "AppleTV14,1"), ("service", "_airplay._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_raop._tcp.local.",
                txt=(("model", "AudioAccessory5,1"), ("manufacturer", "Apple")),
            ),
            (("manufacturer", "Apple"), ("model", "AudioAccessory5,1"), ("service", "_raop._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_companion-link._tcp.local.",
                txt=(("rpMD", "iPhone16,1"),),
            ),
            (("model", "iPhone16,1"), ("service", "_companion-link._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_hap._tcp.local.",
                txt=(("md", "Smart Plug"),),
            ),
            (("model", "Smart Plug"), ("service", "_hap._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_homekit._tcp.local.",
                txt=(("md", "Hub"),),
            ),
            (("model", "Hub"), ("service", "_homekit._tcp")),
        ),
        (
            mdns.MdnsRecord(
                service_type="_ipp._tcp.local.",
                txt=(
                    ("ty", "Example Laser 400"),
                    ("product", "(Example Laser 400)"),
                    ("mdl", "Laser 400"),
                    ("usb_mdl", "Laser 400"),
                    ("mfg", "Example Corp"),
                    ("usb_mfg", "Example Corp"),
                ),
            ),
            (
                ("manufacturer", "Example Corp"),
                ("model", "Example Laser 400"),
                ("model", "Laser 400"),
                ("service", "_ipp._tcp"),
            ),
        ),
        # Partial records, as a passive sniffer produces from individual DNS records.
        (mdns.MdnsRecord(hostname="tablet.local."), (("hostname", "tablet.local"),)),
        (mdns.MdnsRecord(service_type="_ssh._tcp"), (("service", "_ssh._tcp"),)),
        (mdns.MdnsRecord(), ()),
    ],
)
def test_record_facts(record: mdns.MdnsRecord, expected: tuple[tuple[str, str], ...]) -> None:
    assert mdns.record_facts(record) == expected


def test_service_info_to_record() -> None:
    info = ServiceInfo(
        "_googlecast._tcp.local.",
        "Speaker._googlecast._tcp.local.",
        server="speaker.local.",
        addresses=[
            socket.inet_pton(socket.AF_INET, "192.0.2.25"),
            socket.inet_pton(socket.AF_INET6, "fe80::19"),
            socket.inet_pton(socket.AF_INET6, "fe80::19"),
            socket.inet_pton(socket.AF_INET, "0.0.0.0"),
        ],
        properties={b"fn": b"Living Room", b"flag": None},
    )
    record = mdns.service_info_to_record(info)
    assert record == mdns.MdnsRecord(
        service_type="_googlecast._tcp.local.",
        instance="Speaker._googlecast._tcp.local.",
        hostname="speaker.local.",
        addresses=(ipaddress.ip_address("192.0.2.25"), ipaddress.ip_address("fe80::19")),
        txt=(("fn", "Living Room"),),
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("192.0.2.25", ipaddress.ip_address("192.0.2.25")),
        ("fe80::19%eth1", ipaddress.ip_address("fe80::19")),
        ("0.0.0.0", None),
        ("::", None),
        ("not-an-ip", None),
    ],
)
def test_parse_address(text: str, expected: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> None:
    assert mdns._parse_address(text) == expected


def test_parse_fixture(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    observations = mdns.parse(read_fixture("mdns.json"), SEEN)
    assert [(o.mac, str(o.address), o.facts) for o in observations] == [
        (
            "02:00:5e:00:00:14",
            "192.0.2.20",
            (
                ("hostname", "workstation.local"),
                ("model", "MacBookPro18,3"),
                ("service", "_companion-link._tcp"),
                ("service", "_device-info._tcp"),
            ),
        ),
        ("02:00:5e:00:00:14", "2001:db8:0:1::20", ()),
        ("02:00:5e:00:00:14", "fe80::14", ()),
        (
            "02:00:5e:00:00:19",
            "192.0.2.25",
            (
                ("friendly_name", "Living Room"),
                ("hostname", "speaker.local"),
                ("model", "Nest Audio"),
                ("service", "_googlecast._tcp"),
            ),
        ),
        (
            "02:00:5e:00:00:1e",
            "2001:db8:0:1::30",
            (
                ("hostname", "printer.local"),
                ("manufacturer", "Example Corp"),
                ("model", "Example Laser 400"),
                ("service", "_ipp._tcp"),
            ),
        ),
    ]
    assert all(o.source == "mdns" and o.seen == SEEN for o in observations)
    assert "1 of 5 mDNS records have no known MAC" in caplog.text


def test_parse_falls_back_to_known_macs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    known = {
        ipaddress.ip_address("192.0.2.99"): "02:00:5e:00:00:63",
        # The neighbour table wins over known.
        ipaddress.ip_address("192.0.2.25"): "02:00:5e:00:00:ff",
    }
    observations = mdns.parse(read_fixture("mdns.json"), SEEN, known)
    by_address = {str(o.address): o for o in observations}
    assert by_address["192.0.2.99"].mac == "02:00:5e:00:00:63"
    assert by_address["192.0.2.99"].facts == (("hostname", "unmapped.local"), ("service", "_http._tcp"))
    assert by_address["192.0.2.25"].mac == "02:00:5e:00:00:19"
    assert "no known MAC" not in caplog.text


@pytest.mark.parametrize("text", ["", "   \n", "not json", "[]", '{"records": {}}', '{"neighbours": {}}'])
def test_parse_empty_or_malformed_top_level(text: str) -> None:
    assert mdns.parse(text, SEEN) == []


def test_parse_skips_malformed_record_entries(caplog: pytest.LogCaptureFixture) -> None:
    payload = {
        "records": [
            "not-a-dict",
            {"service_type": 123},
            {
                "service_type": "_http._tcp.local.",
                "instance": "Bad._http._tcp.local.",
                "hostname": "bad.local.",
                "addresses": [123, "nope", "0.0.0.0", "192.0.2.20", "192.0.2.20"],
                "txt": ["bad", ["k", 1], ["k", "v"]],
            },
        ],
        "neighbours": [{"dst": "192.0.2.20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}],
    }
    [observation] = mdns.parse(json.dumps(payload), SEEN)
    assert observation.mac == "02:00:5e:00:00:14"
    assert observation.address == ipaddress.ip_address("192.0.2.20")
    assert observation.facts == (("hostname", "bad.local"), ("service", "_http._tcp"))
    assert "Skipping malformed mDNS record" in caplog.text
    assert "Skipping non-string address" in caplog.text
    assert "Skipping unparseable address" in caplog.text
    assert "Skipping malformed TXT entry" in caplog.text


@pytest.mark.parametrize(
    ("addresses", "expected_interfaces", "expected_version"),
    [
        (
            ("192.0.2.248/24", "fe80::f8/64", "2001:db8:0:1::f8/64"),
            ["192.0.2.248", "2001:db8:0:1::f8"],
            IPVersion.All,
        ),
        (("192.0.2.248/24",), ["192.0.2.248"], IPVersion.V4Only),
        # The same address with two prefix lengths.
        (("2001:db8:0:1::f8/64", "2001:db8:0:1::f8/128"), ["2001:db8:0:1::f8"], IPVersion.V6Only),
        (("fe80::f8/64",), ["fe80::f8"], IPVersion.V6Only),
    ],
)
def test_zeroconf_interfaces(
    addresses: tuple[str, ...], expected_interfaces: list[str], expected_version: IPVersion
) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=tuple(ipaddress.ip_interface(a) for a in addresses),
    )
    assert mdns._zeroconf_interfaces(link) == (expected_interfaces, expected_version)


def test_zeroconf_interfaces_without_addresses() -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=())
    with pytest.raises(ValueError, match="no IPv4 or IPv6 addresses"):
        mdns._zeroconf_interfaces(link)


def test_run(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(ipaddress.ip_interface("192.0.2.248/24"), ipaddress.ip_interface("2001:db8:0:1::f8/64")),
    )
    events: list[str] = []
    browsed_types: list[str] = []
    resolved_info = ServiceInfo(
        "_googlecast._tcp.local.",
        "Speaker._googlecast._tcp.local.",
        server="speaker.local.",
        addresses=[socket.inet_pton(socket.AF_INET, "192.0.2.25")],
        properties={b"fn": b"Living Room", b"md": b"Nest Audio"},
    )

    class FakeZeroconf:
        def __init__(self, *, interfaces: list[str], ip_version: IPVersion) -> None:
            events.append(f"init:{','.join(interfaces)}:{ip_version.name}")

        def get_service_info(self, type_: str, name: str, *, timeout: int = 3000) -> ServiceInfo | None:
            events.append(f"resolve:{type_}:{name}")
            if name == "Speaker._googlecast._tcp.local.":
                return resolved_info
            return None

        def close(self) -> None:
            events.append("close")

    class FakeServiceTypes:
        @staticmethod
        def find(*, zc: Any, timeout: float) -> tuple[str, ...]:
            events.append("find_types")
            return ("_http._tcp.local.", "_googlecast._tcp.local.")

    class FakeBrowser:
        def __init__(self, zc: Any, types: list[str], *, listener: ServiceListener) -> None:
            browsed_types.extend(types)
            listener.add_service(zc, "_googlecast._tcp.local.", "Speaker._googlecast._tcp.local.")
            listener.update_service(zc, "_http._tcp.local.", "Missing._http._tcp.local.")
            listener.remove_service(zc, "_http._tcp.local.", "Missing._http._tcp.local.")

        def cancel(self) -> None:
            events.append("cancel_browser")

    monkeypatch.setattr(mdns, "Zeroconf", FakeZeroconf)
    monkeypatch.setattr(mdns, "ZeroconfServiceTypes", FakeServiceTypes)
    monkeypatch.setattr(mdns, "ServiceBrowser", FakeBrowser)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(
        neigh,
        "run",
        lambda interface, *, timeout: json.dumps(
            [{"dst": "192.0.2.25", "lladdr": "02:00:5e:00:00:19", "state": ["REACHABLE"]}]
        ),
    )

    raw = mdns.run(link, timeout=30.0)
    assert "_http._tcp.local." in browsed_types
    for seed in mdns.SEED_SERVICE_TYPES:
        assert seed in browsed_types
    assert events == [
        "init:192.0.2.248,2001:db8:0:1::f8:All",
        "find_types",
        "cancel_browser",
        "resolve:_googlecast._tcp.local.:Speaker._googlecast._tcp.local.",
        "resolve:_http._tcp.local.:Missing._http._tcp.local.",
        "close",
    ]

    [observation] = mdns.parse(raw, SEEN)
    assert observation.mac == "02:00:5e:00:00:19"
    assert observation.address == ipaddress.ip_address("192.0.2.25")
    assert observation.facts == (
        ("friendly_name", "Living Room"),
        ("hostname", "speaker.local"),
        ("model", "Nest Audio"),
        ("service", "_googlecast._tcp"),
    )


def test_run_stops_resolving_when_timeout_budget_exhausted(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    closed = False
    resolved: list[str] = []
    # Advance monotonic clock past the resolve reserve as soon as resolving starts.
    ticks = iter([0.0, 1.0, 2.0, 20.0, 20.0])

    class FakeZeroconf:
        def __init__(self, *, interfaces: list[str], ip_version: IPVersion) -> None:
            pass

        def get_service_info(self, type_: str, name: str, *, timeout: int = 3000) -> ServiceInfo | None:
            resolved.append(name)
            return None

        def close(self) -> None:
            nonlocal closed
            closed = True

    class FakeServiceTypes:
        @staticmethod
        def find(*, zc: Any, timeout: float) -> tuple[str, ...]:
            return ()

    class FakeBrowser:
        def __init__(self, zc: Any, types: list[str], *, listener: ServiceListener) -> None:
            listener.add_service(zc, "_http._tcp.local.", "One._http._tcp.local.")

        def cancel(self) -> None:
            pass

    monkeypatch.setattr(mdns, "Zeroconf", FakeZeroconf)
    monkeypatch.setattr(mdns, "ZeroconfServiceTypes", FakeServiceTypes)
    monkeypatch.setattr(mdns, "ServiceBrowser", FakeBrowser)
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    monkeypatch.setattr(neigh, "run", lambda interface, *, timeout: "[]")

    raw = mdns.run(link, timeout=10.0)
    assert closed
    assert resolved == []
    assert json.loads(raw) == {"records": [], "neighbours": []}
    assert "reached timeout budget" in caplog.text


def test_run_closes_zeroconf_and_browser_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    cleaned: list[str] = []

    class FakeZeroconf:
        def __init__(self, *, interfaces: list[str], ip_version: IPVersion) -> None:
            pass

        def close(self) -> None:
            cleaned.append("close")

    class FakeServiceTypes:
        @staticmethod
        def find(*, zc: Any, timeout: float) -> tuple[str, ...]:
            return ()

    class FakeBrowser:
        def __init__(self, zc: Any, types: list[str], *, listener: ServiceListener) -> None:
            pass

        def cancel(self) -> None:
            cleaned.append("cancel")

    def boom(_seconds: float) -> None:
        raise RuntimeError("interrupted")

    monkeypatch.setattr(mdns, "Zeroconf", FakeZeroconf)
    monkeypatch.setattr(mdns, "ZeroconfServiceTypes", FakeServiceTypes)
    monkeypatch.setattr(mdns, "ServiceBrowser", FakeBrowser)
    monkeypatch.setattr(time, "sleep", boom)

    with pytest.raises(RuntimeError, match="interrupted"):
        mdns.run(link, timeout=30.0)
    assert cleaned == ["cancel", "close"]


def test_browse(monkeypatch: pytest.MonkeyPatch) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))
    service_type = "_example._tcp.local."
    found = ServiceInfo(service_type, f"One.{service_type}", port=40001)
    calls: list[str] = []

    class FakeZeroconf:
        def __init__(self, *, interfaces: list[str], ip_version: IPVersion) -> None:
            assert interfaces == ["192.0.2.248"]

        def get_service_info(self, type_: str, name: str, *, timeout: int = 3000) -> ServiceInfo | None:
            return found if name == found.name else None

        def close(self) -> None:
            calls.append("close")

    class FakeBrowser:
        def __init__(self, zc: Any, types: list[str], *, listener: ServiceListener) -> None:
            assert types == [service_type]
            listener.add_service(zc, service_type, found.name)
            listener.add_service(zc, service_type, f"Two.{service_type}")

        def cancel(self) -> None:
            calls.append("cancel")

    monkeypatch.setattr(mdns, "Zeroconf", FakeZeroconf)
    monkeypatch.setattr(mdns, "ServiceBrowser", FakeBrowser)
    monkeypatch.setattr(time, "sleep", lambda seconds: calls.append(f"sleep {seconds}"))
    assert mdns.browse(link, service_type, window=2.0) == [found]
    assert calls == ["sleep 2.0", "cancel", "close"]
