import http.server
import ipaddress
import socket
import threading
import time
from typing import override

import pytest

from netrecon.collector import xmlfetch
from tests.collector.fakes import http_server


def test_parse_xml() -> None:
    root = xmlfetch.parse_xml(b'<root xmlns="urn:example"><a>1</a></root>')
    assert root is not None
    assert xmlfetch.local_name(root.tag) == "root"
    assert xmlfetch.parse_xml("") is None
    assert xmlfetch.parse_xml("<root>") is None


def test_parse_xml_rejects_oversized(caplog: pytest.LogCaptureFixture) -> None:
    oversized = "<root>" + ("A" * xmlfetch.MAX_XML_BYTES) + "</root>"
    assert xmlfetch.parse_xml(oversized) is None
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
def test_parse_xml_rejects_dtd_and_entities(payload: str, caplog: pytest.LogCaptureFixture) -> None:
    assert xmlfetch.parse_xml(payload) is None
    assert "DTD or entity declaration" in caplog.text


def test_parse_xml_allow_empty_doctype(caplog: pytest.LogCaptureFixture) -> None:
    empty_dtd = '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun/>'
    assert xmlfetch.parse_xml(empty_dtd) is None
    root = xmlfetch.parse_xml(empty_dtd, allow_empty_doctype=True)
    assert root is not None
    assert xmlfetch.local_name(root.tag) == "nmaprun"

    # External IDs and internal subsets remain rejected even with allow_empty_doctype=True.
    for payload in (
        '<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://192.0.2.1/a.dtd"><foo/>',
        '<?xml version="1.0"?><!DOCTYPE foo PUBLIC "-//W3C//DTD//EN" "http://192.0.2.1/a.dtd"><foo/>',
        '<?xml version="1.0"?><!DOCTYPE foo [<!ELEMENT foo ANY>]><foo/>',
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
    ):
        caplog.clear()
        assert xmlfetch.parse_xml(payload, allow_empty_doctype=True) is None
        assert "DTD or entity declaration" in caplog.text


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
def test_validate_url(url: str, expected: str | None) -> None:
    allowed = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8:0:1::/64"))
    assert xmlfetch.validate_url(url, allowed) == expected


def test_fetch_bounds() -> None:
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
        with http_server(Handler) as base:
            assert xmlfetch.fetch(f"{base}/ok.xml", timeout=5.0) == (
                "<root><device><friendlyName>OK</friendlyName></device></root>"
            )
            assert xmlfetch.fetch(f"{base}/redirect", timeout=5.0) is None
            assert xmlfetch.fetch(f"{base}/missing", timeout=5.0) is None
            assert xmlfetch.fetch(f"{base}/too-large-header", timeout=5.0, max_bytes=100) is None
            assert xmlfetch.fetch(f"{base}/too-large-stream", timeout=5.0, max_bytes=100) is None
            assert xmlfetch.fetch(f"{base}/slow", timeout=0.1) is None
            assert xmlfetch.fetch(f"{base}/ok.xml", timeout=0.0) is None
    finally:
        release_slow.set()


def test_fetch_stops_a_trickling_device_at_the_deadline() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def trickle() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n")
            while not stop.is_set():
                try:
                    conn.sendall(b"x")
                except OSError:
                    return
                time.sleep(0.05)

    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        assert xmlfetch.fetch(f"http://127.0.0.1:{listener.getsockname()[1]}/d.xml", timeout=0.5) is None
        assert time.monotonic() - started < 2.0
    finally:
        stop.set()
        thread.join(timeout=5)
        listener.close()


def test_fetch_post() -> None:
    received: list[tuple[bytes, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        @override
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            received.append((self.rfile.read(length), self.headers["Content-Type"]))
            body = b"<ok/>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with http_server(Handler) as base:
        result = xmlfetch.fetch(
            f"{base}/get",
            timeout=5.0,
            method="POST",
            body=b"<req/>",
            headers={"Content-Type": "application/soap+xml"},
        )
    assert result == "<ok/>"
    assert received == [(b"<req/>", "application/soap+xml")]


@pytest.mark.parametrize(
    ("hostname", "port", "expected"),
    [
        ("192.0.2.20", None, ("192.0.2.20", "192.0.2.20")),
        ("192.0.2.20", 5357, ("192.0.2.20", "192.0.2.20:5357")),
        ("2001:db8::20", 5357, ("2001:db8::20", "[2001:db8::20]:5357")),
        # Only the connection needs the zone.
        ("fe80::20", None, ("fe80::20%eth1", "[fe80::20]")),
    ],
)
def test_connect_and_header_hosts(hostname: str, port: int | None, expected: tuple[str, str]) -> None:
    assert xmlfetch._connect_and_header_hosts(hostname, port, "eth1") == expected
