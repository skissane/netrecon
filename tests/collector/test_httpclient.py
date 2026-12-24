import http.client
import http.server
import time
import urllib.parse
from typing import override

import pytest

from netrecon.collector import httpclient
from tests.collector.fakes import http_server


class Handler(http.server.BaseHTTPRequestHandler):
    @override
    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(200)
        if self.path == "/trickle":
            self.end_headers()
            try:
                for _ in range(100):
                    self.wfile.write(b"x")
                    time.sleep(0.05)
            except OSError:
                pass
            return
        if self.path == "/bad-length":
            self.send_header("Content-Length", "many")
            self.end_headers()
            self.wfile.write(b"ok")
            return
        if self.path == "/declared":
            self.send_header("Content-Length", "1000")
            self.end_headers()
            return
        charset = {"/latin1": "iso-8859-1", "/unknown": "no-such-charset"}.get(self.path)
        if charset is not None:
            self.send_header("Content-Type", f"text/plain; charset={charset}")
        self.end_headers()
        self.wfile.write("é".encode("iso-8859-1" if self.path == "/latin1" else "utf-8"))


def get(url: str, *, timeout: float = 5.0, max_bytes: int = 100) -> str:
    conn = httpclient.open_url(urllib.parse.urlsplit(url), timeout=timeout)
    with httpclient.connected(conn, time.monotonic() + timeout) as expired:
        conn.request("GET", urllib.parse.urlsplit(url).path)
        response = conn.getresponse()
        return httpclient.decode_body(response, httpclient.read_body(response, max_bytes=max_bytes, expired=expired))


def test_get_decodes_by_charset() -> None:
    with http_server(Handler) as base:
        assert [get(f"{base}{path}") for path in ("/plain", "/latin1", "/unknown")] == ["é", "é", "é"]


def test_get_ignores_a_malformed_content_length() -> None:
    with http_server(Handler) as base:
        assert get(f"{base}/bad-length") == "ok"
        with pytest.raises(httpclient.ResponseTooLarge):
            get(f"{base}/bad-length", max_bytes=1)


@pytest.mark.parametrize("path", ["/declared", "/plain"])
def test_get_too_large(path: str) -> None:
    with (
        http_server(Handler) as base,
        pytest.raises(httpclient.ResponseTooLarge, match="response exceeds 1 bytes"),
    ):
        get(f"{base}{path}", max_bytes=1)


def test_deadline_ends_a_trickling_response() -> None:
    with http_server(Handler) as base:
        started = time.monotonic()
        with pytest.raises(TimeoutError, match="timed out"):
            get(f"{base}/trickle", timeout=0.3, max_bytes=1000)
        assert time.monotonic() - started < 2


def test_connected_reports_errors_after_the_deadline_as_timeouts() -> None:
    with http_server(Handler) as base:
        conn = httpclient.open_url(urllib.parse.urlsplit(base), timeout=5)
        with (
            pytest.raises(TimeoutError, match="timed out"),
            httpclient.connected(conn, time.monotonic() + 0.05) as expired,
        ):
            assert expired.wait(5)
            raise http.client.IncompleteRead(b"")
        with pytest.raises(TimeoutError, match="timed out"), httpclient.connected(conn, time.monotonic() - 1):
            pass


def test_open_url() -> None:
    https = httpclient.open_url(urllib.parse.urlsplit("https://example.com/"), timeout=1)
    assert isinstance(https, http.client.HTTPSConnection)
    assert (https.host, https.port) == ("example.com", 443)
    assert httpclient.open_url(urllib.parse.urlsplit("http://example.com:81/"), timeout=1).port == 81
    for url in ("ftp://example.com/", "https:///path", "http://example.com:99999/"):
        with pytest.raises(ValueError):
            httpclient.open_url(urllib.parse.urlsplit(url), timeout=1)
