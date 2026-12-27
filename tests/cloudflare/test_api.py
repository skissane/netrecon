import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, override

import pytest

from netrecon.cloudflare import api
from netrecon.cloudflare.api import PER_PAGE, Client, CloudflareError, JSONObject, urllib_fetch


def envelope(result: Any, **extra: Any) -> tuple[int, bytes]:
    return 200, json.dumps({"success": True, "errors": [], "result": result, **extra}).encode()


class Pages:
    def __init__(self, pages: list[tuple[int, bytes]]) -> None:
        self.pages = pages
        self.urls: list[str] = []

    def __call__(self, url: str, token: str) -> tuple[int, bytes]:
        self.urls.append(url)
        return self.pages[len(self.urls) - 1]


def test_get_returns_result_and_sends_params() -> None:
    fetch = Pages([envelope({"a": 1})])
    assert Client("t", fetch, base_url="https://api").get("/x", {"q": "1"}) == {"a": 1}
    assert fetch.urls == ["https://api/x?q=1"]


def test_get_all_follows_total_pages() -> None:
    fetch = Pages(
        [
            envelope([{"id": 1}], result_info={"page": 1, "total_pages": 2}),
            envelope([{"id": 2}, "junk"], result_info={"page": 2, "total_pages": 2}),
        ]
    )
    assert Client("t", fetch, base_url="https://api").get_all("/x") == [{"id": 1}, {"id": 2}]
    assert fetch.urls == [f"https://api/x?page=1&per_page={PER_PAGE}", f"https://api/x?page=2&per_page={PER_PAGE}"]


def test_get_all_uses_total_count() -> None:
    full = [{"id": i} for i in range(PER_PAGE)]
    fetch = Pages([envelope(full, result_info={"total_count": PER_PAGE + 1}), envelope([{"id": "last"}])])
    assert len(Client("t", fetch).get_all("/x")) == PER_PAGE + 1


def test_get_all_uses_capped_per_page() -> None:
    pages = [[{"id": i} for i in range(n, n + 20)] for n in (0, 20, 40)]
    info = {"total_count": 45, "per_page": 20}
    fetch = Pages([envelope(pages[0], result_info=info), envelope(pages[1], result_info=info), envelope(pages[2][:5])])
    assert len(Client("t", fetch).get_all("/x")) == 45


def test_get_all_capped_per_page_without_total_count() -> None:
    page = [{"id": i} for i in range(20)]
    fetch = Pages([envelope(page, result_info={"per_page": 20}), envelope(page[:3], result_info={"per_page": 20})])
    assert len(Client("t", fetch).get_all("/x")) == 23


def test_get_all_ignores_bogus_per_page() -> None:
    fetch = Pages([envelope([{"id": 1}], result_info={"per_page": True, "total_count": True})])
    assert Client("t", fetch).get_all("/x") == [{"id": 1}]


def test_get_all_without_result_info_fetches_while_pages_are_full() -> None:
    fetch = Pages([envelope([{"id": i} for i in range(n, n + PER_PAGE)]) for n in (0, PER_PAGE)] + [envelope([])])
    assert len(Client("t", fetch).get_all("/x")) == 2 * PER_PAGE
    assert len(fetch.urls) == 3


def test_get_all_stops_when_paging_is_ignored() -> None:
    # Like tokens/permission_groups: the whole list, with no result_info, whatever page is asked for.
    full = [{"id": i} for i in range(PER_PAGE + 10)]
    fetch = Pages([envelope(full)] * 3)
    assert Client("t", fetch).get_all("/x") == full
    assert len(fetch.urls) == 2


def test_get_all_gives_up_after_max_pages() -> None:
    def fetch(url: str, token: str) -> tuple[int, bytes]:
        page = int(url.split("page=")[1].split("&")[0])
        return envelope([{"id": page * PER_PAGE + i} for i in range(PER_PAGE)])

    with pytest.raises(CloudflareError, match=f"^GET /x: more than {api.MAX_PAGES} pages$"):
        Client("t", fetch).get_all("/x")


def test_log() -> None:
    lines: list[str] = []
    fetch = Pages([envelope({"a": 1})])
    client = Client("t", fetch, base_url="https://api", send=lambda *args: envelope({"id": "x"}), log=lines.append)
    client.with_token("other").get("/x", {"q": "1"})
    client.write("POST", "/y", {})
    assert [line.rpartition(" (")[0] or line for line in lines] == [
        "GET /x?q=1",
        "GET /x?q=1: 200",
        "POST /y",
        "POST /y: 200",
    ]
    Client("t", fetch).note("silent")


def test_get_all_stops_on_short_page() -> None:
    fetch = Pages([envelope([{"id": 1}], result_info={"page": 1}), envelope(None)])
    assert Client("t", fetch).get_all("/x") == [{"id": 1}]
    assert len(fetch.urls) == 1


def test_get_all_rejects_non_list() -> None:
    client = Client("t", Pages([envelope({"id": 1})]))
    with pytest.raises(CloudflareError, match="^GET /x: expected a list$"):
        client.get_all("/x")


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (
            (403, b'{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}'),
            "10000 Authentication error",
        ),
        ((403, b'{"success":false,"errors":[{}]}'), "HTTP 403"),
        ((500, b"<html>"), "HTTP 500"),
        ((404, b"[]"), "HTTP 404"),
        (
            (200, b'{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}'),
            "9109 Invalid access token",
        ),
        ((200, b"not json"), "invalid JSON"),
        ((200, b"[]"), "HTTP 200"),
    ],
)
def test_errors(response: tuple[int, bytes], message: str) -> None:
    client = Client("t", Pages([response]))
    with pytest.raises(CloudflareError, match=f"^GET /x: {message}$"):
        client.get("/x")


class Handler(BaseHTTPRequestHandler):
    @override
    def log_message(self, format: str, *args: Any) -> None:
        pass

    def do_PATCH(self) -> None:
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        status, body = envelope(
            {"payload": payload, "type": self.headers["Content-Type"], "auth": self.headers["Authorization"]}
        )
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        status = 200 if self.headers["Authorization"] == "Bearer good" else 403
        body = json.dumps({"path": self.path}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def server() -> Iterator[str]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join()


def test_urllib_fetch(server: str) -> None:
    assert urllib_fetch(f"{server}/a?b=1", "good") == (200, b'{"path": "/a?b=1"}')


def test_urllib_fetch_http_error(server: str) -> None:
    assert urllib_fetch(f"{server}/a", "bad") == (403, b'{"path": "/a"}')


def test_urllib_fetch_connection_error(server: str) -> None:
    with pytest.raises(CloudflareError, match="^/a: "):
        urllib_fetch("http://127.0.0.1:1/a", "good")


def test_write_json(server: str) -> None:
    client = Client("good", base_url=server)
    assert client.write("PATCH", "/a", {"proxied": True}) == {
        "payload": {"proxied": True},
        "type": "application/json",
        "auth": "Bearer good",
    }


def test_write_requires_object() -> None:
    def send(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        return 200, b'{"success": true, "result": []}'

    client = Client("t", send=send)
    with pytest.raises(CloudflareError, match="^POST /x: expected an object$"):
        client.write("POST", "/x", {})


def test_budgeted_fetch_shares_its_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter([0.0, 2.0, 11.0])
    timeouts: list[float] = []

    def fetch(url: str, token: str, *, timeout: float) -> tuple[int, bytes]:
        timeouts.append(timeout)
        return 200, b"{}"

    monkeypatch.setattr(api, "monotonic", lambda: next(times))
    monkeypatch.setattr(api, "urllib_fetch", fetch)
    budgeted = api.budgeted_fetch(10)
    assert budgeted(f"{api.BASE_URL}/accounts", "t") == (200, b"{}")
    with pytest.raises(CloudflareError, match="^/client/v4/zones: timed out$"):
        budgeted(f"{api.BASE_URL}/zones?page=1", "t")
    assert timeouts == [8.0]


EXPIRED = (400, json.dumps({"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}]}).encode())


def test_expired_token_refreshed_once() -> None:
    tokens: list[str] = []
    responses = iter([EXPIRED, envelope({"a": 1}), EXPIRED, EXPIRED])

    def fetch(url: str, token: str) -> tuple[int, bytes]:
        tokens.append(token)
        return next(responses)

    fresh = iter(["t2", "t3"])
    lines: list[str] = []
    client = Client("t1", fetch, refresh=lambda: next(fresh), log=lines.append)
    assert client.get("/x") == {"a": 1}
    with pytest.raises(CloudflareError, match="^GET /x: 9109 Invalid access token$"):
        client.get("/x")
    assert tokens == ["t1", "t2", "t2", "t3"]
    assert lines.count("access token expired; refreshing") == 2


def test_expired_token_without_refresh() -> None:
    fetch = Pages([EXPIRED])
    with pytest.raises(CloudflareError, match="9109 Invalid access token"):
        Client("t", fetch).get("/x")
    assert len(fetch.urls) == 1
    assert api._error_code(b"not json") is None
