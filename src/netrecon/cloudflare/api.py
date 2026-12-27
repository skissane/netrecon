"""Minimal Cloudflare REST API v4 client: JSON requests and pagination."""

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from time import monotonic
from typing import Any

BASE_URL = "https://api.cloudflare.com/client/v4"
PER_PAGE = 50
TIMEOUT = 10
# What Cloudflare answers once an OAuth access token, such as cf's, has expired.
EXPIRED_TOKEN = 9109
# More pages than any list netrecon reads, so a server that ignores paging can't loop forever.
MAX_PAGES = 100

type JSONObject = dict[str, Any]
type Fetch = Callable[[str, str], tuple[int, bytes]]
"""Fetches a URL with a bearer token, returning the status and body."""


type Send = Callable[[str, str, str, JSONObject], tuple[int, bytes]]
type Log = Callable[[str], None]


class CloudflareError(Exception):
    pass


def urllib_fetch(url: str, token: str, *, timeout: float = TIMEOUT) -> tuple[int, bytes]:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
    return _open(request, timeout)


def budgeted_fetch(seconds: float) -> Fetch:
    """A fetch whose requests share one budget of ``seconds``, across all pages."""
    deadline = monotonic() + seconds

    def fetch(url: str, token: str) -> tuple[int, bytes]:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise CloudflareError(f"{urllib.parse.urlsplit(url).path}: timed out")
        return urllib_fetch(url, token, timeout=remaining)

    return fetch


def urllib_send(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    return _open(request)


def _open(request: urllib.request.Request, timeout: float = TIMEOUT) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.read()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read()
    except OSError as e:
        raise CloudflareError(f"{urllib.parse.urlsplit(request.full_url).path}: {e}") from e


def _error_message(status: int, body: bytes) -> str:
    try:
        envelope = json.loads(body)
    except ValueError:
        return f"HTTP {status}"
    errors = envelope.get("errors") if isinstance(envelope, dict) else None
    if isinstance(errors, list) and errors and isinstance(errors[0], dict):
        first = errors[0]
        return f"{first.get('code', '')} {first.get('message', '')}".strip() or f"HTTP {status}"
    return f"HTTP {status}"


def _error_code(body: bytes) -> object:
    try:
        envelope = json.loads(body)
    except ValueError:
        return None
    errors = envelope.get("errors") if isinstance(envelope, dict) else None
    first = errors[0] if isinstance(errors, list) and errors else None
    return first.get("code") if isinstance(first, dict) else None


class Client:
    def __init__(
        self,
        token: str,
        fetch: Fetch = urllib_fetch,
        base_url: str = BASE_URL,
        *,
        send: Send = urllib_send,
        log: Log | None = None,
        refresh: Callable[[], str] | None = None,
    ) -> None:
        """``refresh`` gets a new token when an OAuth access token expires during a run."""
        self._token = token
        self._send = send
        self._fetch = fetch
        self._base_url = base_url
        self._log = log
        self._refresh = refresh

    def with_token(self, token: str) -> Client:
        """The same client with another token."""
        return Client(token, self._fetch, self._base_url, send=self._send, log=self._log)

    def note(self, message: str) -> None:
        """Logs ``message``, with ``--verbose``."""
        if self._log is not None:
            self._log(message)

    def _logged(self, what: str, call: Callable[[], tuple[int, bytes]]) -> tuple[int, bytes]:
        """``call``'s response, retried once with a refreshed token if the access token expired."""
        response = self._timed(what, call)
        if self._refresh is not None and _error_code(response[1]) == EXPIRED_TOKEN:
            self.note("access token expired; refreshing")
            self._token = self._refresh()
            response = self._timed(what, call)
        return response

    def _timed(self, what: str, call: Callable[[], tuple[int, bytes]]) -> tuple[int, bytes]:
        """``call``'s response, logging the request before and its status and time after."""
        if self._log is None:
            return call()
        self.note(what)
        start = monotonic()
        response = call()
        self.note(f"{what}: {response[0]} ({monotonic() - start:.1f}s)")
        return response

    def _request(self, path: str, params: Mapping[str, str | int]) -> JSONObject:
        query = urllib.parse.urlencode(params)
        url = f"{self._base_url}{path}" + (f"?{query}" if query else "")
        status, body = self._logged(
            f"GET {path}" + (f"?{query}" if query else ""), lambda: self._fetch(url, self._token)
        )
        return self._decode("GET", path, status, body)

    def write(self, method: str, path: str, payload: JSONObject) -> JSONObject:
        response = self._logged(
            f"{method} {path}", lambda: self._send(self._base_url + path, self._token, method, payload)
        )
        result = self._decode(method, path, *response).get("result")
        if not isinstance(result, dict):
            raise CloudflareError(f"{method} {path}: expected an object")
        return result

    @staticmethod
    def _decode(method: str, path: str, status: int, body: bytes) -> JSONObject:
        if not 200 <= status < 300:
            raise CloudflareError(f"{method} {path}: {_error_message(status, body)}")
        try:
            envelope = json.loads(body)
        except ValueError as e:
            raise CloudflareError(f"{method} {path}: invalid JSON") from e
        if not isinstance(envelope, dict) or not envelope.get("success", False):
            raise CloudflareError(f"{method} {path}: {_error_message(status, body)}")
        return envelope

    def get(self, path: str, params: Mapping[str, str | int] | None = None) -> Any:
        """The ``result`` of one request."""
        return self._request(path, params or {}).get("result")

    def get_all(self, path: str, params: Mapping[str, str | int] | None = None) -> list[JSONObject]:
        """Every item of a list endpoint, following ``result_info`` pages.

        A page that repeats the one before ends the list, as an endpoint that ignores paging returns it all each time.
        """
        items: list[JSONObject] = []
        previous: list[Any] | None = None
        for page in range(1, MAX_PAGES + 1):
            envelope = self._request(path, {**(params or {}), "page": page, "per_page": PER_PAGE})
            result = envelope.get("result") or []
            if not isinstance(result, list):
                raise CloudflareError(f"GET {path}: expected a list")
            if result == previous:
                return items
            items.extend(item for item in result if isinstance(item, dict))
            if not result or page >= _total_pages(envelope.get("result_info"), len(result), page):
                return items
            previous = result
        raise CloudflareError(f"GET {path}: more than {MAX_PAGES} pages")


def _total_pages(info: object, count: int, page: int) -> int:
    """Pages to fetch: ``total_pages``, else from ``total_count``, else one more while pages are full.

    Page size is ``result_info``'s ``per_page`` if given, else what was asked for.
    """
    if isinstance(info, dict):
        total_pages = info.get("total_pages")
        if isinstance(total_pages, int):
            return total_pages
        total_count = info.get("total_count")
        per_page = info.get("per_page")
        # Some endpoints cap per_page below what was asked for, and say so.
        size = per_page if isinstance(per_page, int) and not isinstance(per_page, bool) and per_page > 0 else PER_PAGE
        if isinstance(total_count, int) and not isinstance(total_count, bool):
            return -(-total_count // size)
        return page + 1 if count >= size else page
    return page + 1 if count >= PER_PAGE else page
