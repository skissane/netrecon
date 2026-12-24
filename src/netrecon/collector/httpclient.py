"""HTTP exchanges bounded in time and size, on ``http.client``.

No proxies and no redirects. A socket timeout alone bounds each read, not the
whole exchange, so ``connected`` also shuts the socket down at a deadline.
"""

import contextlib
import http.client
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Iterator

USER_AGENT = "netrecon"
_READ_CHUNK_BYTES = 16 * 1024


class ResponseTooLarge(Exception):
    """The response's body is over the caller's size limit."""


def open_url(parsed: urllib.parse.SplitResult, *, timeout: float) -> http.client.HTTPConnection:
    """An unconnected HTTP or HTTPS connection to ``parsed``'s host.

    Raises ``ValueError`` if the scheme, host or port is invalid."""
    port = parsed.port
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("invalid URL")
    if parsed.scheme == "https":
        return http.client.HTTPSConnection(
            parsed.hostname, port or 443, timeout=timeout, context=ssl.create_default_context()
        )
    return http.client.HTTPConnection(parsed.hostname, port or 80, timeout=timeout)


@contextlib.contextmanager
def connected(conn: http.client.HTTPConnection, deadline: float) -> Iterator[threading.Event]:
    """Connect ``conn`` for one exchange and close it afterwards.

    At ``deadline`` the socket is shut down, so a peer that trickles bytes can't
    hold the exchange open, and the event yielded is set. An error the shutdown
    causes is raised as ``TimeoutError``. It can also look like the end of the
    body, which ``read_body`` checks for.
    """
    expired = threading.Event()
    watchdog: threading.Timer | None = None
    try:
        conn.connect()
        # Keep our own reference: the connection drops its own once a
        # "Connection: close" response is under way.
        sock = conn.sock

        def abort() -> None:
            expired.set()
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        watchdog = threading.Timer(remaining, abort)
        watchdog.daemon = True
        watchdog.start()
        yield expired
    except (OSError, http.client.HTTPException) as error:
        if expired.is_set():
            raise TimeoutError("timed out") from error
        raise
    finally:
        if watchdog is not None:
            watchdog.cancel()
        with contextlib.suppress(OSError):
            conn.close()


def read_body(response: http.client.HTTPResponse, *, max_bytes: int, expired: threading.Event) -> bytes:
    """The whole body. Raises ``ResponseTooLarge`` if it's over ``max_bytes``,
    and ``TimeoutError`` if ``connected``'s deadline cut it short."""
    raw_length = response.getheader("Content-Length")
    if raw_length is not None:
        try:
            content_length = int(raw_length)
        except ValueError:
            content_length = -1
        if content_length > max_bytes:
            raise ResponseTooLarge(f"response exceeds {max_bytes} bytes")

    body = bytearray()
    while chunk := response.read1(_READ_CHUNK_BYTES):
        body.extend(chunk)
        if len(body) > max_bytes:
            raise ResponseTooLarge(f"response exceeds {max_bytes} bytes")
    if expired.is_set():
        raise TimeoutError("timed out")
    return bytes(body)


def decode_body(response: http.client.HTTPResponse, body: bytes) -> str:
    """``body`` in the charset its headers name, or UTF-8 if there's none or it's unknown."""
    charset = response.headers.get_content_charset() or "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")
