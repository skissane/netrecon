"""Gunicorn settings: an access log on stdout, in combined format.

The web container runs ``gunicorn --config python:netrecon.gunicorn_conf``.
Behind an HTTPS proxy such as Cloudflare Tunnel, the peer is the proxy, so the
client field comes from the proxy's headers and the user field from Cloudflare
Access's. Anything on the host can send these headers, so they only feed the
log: nothing else trusts them.
"""

import os
from datetime import timedelta
from typing import Any, override

from gunicorn.glogging import Logger


def client(environ: dict[str, Any]) -> str:
    """The client's address: Cloudflare's header, else the last proxy's, else the peer's."""
    if cf := environ.get("HTTP_CF_CONNECTING_IP", "").strip():
        return str(cf)
    if forwarded := environ.get("HTTP_X_FORWARDED_FOR", ""):
        # The last entry is the one the nearest proxy added.
        return str(forwarded).rsplit(",", 1)[-1].strip() or "-"
    return str(environ.get("REMOTE_ADDR") or "-")


def is_own_healthcheck(environ: dict[str, Any]) -> bool:
    """Whether this is Compose's healthcheck, from inside the container."""
    return environ.get("PATH_INFO") == "/healthz/" and environ.get("REMOTE_ADDR") == "127.0.0.1"


class AccessLogger(Logger):  # type: ignore[misc,no-any-unimported]  # gunicorn is untyped
    """Gunicorn's logger, with ``client`` and ``user`` atoms, skipping the healthcheck."""

    @override
    def atoms(self, resp: Any, req: Any, environ: dict[str, Any], request_time: timedelta) -> dict[str, Any]:
        atoms: dict[str, Any] = super().atoms(resp, req, environ, request_time)
        atoms["client"] = client(environ)
        atoms["user"] = environ.get("HTTP_CF_ACCESS_AUTHENTICATED_USER_EMAIL") or atoms["u"]
        return atoms

    @override
    def access(self, resp: Any, req: Any, environ: dict[str, Any], request_time: timedelta) -> None:
        if not is_own_healthcheck(environ):
            super().access(resp, req, environ, request_time)


def combined_format(*, timestamps: bool) -> str:
    """Apache's combined format, with the client and user above, and the time if wanted."""
    time = " %(t)s" if timestamps else ""
    return "%(client)s - %(user)s" + time + ' "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s"'


# Gunicorn reads its settings from these module-level names.
accesslog = "-"
logger_class = AccessLogger
# Docker's journald driver timestamps every line, so Compose turns this off.
_timestamps = os.environ.get("NETRECON_LOG_TIMESTAMPS", "1").lower() not in ("0", "false")
access_log_format = combined_format(timestamps=_timestamps)
