"""The apps ``netrecon-cf`` puts behind Cloudflare Access, and the YAML that lists them (#279).

netrecon itself is one; the others come from its database, which
``manage.py export_published_apps`` writes with ``to_yaml`` and ``parse_apps``
reads. netrecon is reachable from the internet, so ``parse_apps`` trusts nothing
in the export: every value is validated, and none can hide text in a terminal.
"""

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import yaml

from netrecon.cloudflare import dump

HOSTNAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
EMAIL = re.compile(r"[^@\s*,]+@[^@\s*,]+")
ORIGIN = re.compile(r"[a-zA-Z0-9.-]+")
MAX_HOSTNAME = 253
KEYS = frozenset({"name", "hostname", "port", "origin", "emails"})


class AppError(ValueError):
    pass


@dataclass(frozen=True)
class App:
    hostname: str
    port: int
    emails: tuple[str, ...]
    name: str = ""
    # The host cloudflared connects to; blank accepts whichever the tunnel has, and localhost for a new route.
    origin: str = ""


def _show(value: object) -> str:
    """``value`` for a message, escaped if it could disturb a terminal."""
    text = str(value)
    return text if text.isprintable() else ascii(text)


def clean_name(value: object) -> str:
    name = value.strip() if isinstance(value, str) else ""
    if not name or not name.isprintable():
        raise AppError(f"bad name: {_show(value)}")
    return name


def clean_hostname(value: object) -> str:
    hostname = dump.norm_host(value) if isinstance(value, str) else ""
    if len(hostname) > MAX_HOSTNAME or not HOSTNAME.fullmatch(hostname):
        raise AppError(f"bad hostname: {_show(value)}")
    return hostname


def clean_port(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise AppError(f"bad port: {_show(value)}")
    return value


def clean_origin(value: object) -> str:
    """An HTTP host for cloudflared, or blank."""
    origin = value.strip().lower() if isinstance(value, str) else ""
    if not isinstance(value, str) or (origin and not ORIGIN.fullmatch(origin)):
        raise AppError(f"bad origin host: {_show(value)}")
    return origin


def clean_emails(values: Iterable[object]) -> tuple[str, ...]:
    """The addresses lowercased, sorted and without repeats; ASCII only, so none can pass for another."""
    emails = set()
    for value in values:
        email = value.strip().lower() if isinstance(value, str) else ""
        if not EMAIL.fullmatch(email) or not email.isascii() or not email.isprintable():
            raise AppError(f"bad email: {_show(value)}")
        emails.add(email)
    if not emails:
        raise AppError("no emails")
    return tuple(sorted(emails))


def _parse_app(entry: object, *, needs_name: bool) -> App:
    if not isinstance(entry, Mapping):
        raise AppError("not a mapping")
    if unknown := sorted(_show(key) for key in entry if key not in KEYS):
        raise AppError(f"unknown keys: {', '.join(unknown)}")
    emails = entry.get("emails")
    if not isinstance(emails, list):
        raise AppError("emails: expected a list")
    return App(
        hostname=clean_hostname(entry.get("hostname")),
        port=clean_port(entry.get("port")),
        emails=clean_emails(emails),
        name=clean_name(entry.get("name")) if needs_name or "name" in entry else "",
        origin=clean_origin(entry.get("origin", "")),
    )


def _load(data: bytes) -> object:
    """JSON or YAML: the API's JSON isn't always YAML, as it escapes some characters as surrogate pairs."""
    try:
        return json.loads(data)
    except ValueError:
        pass
    except RecursionError as e:
        raise AppError("nested too deeply") from e
    try:
        return yaml.safe_load(data)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        raise AppError(f"invalid YAML: line {mark.line + 1}" if mark else "invalid YAML") from e
    # An impossible date is a plain ValueError.
    except (ValueError, RecursionError) as e:
        raise AppError("invalid YAML") from e


def parse_app(data: bytes) -> App:
    """The one app in ``data``, a mapping."""
    return _parse_app(_load(data), needs_name=False)


def parse_apps(data: bytes) -> list[App]:
    """The apps in an export, a mapping with an ``apps`` list; empty input is an error, not an empty list."""
    document = _load(data)
    entries = document.get("apps") if isinstance(document, Mapping) and set(document) == {"apps"} else None
    if not isinstance(entries, list):
        raise AppError("expected an apps list")
    apps = []
    for number, entry in enumerate(entries, 1):
        try:
            apps.append(_parse_app(entry, needs_name=True))
        except AppError as e:
            raise AppError(f"app {number}: {e}") from e
    return apps


def combine(own: App, apps: Sequence[App]) -> list[App]:
    """netrecon's own entry, then the exported ones, which can't name its hostname or one hostname twice."""
    seen: set[str] = set()
    for app in apps:
        if app.hostname == own.hostname:
            raise AppError(f"{app.hostname} is netrecon's own hostname")
        if app.hostname in seen:
            raise AppError(f"duplicate hostname: {app.hostname}")
        seen.add(app.hostname)
    return [own, *apps]


def as_dict(app: App) -> dict[str, Any]:
    return {
        "name": app.name,
        "hostname": app.hostname,
        "port": app.port,
        "origin": app.origin,
        "emails": list(app.emails),
    }


def to_yaml(apps: Iterable[App]) -> str:
    return dump.to_yaml({"apps": [as_dict(app) for app in apps]})
