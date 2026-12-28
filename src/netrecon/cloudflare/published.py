"""What ``netrecon-cf`` puts behind Cloudflare Access, and the YAML that lists it (#279).

netrecon itself has an entry for each of its public hostnames, and the other apps
come from its database. ``manage.py export_published_apps`` writes both with
``to_yaml``, and ``parse_export`` reads them. netrecon is reachable from the
internet, so ``parse_export`` trusts nothing in the export: every value is
validated, and none can hide text in a terminal.
"""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import yaml

from netrecon.cloudflare import dump

HOSTNAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
EMAIL = re.compile(r"[^@\s*,]+@[^@\s*,]+")
ORIGIN = re.compile(r"[a-zA-Z0-9.-]+")
# Also the name of the file its secret is saved in.
TOKEN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
MAX_HOSTNAME = 253
MAX_TOKEN_NAME = 100
AUD = re.compile(r"[0-9a-f]{16,128}")
# A URL path of plain segments, without its leading and trailing slashes.
PATH = re.compile(r"[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*")
MAX_PATH = 200
KEYS = frozenset({"name", "hostname", "port", "origin", "emails", "service_tokens", "service_token_paths", "aud"})
# Keys only other apps have: netrecon's own application lets in only its users, and its AUD is a setting.
NAMED_KEYS = frozenset({"name", "service_tokens", "service_token_paths", "aud"})
PATH_KEYS = frozenset({"path", "aud", "tokens"})
EXPORT_KEYS = ("netrecon", "apps")


class AppError(ValueError):
    pass


@dataclass(frozen=True)
class TokenPath:
    """A path of a published app that some service tokens reach, with its own Access application (#296)."""

    # Like /api/worker, without a trailing slash.
    path: str
    # That application's AUD, if it's been set.
    aud: str = ""
    # The names of the service tokens that reach it.
    tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class App:
    hostname: str
    port: int
    emails: tuple[str, ...]
    # Blank for netrecon itself.
    name: str = ""
    # The host cloudflared connects to; blank accepts whichever the tunnel has, and localhost for a new route.
    origin: str = ""
    # The names of the Access service tokens let in without a login to the whole hostname (#285).
    service_tokens: tuple[str, ...] = ()
    # The paths other service tokens are limited to (#296).
    paths: tuple[TokenPath, ...] = ()
    # The Access application's AUD the app trusts, if it's been set; blank for netrecon itself.
    aud: str = ""

    @property
    def all_tokens(self) -> tuple[str, ...]:
        """Every service token the app lets in, to the whole hostname or some paths."""
        return tuple(sorted({*self.service_tokens, *(name for path in self.paths for name in path.tokens)}))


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


def clean_token_names(values: Iterable[object]) -> tuple[str, ...]:
    """Service token names, sorted and without repeats; none is required."""
    names = set()
    for value in values:
        name = value.strip() if isinstance(value, str) else ""
        if not TOKEN_NAME.fullmatch(name) or len(name) > MAX_TOKEN_NAME:
            raise AppError(f"bad service token name: {_show(value)}")
        names.add(name)
    return tuple(sorted(names))


def clean_aud(value: object) -> str:
    """An Access application's AUD tag, or blank."""
    aud = value.strip().lower() if isinstance(value, str) else ""
    if not isinstance(value, str) or (aud and not AUD.fullmatch(aud)):
        raise AppError(f"bad AUD: {_show(value)}")
    return aud


def clean_path(value: object) -> str:
    """A URL path such as /api/worker, with one leading slash and no trailing one; ``/`` is the whole hostname."""
    path = value.strip().strip("/") if isinstance(value, str) else ""
    if not PATH.fullmatch(path) or len(path) > MAX_PATH or any(part in (".", "..") for part in path.split("/")):
        raise AppError(f"bad path: {_show(value)}")
    return f"/{path}"


def clean_path_list(values: Iterable[object]) -> tuple[str, ...]:
    """URL paths, sorted, each once."""
    found: set[str] = set()
    for value in values:
        path = clean_path(value)
        if path in found:
            raise AppError(f"duplicate path: {path}")
        found.add(path)
    return tuple(sorted(found))


def clean_paths(paths: Iterable[TokenPath]) -> tuple[TokenPath, ...]:
    """Service token paths, sorted, each once with the tokens that reach it."""
    entries = list(paths)
    # Fails on a repeated path.
    clean_path_list(entry.path for entry in entries)
    by_path = {clean_path(entry.path): entry for entry in entries}
    cleaned = []
    for path, entry in sorted(by_path.items()):
        tokens = clean_token_names(entry.tokens)
        if not tokens:
            raise AppError(f"{path}: no service tokens")
        cleaned.append(TokenPath(path, clean_aud(entry.aud), tokens))
    return tuple(cleaned)


def _parse_path(entry: object) -> TokenPath:
    if not isinstance(entry, Mapping):
        raise AppError("service_token_paths: expected mappings")
    if unknown := sorted(_show(key) for key in entry if key not in PATH_KEYS):
        raise AppError(f"unknown keys: {', '.join(unknown)}")
    path = entry.get("path")
    aud = entry.get("aud", "")
    tokens = entry.get("tokens", [])
    if not isinstance(path, str) or not isinstance(aud, str):
        raise AppError(f"bad path: {_show(path)}")
    if not isinstance(tokens, list):
        raise AppError(f"{_show(path)}: tokens: expected a list")
    return TokenPath(path, aud, clean_token_names(tokens))


def _parse_app(entry: object, *, named: bool) -> App:
    if not isinstance(entry, Mapping):
        raise AppError("not a mapping")
    if unknown := sorted(_show(key) for key in entry if key not in KEYS or (key in NAMED_KEYS and not named)):
        raise AppError(f"unknown keys: {', '.join(unknown)}")
    emails = entry.get("emails")
    if not isinstance(emails, list):
        raise AppError("emails: expected a list")
    tokens = entry.get("service_tokens", [])
    if not isinstance(tokens, list):
        raise AppError("service_tokens: expected a list")
    paths = entry.get("service_token_paths", [])
    if not isinstance(paths, list):
        raise AppError("service_token_paths: expected a list")
    names = clean_token_names(tokens)
    return App(
        hostname=clean_hostname(entry.get("hostname")),
        port=clean_port(entry.get("port")),
        emails=clean_emails(emails),
        name=clean_name(entry.get("name")) if named else "",
        origin=clean_origin(entry.get("origin", "")),
        service_tokens=names,
        paths=clean_paths([_parse_path(path) for path in paths]),
        aud=clean_aud(entry.get("aud", "")),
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


def _parse_apps(entries: object, key: str, *, named: bool) -> tuple[App, ...]:
    if not isinstance(entries, list):
        raise AppError(f"{key}: expected a list")
    apps = []
    for number, entry in enumerate(entries, 1):
        try:
            apps.append(_parse_app(entry, named=named))
        except AppError as e:
            raise AppError(f"{key} {number}: {e}") from e
    return tuple(apps)


@dataclass(frozen=True)
class Export:
    # One entry for each of netrecon's public hostnames.
    netrecon: tuple[App, ...]
    apps: tuple[App, ...]

    def targets(self, own: App | None = None) -> list[App]:
        """Every entry, netrecon's first, with ``own`` instead of the exported ones if given.

        No app can have one of netrecon's hostnames, and no hostname can come twice.
        """
        netrecon = self.netrecon if own is None else (own,)
        reserved = {app.hostname for app in (*self.netrecon, *netrecon)}
        for app in self.apps:
            if app.hostname in reserved:
                raise AppError(f"{app.name}: {app.hostname} is netrecon's own hostname")
        targets = [*netrecon, *self.apps]
        seen: set[str] = set()
        for app in targets:
            if app.hostname in seen:
                raise AppError(f"duplicate hostname: {app.hostname}")
            seen.add(app.hostname)
        return targets


def parse_export(data: bytes) -> Export:
    """An export, a mapping with both lists; empty input is an error, not two empty lists."""
    document = _load(data)
    if not isinstance(document, Mapping) or set(document) != set(EXPORT_KEYS):
        raise AppError("not an export_published_apps list")
    return Export(
        netrecon=_parse_apps(document["netrecon"], "netrecon", named=False),
        apps=_parse_apps(document["apps"], "app", named=True),
    )


def _as_dict(app: App) -> dict[str, Any]:
    entry = {"hostname": app.hostname, "port": app.port, "origin": app.origin, "emails": list(app.emails)}
    if not app.name:
        return entry
    paths = [{"path": path.path, "aud": path.aud, "tokens": list(path.tokens)} for path in app.paths]
    return {
        "name": app.name,
        **entry,
        "service_tokens": list(app.service_tokens),
        "service_token_paths": paths,
        "aud": app.aud,
    }


def as_dict(export: Export) -> dict[str, Any]:
    return {"netrecon": [_as_dict(app) for app in export.netrecon], "apps": [_as_dict(app) for app in export.apps]}


def to_yaml(export: Export) -> str:
    return dump.to_yaml(as_dict(export))
