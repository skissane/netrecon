"""Fetches and normalizes the Cloudflare configuration netrecon's setup touches.

``fetch`` does the I/O and returns the API's objects as they are; ``normalize``
is a pure function from those to the dump: secrets redacted, volatile fields
dropped, lists sorted and keys in a stable order.
"""

import os
import re
import tempfile
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from netrecon.cloudflare.api import Client, CloudflareError, JSONObject

REDACTED = "<redacted>"
TUNNEL_SUFFIX = ".cfargotunnel.com"
# Timestamps and live connection state, which change without anyone changing the configuration.
VOLATILE_KEYS = frozenset(
    {
        "connections",
        "conns_active_at",
        "conns_inactive_at",
        "created_at",
        "created_on",
        "deleted_at",
        "last_seen_at",
        "modified_on",
        "status",
        "updated_at",
        "version",
    }
)
VOLATILE_SUFFIXES = ("_modified_on",)
SECRET_KEYS = frozenset({"client_secret", "credentials", "password", "private_key", "secret", "token"})
SECRET_SUFFIXES = ("_secret", "_token", "_password", "_private_key")
# Access policy rules that name a service token by id, not secrets.
NOT_SECRET_KEYS = frozenset({"service_token", "any_valid_service_token"})
LEADING_KEYS = ("name", "id")


def select_account(accounts: Sequence[JSONObject], wanted: str | None) -> JSONObject:
    """The account whose id or name is ``wanted``, or the only account."""
    if wanted is not None:
        for account in accounts:
            if wanted in (account.get("id"), account.get("name")):
                return account
        raise CloudflareError(f"no such account: {wanted}")
    if len(accounts) == 1:
        return accounts[0]
    if not accounts:
        raise CloudflareError("no accounts")
    names = ", ".join(f"{a.get('id')} ({a.get('name')})" for a in accounts)
    raise CloudflareError(f"several accounts; use --account: {names}")


def fetch_routes(client: Client, account_wanted: str | None = None) -> JSONObject:
    """Only the account, Access applications with policies and tunnels needed for Health."""
    account = select_account(client.get_all("/accounts"), account_wanted)
    base = f"/accounts/{account['id']}"
    apps = client.get_all(f"{base}/access/apps")
    for app in apps:
        app["policies"] = client.get_all(f"{base}/access/apps/{app['id']}/policies")
    tunnels = client.get_all(f"{base}/cfd_tunnel", {"is_deleted": "false"})
    for tunnel in tunnels:
        # Only remotely managed tunnels keep their ingress rules in Cloudflare.
        if tunnel.get("remote_config") or tunnel.get("config_src") == "cloudflare":
            tunnel["configuration"] = client.get(f"{base}/cfd_tunnel/{tunnel['id']}/configurations")
    return {"account": account, "access_apps": apps, "tunnels": tunnels}


def fetch_service_tokens(client: Client, account_id: str) -> list[JSONObject]:
    """The account's Access service tokens (never their secrets, which Cloudflare shows only once)."""
    return client.get_all(f"/accounts/{account_id}/access/service_tokens")


def fetch_zones(client: Client, account_id: str) -> list[JSONObject]:
    """The account's zones that the API token can read, each with its ``dns_records``."""
    zones = client.get_all("/zones", {"account.id": account_id})
    for zone in zones:
        zone["dns_records"] = client.get_all(f"/zones/{zone['id']}/dns_records")
    return zones


def fetch(client: Client, account_wanted: str | None = None) -> JSONObject:
    """Everything the dump covers, as the API returns it."""
    routes = fetch_routes(client, account_wanted)
    account = routes["account"]
    base = f"/accounts/{account['id']}"
    zones = fetch_zones(client, str(account["id"]))
    return {
        "account": account,
        "organization": client.get(f"{base}/access/organizations"),
        "identity_providers": client.get_all(f"{base}/access/identity_providers"),
        "apps": routes["access_apps"],
        "tunnels": routes["tunnels"],
        "zones": zones,
        "service_tokens": fetch_service_tokens(client, str(account["id"])),
    }


def _is_volatile(key: str) -> bool:
    return key in VOLATILE_KEYS or key.endswith(VOLATILE_SUFFIXES)


def _is_secret(key: str) -> bool:
    # cloudflared's credentials use CamelCase (TunnelSecret).
    snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()
    return snake not in NOT_SECRET_KEYS and (snake in SECRET_KEYS or snake.endswith(SECRET_SUFFIXES))


def _key_order(key: str) -> tuple[int, str]:
    return (LEADING_KEYS.index(key) if key in LEADING_KEYS else len(LEADING_KEYS), key)


def _clean_mapping(value: Mapping[str, Any]) -> JSONObject:
    out: JSONObject = {}
    for key in sorted(value, key=_key_order):
        item = value[key]
        # Access objects repeat their id as uid.
        if _is_volatile(key) or (key == "uid" and item == value.get("id")):
            continue
        redact = _is_secret(key) and item not in (None, "", [], {})
        out[key] = REDACTED if redact else clean(item)
    return out


def clean(value: Any) -> Any:
    """``value`` with secrets redacted, volatile fields dropped and dict keys ordered."""
    if isinstance(value, Mapping):
        return _clean_mapping(value)
    if isinstance(value, list):
        return [clean(item) for item in value]
    return value


def _str(value: object) -> str:
    return value if isinstance(value, str) else ""


def app_domains(app: Mapping[str, Any]) -> list[str]:
    """An Access application's domain entries: ``domain``, ``destinations[].uri`` and ``self_hosted_domains``."""
    domains = [app.get("domain")] + [d.get("uri") for d in app.get("destinations") or [] if isinstance(d, Mapping)]
    self_hosted = app.get("self_hosted_domains")
    domains += self_hosted if isinstance(self_hosted, list) else []
    return [d.strip() for d in domains if isinstance(d, str) and d.strip()]


def _app_hosts(app: Mapping[str, Any]) -> set[str]:
    return {host(d) for d in app_domains(app)}


def norm_host(name: str) -> str:
    """A hostname lowercased, without surrounding space or a trailing dot."""
    return name.strip().lower().rstrip(".")


def zone_for(zones: Sequence[Mapping[str, Any]], hostname: str) -> Mapping[str, Any] | None:
    """The most specific zone ``hostname`` is in, if any."""
    matches = [z for z in zones if ("." + hostname).endswith("." + norm_host(z["name"]))]
    return max(matches, key=lambda z: len(z["name"]), default=None)


def host(domain: str) -> str:
    """The hostname in an Access domain, which may have a scheme, port or path."""
    try:
        parts = urllib.parse.urlsplit(domain if "://" in domain else f"//{domain}")
        hostname = parts.hostname or parts.netloc
    except ValueError:
        hostname = domain
    return norm_host(hostname)


def _ingress_hosts(tunnel: Mapping[str, Any]) -> set[str]:
    configuration = tunnel.get("configuration") or {}
    config = configuration.get("config") or {} if isinstance(configuration, dict) else {}
    ingress = config.get("ingress") or [] if isinstance(config, dict) else []
    return {_str(rule.get("hostname")).lower() for rule in ingress if isinstance(rule, dict) and rule.get("hostname")}


def tunnel_hostnames(raw: Mapping[str, Any]) -> set[str]:
    """Hostnames in the tunnels' ingress rules and the Access applications' domains."""
    hosts: set[str] = set()
    for tunnel in raw.get("tunnels") or []:
        hosts |= _ingress_hosts(tunnel)
    for app in raw.get("apps") or []:
        hosts |= _app_hosts(app)
    return hosts


def _relevant_record(record: Mapping[str, Any], hosts: set[str]) -> bool:
    return _str(record.get("name")).lower() in hosts or _str(record.get("content")).lower().endswith(TUNNEL_SUFFIX)


def _policies(policies: Sequence[JSONObject]) -> list[Any]:
    ordered = sorted(policies, key=lambda p: (p.get("precedence") or 0, _str(p.get("name")), _str(p.get("id"))))
    return [clean(p) for p in ordered]


def normalize(raw: Mapping[str, Any]) -> JSONObject:
    """The dump: a stable, secret-free view of ``fetch``'s result."""
    account = raw.get("account") or {}
    apps = sorted(raw.get("apps") or [], key=lambda a: (_str(a.get("domain")), _str(a.get("name")), _str(a.get("id"))))
    tunnels = sorted(raw.get("tunnels") or [], key=lambda t: (_str(t.get("name")), _str(t.get("id"))))
    hosts = tunnel_hostnames(raw)
    records = [
        {**record, "zone_name": zone.get("name")}
        for zone in raw.get("zones") or []
        for record in zone.get("dns_records") or []
        if _relevant_record(record, hosts)
    ]
    records.sort(key=lambda r: (_str(r.get("name")), _str(r.get("type")), _str(r.get("content")), _str(r.get("id"))))
    idps = sorted(raw.get("identity_providers") or [], key=lambda i: (_str(i.get("name")), _str(i.get("id"))))
    service_tokens = sorted(raw.get("service_tokens") or [], key=lambda t: (_str(t.get("name")), _str(t.get("id"))))
    return {
        "account": {"name": account.get("name"), "id": account.get("id")},
        "organization": clean(raw.get("organization") or {}),
        "identity_providers": [clean(i) for i in idps],
        "access_apps": [{**clean(a), "policies": _policies(a.get("policies") or [])} for a in apps],
        "tunnels": [clean(t) for t in tunnels],
        "dns_records": [clean(r) for r in records],
        "service_tokens": [clean(t) for t in service_tokens],
    }


_PLAIN = re.compile(r"[A-Za-z_/][\w./@+-]*(?::[\w./@+-]+)*")
_RESERVED = frozenset({"true", "false", "yes", "no", "on", "off", "null", "y", "n"})


def _scalar(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    text = str(value)
    if _PLAIN.fullmatch(text) and text.lower() not in _RESERVED:
        return text
    return _quote(text)


def _quote(text: str) -> str:
    """A YAML double-quoted scalar; JSON's escapes are valid YAML."""
    escaped = "".join(_ESCAPES.get(c, c) if c in _ESCAPES or _printable(c) else f"\\u{ord(c):04x}" for c in text)
    return f'"{escaped}"'


def _printable(c: str) -> bool:
    """Not a C0 or C1 control (NEL among them), DEL, or a Unicode line or paragraph separator."""
    return c >= " " and not "\x7f" <= c <= "\x9f" and c not in "\u2028\u2029"


_ESCAPES = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\t": "\\t", "\r": "\\r"}


def _lines(value: Any) -> list[str]:
    if isinstance(value, Mapping) and value:
        lines = []
        for key, item in value.items():
            if isinstance(item, Mapping | list) and item:
                lines.append(f"{_scalar(key)}:")
                lines.extend(f"  {line}" for line in _lines(item))
            else:
                lines.append(f"{_scalar(key)}: {_inline(item)}")
        return lines
    if isinstance(value, list) and value:
        lines = []
        for item in value:
            nested = _lines(item)
            lines.append(f"- {nested[0]}")
            lines.extend(f"  {line}" for line in nested[1:])
        return lines
    return [_inline(value)]


def _inline(value: Any) -> str:
    if isinstance(value, Mapping):
        return "{}"
    if isinstance(value, list):
        return "[]"
    return _scalar(value)


def to_yaml(value: Any) -> str:
    """Block-style YAML for JSON-like ``value``, keys in their given order."""
    return "\n".join(_lines(value)) + "\n"


def write_private(path: Path, text: str) -> None:
    """Writes ``text`` readable only by its owner, since it names real hosts and emails, or holds a secret."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
