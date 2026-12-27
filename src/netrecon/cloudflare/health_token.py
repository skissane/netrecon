"""The read-only API token netrecon's Health and Cloudflare pages use (#289), set with ``install.py --cf-api-token``.

``netrecon-cf apply --health-token`` creates it as an account-owned token, so it isn't tied to a person.
It can read what ``dump.fetch`` reads: Access and tunnels in the account, and DNS only in the zones netrecon's
hostnames are in. It asks netrecon's web container for its current token, and skips one that Cloudflare verifies
as active unless rotating. A replaced account token is deleted once the host has the new one.
"""

import re
import shlex
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from netrecon.cloudflare import dump
from netrecon.cloudflare.api import Client, CloudflareError, JSONObject
from netrecon.cloudflare.published import App

# The OAuth scope cf's login needs to create it, which the consent page leaves off by default.
CREATE_SCOPE = "account_api_tokens:create"
NAME = "netrecon health"
ENV_VAR = "NETRECON_CF_API_TOKEN"
# netrecon's host answers in seconds; this stops an SSH connection that hangs.
READ_TIMEOUT = 60
READ_COMMAND = ("docker", "exec", "netrecon-web-1", "sh", "-c", f'printf %s "${ENV_VAR}"')
ACCOUNT_SCOPE = "com.cloudflare.api.account"
ZONE_SCOPE = "com.cloudflare.api.account.zone"
# What dump.fetch reads; Account Settings covers listing the account.
ACCOUNT_PERMISSIONS = (
    "Account Settings Read",
    "Access: Apps and Policies Read",
    "Access: Organizations, Identity Providers, and Groups Read",
    "Access: Service Tokens Read",
    "Cloudflare Tunnel Read",
)
ZONE_PERMISSIONS = ("Zone Read", "DNS Read")
# What install.py --cf-api-token accepts.
TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]+")


@dataclass(frozen=True)
class Current:
    """The host's token, as Cloudflare verifies it."""

    id: str
    status: str
    # Account-owned, so apply can delete it; else a user token.
    account: bool


@dataclass
class HealthTokenChange:
    hostname: str
    account_id: str
    # The ids of the zones it can read DNS in, by name.
    zones: dict[str, str]
    # Permission group ids for the account and for the zones.
    account_groups: list[str]
    zone_groups: list[str]
    old: Current | None = None
    # The new token's secret, once created.
    value: str = ""

    @property
    def name(self) -> str:
        return f"{NAME} {self.hostname}"

    def descriptions(self) -> list[str]:
        lines = [f'create API token "{self.name}": read Access, tunnels, and DNS in {", ".join(sorted(self.zones))}']
        if self.old is not None and not self.old.account:
            lines.append(f"keep user API token {self.old.id}; delete it by hand")
        return lines

    def last(self) -> list[str]:
        """What follows passing the new token to netrecon's host."""
        return [f"delete API token {self.old.id}"] if self.old is not None and self.old.account else []

    def payload(self) -> JSONObject:
        return {
            "name": self.name,
            "policies": [
                {
                    "effect": "allow",
                    "resources": {f"{ACCOUNT_SCOPE}.{self.account_id}": "*"},
                    "permission_groups": [{"id": group} for group in self.account_groups],
                },
                {
                    "effect": "allow",
                    "resources": {f"{ZONE_SCOPE}.{zone}": "*" for zone in sorted(self.zones.values())},
                    "permission_groups": [{"id": group} for group in self.zone_groups],
                },
            ],
        }


def _read_command(host: str | None) -> list[str]:
    return list(READ_COMMAND) if host is None else ["ssh", "--", host, shlex.join(READ_COMMAND)]


def read_host_token(host: str | None, log: Callable[[str], None]) -> str | None:
    """The web container's token on ``host``, or this machine: empty if unset, None if it can't be read."""
    command = _read_command(host)
    log(shlex.join(command))
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=READ_TIMEOUT, check=False
        )
    except FileNotFoundError, subprocess.TimeoutExpired:
        result = None
    if result is None or result.returncode:
        print(f"netrecon-cf: {host or 'netrecon'}: current API token unknown", file=sys.stderr)
        return None
    return result.stdout.strip()


def verify(client: Client, account_id: str, token: str) -> Current | None:
    """``token`` as Cloudflare sees it, as an account token or else a user token; None if it doesn't verify."""
    checker = client.with_token(token)
    for path, account in ((f"/accounts/{account_id}/tokens/verify", True), ("/user/tokens/verify", False)):
        try:
            result = checker.get(path)
        except CloudflareError:
            continue
        if isinstance(result, dict) and isinstance(result.get("id"), str):
            return Current(result["id"], str(result.get("status") or ""), account)
    return None


def current(client: Client, account_id: str, host: str | None) -> Current | None:
    token = read_host_token(host, client.note)
    return verify(client, account_id, token) if token else None


def _groups(available: Sequence[object], names: Sequence[str], scope: str) -> list[str]:
    ids: dict[str, str] = {}
    for group in available:
        if not isinstance(group, Mapping):
            continue
        if group.get("name") in names and scope in (group.get("scopes") or []) and isinstance(group.get("id"), str):
            ids.setdefault(group["name"], group["id"])
    missing = [name for name in names if name not in ids]
    if missing:
        raise CloudflareError(f"no permission group: {', '.join(missing)}")
    return [ids[name] for name in names]


def zones(raw: Mapping[str, Any], targets: Sequence[App]) -> dict[str, str]:
    """The ids of the zones the targets' hostnames are in, by name."""
    found = {}
    for target in targets:
        zone = dump.zone_for(raw["zones"], target.hostname)
        if zone is not None:
            found[str(zone["name"])] = str(zone["id"])
    if not found:
        raise CloudflareError(f"no DNS zone for {', '.join(t.hostname for t in targets)}")
    return found


def plan(
    client: Client, raw: Mapping[str, Any], own: App, targets: Sequence[App], found: Current | None, *, rotate: bool
) -> HealthTokenChange | None:
    """The new token's change, or None if the host's ``found`` token works and isn't to be rotated."""
    if found is not None and found.status == "active" and not rotate:
        print(f"API token {found.id}: active")
        return None
    account_id = str(raw["account"]["id"])
    # A bare list: the endpoint doesn't page.
    available = client.get(f"/accounts/{account_id}/tokens/permission_groups")
    if not isinstance(available, list):
        raise CloudflareError("permission groups: expected a list")
    return HealthTokenChange(
        hostname=own.hostname,
        account_id=account_id,
        zones=zones(raw, targets),
        account_groups=_groups(available, ACCOUNT_PERMISSIONS, ACCOUNT_SCOPE),
        zone_groups=_groups(available, ZONE_PERMISSIONS, ZONE_SCOPE),
        old=found,
    )


def create(client: Client, change: HealthTokenChange) -> None:
    """Creates the token, keeping its secret in ``change``, as Cloudflare shows it only once."""
    result = client.write("POST", f"/accounts/{change.account_id}/tokens", change.payload())
    value = result.get("value")
    if not isinstance(value, str) or not TOKEN_FORMAT.fullmatch(value):
        raise CloudflareError("new API token has no value")
    change.value = value


def delete_old(client: Client, change: HealthTokenChange) -> None:
    """Deletes the replaced account token; a failure only warns, as the host already has the new one."""
    old = change.old
    if old is None or not old.account:
        return
    try:
        client.write("DELETE", f"/accounts/{change.account_id}/tokens/{old.id}", {})
    except CloudflareError as e:
        print(f"netrecon-cf: {e}; delete API token {old.id} by hand", file=sys.stderr)
        return
    print(f"deleted API token {old.id}")
