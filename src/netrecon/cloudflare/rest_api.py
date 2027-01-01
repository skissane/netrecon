"""The Access application REST API clients reach netrecon through (#303), and its service tokens.

It covers netrecon's REST API, with one Service Auth (``non_identity``) policy
for the service tokens netrecon trusts, so they reach only the API. It also lets
in netrecon's users, with email policies of its own, so the API's docs and its
browser session still work. The deploy path, under the API's, keeps its own
application, as Access applies the most specific path's. Like ``check``, these
are pure functions over ``dump.normalize``'s output.
"""

from collections.abc import Collection, Mapping
from datetime import datetime
from typing import Any

from netrecon.cloudflare import token_paths
from netrecon.cloudflare.service_tokens import Drift

# netrecon's REST API is under /api/v1/ (api/main.py).
PATH = "api/v1"


def domain(hostname: str) -> str:
    """The REST API application's domain for netrecon at ``hostname``."""
    return token_paths.domain(hostname, PATH)


def find_apps(config: Mapping[str, Any], hostname: str) -> list[Mapping[str, Any]]:
    """The Access applications covering netrecon's REST API at ``hostname``."""
    return token_paths.find_apps(config, hostname, PATH)


def find_app(config: Mapping[str, Any], hostname: str) -> Mapping[str, Any] | None:
    """The one REST API application at ``hostname``, or None if there's none or more than one."""
    return token_paths.find_app(config, hostname, PATH)


def app_aud(config: Mapping[str, Any], hostname: str) -> str | None:
    """The REST API application's AUD, if there's one at ``hostname``."""
    return token_paths.app_aud(config, hostname, PATH)


def drift(
    config: Mapping[str, Any],
    hostname: str,
    *,
    aud: str | None = None,
    client_ids: Collection[str] | None = None,
    now: datetime | None = None,
) -> Drift:
    """Problems with the REST API application's service tokens, given the AUD and client IDs netrecon trusts, if known.

    Its email policies are ``check``'s to judge. Without the account's service
    tokens in ``config``, only the policy's shape is checked.
    """
    return token_paths.trusted_drift(
        config, hostname, PATH, label="REST API", aud=aud, client_ids=client_ids, identities=True, now=now
    )


def install_flags(config: Mapping[str, Any], hostname: str) -> str | None:
    """install.py's flags for the REST API application at ``hostname``, if there's one."""
    aud = app_aud(config, hostname)
    if aud is None:
        return None
    flags = f"--cf-rest-api-aud={aud}"
    if ids := token_paths.client_ids(config, hostname, PATH, identities=True):
        flags += f" --cf-rest-api-client-ids={','.join(ids)}"
    return flags
