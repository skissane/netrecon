"""Access applications that cover one path of a hostname and let in only service tokens (#283, #296).

CI's deploy application (``deploy``) covers netrecon's deploy path, and a
published app's service token paths each get one too. Each has one Service Auth
(``non_identity``) policy, so its tokens reach only that path, while the
hostname's own application keeps its email policies. Like ``check``, these are
pure functions over ``dump.normalize``'s output.
"""

import urllib.parse
from collections.abc import Collection, Mapping
from datetime import UTC, datetime
from typing import Any

from netrecon.cloudflare import dump, service_tokens
from netrecon.cloudflare.service_tokens import Drift


def domain(hostname: str, path: str) -> str:
    """The domain of the application for ``path`` (with or without slashes) at ``hostname``."""
    return f"{hostname}/{path.strip('/')}"


def _covers(entry: str, hostname: str, path: str) -> bool:
    try:
        found = urllib.parse.urlsplit(entry if "://" in entry else f"//{entry}").path
    except ValueError:
        return False
    return dump.host(entry) == hostname and found.strip("/").removesuffix("/*") == path.strip("/")


def find_apps(config: Mapping[str, Any], hostname: str, path: str) -> list[Mapping[str, Any]]:
    """The Access applications covering ``path`` at ``hostname``."""
    apps = config.get("access_apps") or config.get("apps") or []
    return [
        app
        for app in apps
        if isinstance(app, Mapping) and any(_covers(entry, hostname, path) for entry in dump.app_domains(app))
    ]


def find_app(config: Mapping[str, Any], hostname: str, path: str) -> Mapping[str, Any] | None:
    """The one application for ``path`` at ``hostname``, or None if there's none or more than one."""
    apps = find_apps(config, hostname, path)
    return apps[0] if len(apps) == 1 else None


def app_aud(config: Mapping[str, Any], hostname: str, path: str) -> str | None:
    """The AUD of the application for ``path`` at ``hostname``, if there's one."""
    app = find_app(config, hostname, path)
    aud = app.get("aud") if app is not None else None
    return aud if isinstance(aud, str) and aud.strip() else None


def policy_token_ids(app: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The service token ids the application's policies let in, and what's wrong with its policies."""
    policies = [p for p in app.get("policies") or [] if isinstance(p, Mapping)]
    if len(policies) != 1:
        return [], [f"expected one policy, found {len(policies)}"]
    return service_tokens.policy_token_ids(policies[0])


def shape(
    config: Mapping[str, Any], hostname: str, path: str, *, label: str, aud: str | None = None
) -> tuple[list[str], list[str], bool]:
    """The token ids the application for ``path`` lets in, its problems, and whether there's just one application.

    ``label`` names the application in problems, and ``aud`` is the AUD the app trusts, if known.
    """
    apps = find_apps(config, hostname, path)
    if len(apps) != 1:
        found = "no" if not apps else "multiple"
        return [], [f"{found} Access applications cover {domain(hostname, path)}"], False
    app = apps[0]
    problems = []
    if app.get("type") != "self_hosted":
        problems.append(f"{label} application type {app.get('type')!r}, expected 'self_hosted'")
    if aud is not None and app.get("aud") != aud:
        problems.append(f"{label} AUD mismatch")
    ids, policy_problems = policy_token_ids(app)
    return ids, problems + policy_problems, True


def drift(
    config: Mapping[str, Any],
    hostname: str,
    path: str,
    names: Collection[str],
    *,
    aud: str | None = None,
    now: datetime | None = None,
) -> Drift:
    """Problems with a published app's application for ``path``, given the token names it should let in.

    Without the account's service tokens in ``config``, only the policy's shape is checked.
    """
    ids, problems, one = shape(config, hostname, path, label="path", aud=aud)
    if not one or "service_tokens" not in config:
        return Drift(problems, [], [])
    allowed, missing = service_tokens.allowed_tokens(config, ids)
    problems += missing + service_tokens.name_problems(allowed, names)
    expired, expiring = service_tokens.expiry_problems(allowed, now or datetime.now(UTC))
    return Drift(problems + expired, expiring, allowed)
