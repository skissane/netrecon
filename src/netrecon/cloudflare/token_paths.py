"""Access applications that cover one path of a hostname and let in service tokens (#283, #296, #303).

CI's deploy application (``deploy``) covers netrecon's deploy path, and a
published app's service token paths each get one too. Each has one Service Auth
(``non_identity``) policy, so its tokens reach only that path, while the
hostname's own application keeps its email policies. The REST API's application
(``rest_api``) also lets in netrecon's users, with email policies of its own.
Like ``check``, these are pure functions over ``dump.normalize``'s output.
"""

import urllib.parse
from collections.abc import Collection, Mapping, Sequence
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


def policy_token_ids(app: Mapping[str, Any], *, identities: bool = False) -> tuple[list[str], list[str]]:
    """The service token ids the application's policies let in, and what's wrong with its policies.

    With ``identities``, it may have other policies too, for people, which its Service Auth policy is found among.
    """
    policies = [p for p in app.get("policies") or [] if isinstance(p, Mapping)]
    if identities:
        policies = [p for p in policies if service_tokens.is_service_auth(p)]
        if len(policies) != 1:
            return [], [f"expected one service auth policy, found {len(policies)}"]
    if len(policies) != 1:
        return [], [f"expected one policy, found {len(policies)}"]
    return service_tokens.policy_token_ids(policies[0])


def shape(
    config: Mapping[str, Any],
    hostname: str,
    path: str,
    *,
    label: str,
    aud: str | None = None,
    identities: bool = False,
) -> tuple[list[str], list[str], bool]:
    """The token ids the application for ``path`` lets in, its problems, and whether there's just one application.

    ``label`` names the application in problems, and ``aud`` is the AUD the app trusts, if known.
    With ``identities``, the application may let in people too.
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
    ids, policy_problems = policy_token_ids(app, identities=identities)
    return ids, problems + policy_problems, True


def trust_problems(allowed: Sequence[service_tokens.Token], client_ids: Collection[str] | None) -> list[str]:
    """Problems with the tokens an application lets in, given the client IDs netrecon trusts, if known."""
    if client_ids is None:
        return []
    problems = []
    trusted = set(client_ids)
    if untrusted := sorted(t.client_id for t in allowed if t.client_id not in trusted):
        problems.append(f"policy lets in untrusted service tokens: {', '.join(untrusted)}")
    if unused := sorted(trusted - {t.client_id for t in allowed}):
        problems.append(f"trusted client IDs not in policy: {', '.join(unused)}")
    return problems


def trusted_drift(
    config: Mapping[str, Any],
    hostname: str,
    path: str,
    *,
    label: str,
    aud: str | None = None,
    client_ids: Collection[str] | None = None,
    identities: bool = False,
    now: datetime | None = None,
) -> Drift:
    """Problems with netrecon's own application for ``path``, given the AUD and client IDs netrecon trusts, if known.

    Without the account's service tokens in ``config``, only the policy's shape is checked.
    """
    ids, problems, one = shape(config, hostname, path, label=label, aud=aud, identities=identities)
    if not one or "service_tokens" not in config:
        return Drift(problems, [], [])
    allowed, missing = service_tokens.allowed_tokens(config, ids)
    expired, expiring = service_tokens.expiry_problems(allowed, now or datetime.now(UTC))
    return Drift(problems + missing + trust_problems(allowed, client_ids) + expired, expiring, allowed)


def client_ids(config: Mapping[str, Any], hostname: str, path: str, *, identities: bool = False) -> list[str]:
    """The client IDs of the service tokens that netrecon's own application for ``path`` lets in."""
    app = find_app(config, hostname, path)
    if app is None:
        return []
    known = service_tokens.tokens(config)
    ids = policy_token_ids(app, identities=identities)[0]
    return sorted(known[token_id].client_id for token_id in ids if token_id in known)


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
