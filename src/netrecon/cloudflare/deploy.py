"""The Access application CI deploys netrecon through (#283), and its service token.

It covers only netrecon's deploy path, with one Service Auth (``non_identity``)
policy that lets in only service tokens, so the token never reaches the rest of
the UI, whose own application keeps its email policies. Like ``check``, these are
pure functions over ``dump.normalize``'s output.
"""

import urllib.parse
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from netrecon.cloudflare import dump, service_tokens
from netrecon.cloudflare.service_tokens import Drift, Token

# netrecon's deploy endpoints are under /api/v1/deploy/ (core/deploy_views.py).
PATH = "api/v1/deploy"
DEPLOY_APP = "Deploy app"
DEPLOY_POLICY = "Deploy policy"
DEPLOY_TOKEN = "Deploy token"


def domain(hostname: str) -> str:
    """The deploy application's domain for netrecon at ``hostname``."""
    return f"{hostname}/{PATH}"


def _covers_path(entry: str, hostname: str) -> bool:
    try:
        path = urllib.parse.urlsplit(entry if "://" in entry else f"//{entry}").path
    except ValueError:
        return False
    return dump.host(entry) == hostname and path.strip("/").removesuffix("/*") == PATH


def find_apps(config: Mapping[str, Any], hostname: str) -> list[Mapping[str, Any]]:
    """The Access applications covering netrecon's deploy path at ``hostname``."""
    apps = config.get("access_apps") or config.get("apps") or []
    return [
        app
        for app in apps
        if isinstance(app, Mapping) and any(_covers_path(entry, hostname) for entry in dump.app_domains(app))
    ]


def find_app(config: Mapping[str, Any], hostname: str) -> Mapping[str, Any] | None:
    """The one deploy application at ``hostname``, or None if there's none or more than one."""
    apps = find_apps(config, hostname)
    return apps[0] if len(apps) == 1 else None


def app_aud(config: Mapping[str, Any], hostname: str) -> str | None:
    """The deploy application's AUD, if there's one at ``hostname``."""
    app = find_app(config, hostname)
    aud = app.get("aud") if app is not None else None
    return aud if isinstance(aud, str) and aud.strip() else None


def policy_token_ids(app: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The service token ids the application's policies let in, and what's wrong with its policies."""
    policies = [p for p in app.get("policies") or [] if isinstance(p, Mapping)]
    if len(policies) != 1:
        return [], [f"expected one policy, found {len(policies)}"]
    return service_tokens.policy_token_ids(policies[0])


def drift(
    config: Mapping[str, Any],
    hostname: str,
    *,
    aud: str | None = None,
    client_ids: Collection[str] | None = None,
    now: datetime | None = None,
) -> Drift:
    """Problems with the deploy application at ``hostname``, given the AUD and client IDs netrecon trusts, if known.

    Without the account's service tokens in ``config``, only the policy's shape is checked.
    """
    current = now or datetime.now(UTC)
    apps = find_apps(config, hostname)
    if len(apps) != 1:
        found = "no" if not apps else "multiple"
        return Drift([f"{found} Access applications cover {domain(hostname)}"], [], [])
    app = apps[0]
    problems = []
    if app.get("type") != "self_hosted":
        problems.append(f"deploy application type {app.get('type')!r}, expected 'self_hosted'")
    if aud is not None and app.get("aud") != aud:
        problems.append("deploy AUD mismatch")
    ids, policy_problems = policy_token_ids(app)
    problems += policy_problems
    if "service_tokens" not in config:
        return Drift(problems, [], [])
    allowed, missing = service_tokens.allowed_tokens(config, ids)
    expired, expiring = service_tokens.expiry_problems(allowed, current)
    return Drift(problems + missing + _trust_problems(allowed, client_ids) + expired, expiring, allowed)


def _trust_problems(allowed: Sequence[Token], client_ids: Collection[str] | None) -> list[str]:
    """Problems with the tokens a deploy application lets in, given those netrecon trusts, if known."""
    if client_ids is None:
        return []
    problems = []
    trusted = set(client_ids)
    if untrusted := sorted(t.client_id for t in allowed if t.client_id not in trusted):
        problems.append(f"policy lets in untrusted service tokens: {', '.join(untrusted)}")
    if unused := sorted(trusted - {t.client_id for t in allowed}):
        problems.append(f"trusted client IDs not in policy: {', '.join(unused)}")
    return problems


def install_flags(config: Mapping[str, Any], hostname: str) -> str | None:
    """install.py's flags for the deploy application at ``hostname``, if there's one."""
    aud = app_aud(config, hostname)
    if aud is None:
        return None
    app = find_app(config, hostname)
    assert app is not None
    known = service_tokens.tokens(config)
    ids = sorted(known[token_id].client_id for token_id in policy_token_ids(app)[0] if token_id in known)
    flags = f"--cf-deploy-aud={aud}"
    if ids:
        flags += f" --cf-deploy-client-ids={','.join(ids)}"
    return flags


def audiences(aud: str, deploy_aud: str | None) -> list[str]:
    """The AUDs cloudflared should accept for netrecon's hostname: its own application's, and the deploy one's."""
    return [aud] if deploy_aud is None or deploy_aud == aud else [aud, deploy_aud]


def same_audiences(aud_tag: object, wanted: Sequence[str]) -> bool:
    return isinstance(aud_tag, list) and sorted(aud_tag) == sorted(wanted)
