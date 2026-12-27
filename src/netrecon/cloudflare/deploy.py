"""The Access application CI deploys netrecon through (#283), and its service token.

It covers only netrecon's deploy path, with one Service Auth (``non_identity``)
policy that lets in only service tokens, so the token never reaches the rest of
the UI, whose own application keeps its email policies. Like ``check``, these are
pure functions over ``dump.normalize``'s output.
"""

import urllib.parse
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from netrecon.cloudflare import dump

# netrecon's deploy endpoints are under /api/v1/deploy/ (core/deploy_views.py).
PATH = "api/v1/deploy"
NON_IDENTITY = "non_identity"
# Health warns, and netrecon-cf apply --deploy refreshes, a token expiring this soon.
EXPIRY_WARNING = timedelta(days=30)
# What Cloudflare defaults to, in its own format.
TOKEN_DURATION = "8760h"
# Cloudflare's notification for Access service tokens about to expire (a week ahead).
EXPIRY_ALERT_TYPE = "expiring_service_token_alert"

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


def _token_id(rule: object) -> str | None:
    if not isinstance(rule, Mapping) or list(rule) != ["service_token"]:
        return None
    inner = rule["service_token"]
    token_id = inner.get("token_id") if isinstance(inner, Mapping) else None
    return token_id if isinstance(token_id, str) and token_id else None


def policy_token_ids(app: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The service token ids the application's policies let in, and what's wrong with its policies."""
    policies = [p for p in app.get("policies") or [] if isinstance(p, Mapping)]
    if len(policies) != 1:
        return [], [f"expected one policy, found {len(policies)}"]
    policy = policies[0]
    problems = []
    if policy.get("decision") != NON_IDENTITY:
        problems.append(f"policy decision {policy.get('decision')!r}, expected {NON_IDENTITY!r}")
    if policy.get("require") or policy.get("exclude"):
        problems.append("policy has require or exclude rules")
    include = policy.get("include") or []
    ids = [token_id for rule in include if (token_id := _token_id(rule))]
    if not include or len(ids) != len(include):
        problems.append("policy must include only service tokens")
    return ids, problems


@dataclass(frozen=True)
class Token:
    id: str
    name: str
    client_id: str
    expires_at: datetime | None


def _expiry(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def tokens(config: Mapping[str, Any]) -> dict[str, Token]:
    """The account's service tokens by id."""
    found = {}
    for raw in config.get("service_tokens") or []:
        if isinstance(raw, Mapping) and isinstance(raw.get("id"), str):
            token = Token(
                id=raw["id"],
                name=str(raw.get("name") or ""),
                client_id=str(raw.get("client_id") or ""),
                expires_at=_expiry(raw.get("expires_at")),
            )
            found[token.id] = token
    return found


@dataclass(frozen=True)
class Drift:
    """What's wrong with the deploy application, and its tokens that expire soon (not yet a problem)."""

    problems: list[str]
    expiring: list[Token]
    allowed: list[Token]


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
    known = tokens(config)
    allowed = [known[token_id] for token_id in ids if token_id in known]
    if missing := [token_id for token_id in ids if token_id not in known]:
        problems.append(f"policy names missing service tokens: {', '.join(missing)}")
    token_problems, expiring = _token_problems(allowed, client_ids, current)
    return Drift(problems + token_problems, expiring, allowed)


def _token_problems(
    allowed: Sequence[Token], client_ids: Collection[str] | None, now: datetime
) -> tuple[list[str], list[Token]]:
    """Problems with the tokens a deploy application lets in, given those netrecon trusts, and those expiring soon."""
    problems = []
    if client_ids is not None:
        trusted = set(client_ids)
        if untrusted := sorted(t.client_id for t in allowed if t.client_id not in trusted):
            problems.append(f"policy lets in untrusted service tokens: {', '.join(untrusted)}")
        if unused := sorted(trusted - {t.client_id for t in allowed}):
            problems.append(f"trusted client IDs not in policy: {', '.join(unused)}")
    expiring = []
    for token in allowed:
        if token.expires_at is not None and token.expires_at <= now:
            problems.append(f"service token {token.name or token.id} expired")
        elif token.expires_at is not None and token.expires_at - now <= EXPIRY_WARNING:
            expiring.append(token)
    return problems, expiring


def cleanup_note(config: Mapping[str, Any]) -> str | None:
    """A note if the account's inactivity cleanup disables service tokens, as it would the deploy token.

    Cleanup that deletes tokens spares those a policy names, as the deploy policy names its token.
    """
    organization = config.get("organization")
    cleanup = organization.get("service_token_inactivity") if isinstance(organization, Mapping) else None
    if not isinstance(cleanup, Mapping) or cleanup.get("enabled") is not True or cleanup.get("action") != "disable":
        return None
    return f"inactivity cleanup disables service tokens unused for {cleanup.get('inactivity_threshold_days')} days"


def has_expiry_alert(policies: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a notification policy alerts on service tokens about to expire."""
    return any(p.get("alert_type") == EXPIRY_ALERT_TYPE and p.get("enabled") is not False for p in policies)


def expiry_note(token: Token, now: datetime) -> str:
    assert token.expires_at is not None
    days = (token.expires_at - now).days
    return f"service token {token.name or token.id} expires in {days} days"


def install_flags(config: Mapping[str, Any], hostname: str) -> str | None:
    """install.py's flags for the deploy application at ``hostname``, if there's one."""
    aud = app_aud(config, hostname)
    if aud is None:
        return None
    app = find_app(config, hostname)
    assert app is not None
    known = tokens(config)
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
