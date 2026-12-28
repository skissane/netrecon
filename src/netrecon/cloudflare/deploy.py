"""The Access application CI deploys netrecon through (#283), and its service token.

It covers only netrecon's deploy path, with one Service Auth (``non_identity``)
policy that lets in only service tokens, so the token never reaches the rest of
the UI, whose own application keeps its email policies. Like ``check``, these are
pure functions over ``dump.normalize``'s output.
"""

from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from netrecon.cloudflare import service_tokens, token_paths
from netrecon.cloudflare.service_tokens import Drift, Token

# netrecon's deploy endpoints are under /api/v1/deploy/ (core/deploy_views.py).
PATH = "api/v1/deploy"
DEPLOY_APP = "Deploy app"
DEPLOY_POLICY = "Deploy policy"
DEPLOY_TOKEN = "Deploy token"


def domain(hostname: str) -> str:
    """The deploy application's domain for netrecon at ``hostname``."""
    return token_paths.domain(hostname, PATH)


def find_apps(config: Mapping[str, Any], hostname: str) -> list[Mapping[str, Any]]:
    """The Access applications covering netrecon's deploy path at ``hostname``."""
    return token_paths.find_apps(config, hostname, PATH)


def find_app(config: Mapping[str, Any], hostname: str) -> Mapping[str, Any] | None:
    """The one deploy application at ``hostname``, or None if there's none or more than one."""
    return token_paths.find_app(config, hostname, PATH)


def app_aud(config: Mapping[str, Any], hostname: str) -> str | None:
    """The deploy application's AUD, if there's one at ``hostname``."""
    return token_paths.app_aud(config, hostname, PATH)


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
    ids, problems, one = token_paths.shape(config, hostname, PATH, label="deploy", aud=aud)
    if not one or "service_tokens" not in config:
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
    ids = sorted(known[token_id].client_id for token_id in token_paths.policy_token_ids(app)[0] if token_id in known)
    flags = f"--cf-deploy-aud={aud}"
    if ids:
        flags += f" --cf-deploy-client-ids={','.join(ids)}"
    return flags


def audiences(aud: str, *others: str | None) -> list[str]:
    """The AUDs cloudflared should accept for a hostname: its own application's, then its paths' (deploy's too)."""
    return list(dict.fromkeys([aud, *(other for other in others if other)]))


def same_audiences(aud_tag: object, wanted: Sequence[str]) -> bool:
    return isinstance(aud_tag, list) and sorted(aud_tag) == sorted(wanted)
