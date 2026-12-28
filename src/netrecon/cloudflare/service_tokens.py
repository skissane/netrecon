"""Access service tokens, and the Service Auth policies that let them in (#283, #285).

CI's deploy application (``deploy``) and published apps both let clients in
with service tokens. Like ``check``, these are pure functions over
``dump.normalize``'s output.
"""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

NON_IDENTITY = "non_identity"
# Health warns, and netrecon-cf apply refreshes, a token expiring this soon.
EXPIRY_WARNING = timedelta(days=30)
# What Cloudflare defaults to, in its own format.
TOKEN_DURATION = "8760h"
# Cloudflare's notification for Access service tokens about to expire (a week ahead).
EXPIRY_ALERT_TYPE = "expiring_service_token_alert"


@dataclass(frozen=True)
class Token:
    id: str
    name: str
    client_id: str
    expires_at: datetime | None

    @property
    def label(self) -> str:
        return self.name or self.id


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


def by_name(config: Mapping[str, Any]) -> dict[str, list[Token]]:
    """The account's service tokens by name; Cloudflare lets several share one."""
    found: dict[str, list[Token]] = {}
    for token in tokens(config).values():
        found.setdefault(token.name, []).append(token)
    return found


def _token_id(rule: object) -> str | None:
    if not isinstance(rule, Mapping) or list(rule) != ["service_token"]:
        return None
    inner = rule["service_token"]
    token_id = inner.get("token_id") if isinstance(inner, Mapping) else None
    return token_id if isinstance(token_id, str) and token_id else None


def is_service_auth(policy: Mapping[str, Any]) -> bool:
    return policy.get("decision") == NON_IDENTITY


def service_auth_policies(app: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The application's Service Auth policies, which Access applies only to requests with a service token."""
    return [p for p in app.get("policies") or [] if isinstance(p, Mapping) and is_service_auth(p)]


def policy_token_ids(policy: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """The service token ids a Service Auth policy lets in, and what's wrong with it."""
    problems = []
    if not is_service_auth(policy):
        problems.append(f"policy decision {policy.get('decision')!r}, expected {NON_IDENTITY!r}")
    if policy.get("require") or policy.get("exclude"):
        problems.append("policy has require or exclude rules")
    include = policy.get("include") or []
    ids = [token_id for rule in include if (token_id := _token_id(rule))]
    if not include or len(ids) != len(include):
        problems.append("policy must include only service tokens")
    return ids, problems


@dataclass(frozen=True)
class Drift:
    """What's wrong with an application's service tokens, and those that expire soon (not yet a problem)."""

    problems: list[str]
    expiring: list[Token]
    allowed: list[Token]


def allowed_tokens(config: Mapping[str, Any], ids: Sequence[str]) -> tuple[list[Token], list[str]]:
    """The tokens with these ids, and a problem if any are missing from the account."""
    known = tokens(config)
    allowed = [known[token_id] for token_id in ids if token_id in known]
    if missing := [token_id for token_id in ids if token_id not in known]:
        return allowed, [f"policy names missing service tokens: {', '.join(missing)}"]
    return allowed, []


def expiry_problems(allowed: Sequence[Token], now: datetime) -> tuple[list[str], list[Token]]:
    """Expired tokens as problems, and those expiring soon."""
    problems = []
    expiring = []
    for token in allowed:
        if token.expires_at is not None and token.expires_at <= now:
            problems.append(f"service token {token.label} expired")
        elif token.expires_at is not None and token.expires_at - now <= EXPIRY_WARNING:
            expiring.append(token)
    return problems, expiring


def name_problems(allowed: Sequence[Token], names: Collection[str]) -> list[str]:
    """Problems with the tokens a policy lets in, given the names it should."""
    problems = []
    if unlisted := sorted({t.label for t in allowed} - set(names)):
        problems.append(f"policy lets in unlisted service tokens: {', '.join(unlisted)}")
    if absent := sorted(set(names) - {t.name for t in allowed}):
        problems.append(f"service tokens not in policy: {', '.join(absent)}")
    return problems


def app_drift(
    config: Mapping[str, Any], app: Mapping[str, Any], names: Collection[str], now: datetime | None = None
) -> Drift:
    """Problems with a published app's Service Auth policy, given the token names it should let in.

    Without the account's service tokens in ``config``, only the policy's shape is checked.
    """
    policies = service_auth_policies(app)
    if not names:
        found = ", ".join(f'"{p.get("name") or p.get("id")}"' for p in policies)
        return Drift([f"unexpected service auth policy {found}"] if policies else [], [], [])
    if len(policies) != 1:
        return Drift([f"expected one service auth policy, found {len(policies)}"], [], [])
    ids, problems = policy_token_ids(policies[0])
    if "service_tokens" not in config:
        return Drift(problems, [], [])
    allowed, missing = allowed_tokens(config, ids)
    problems += missing + name_problems(allowed, names)
    expired, expiring = expiry_problems(allowed, now or datetime.now(UTC))
    return Drift(problems + expired, expiring, allowed)


def cleanup_note(config: Mapping[str, Any]) -> str | None:
    """A note if the account's inactivity cleanup disables service tokens, as it would an infrequent client's.

    Cleanup that deletes tokens spares those a policy names, as netrecon's policies name theirs.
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
    return f"service token {token.label} expires in {days} days"
