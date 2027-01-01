"""Automatic login via Cloudflare Access RS256 JWTs.

Requests arriving through Cloudflare Access carry a signed JWT in the
``Cf-Access-Jwt-Assertion`` header. When both ``NETRECON_CF_ACCESS_TEAM_DOMAIN``
and ``NETRECON_CF_ACCESS_AUD`` are configured, GET and HEAD requests are verified
against the team's JWKS and logged in as the matching active Django user (matched
case-insensitively by email, with no autoprovisioning). Any error fails closed to
the normal admin login form.
"""

import json
import logging
import math
import threading
from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, override

import jwt
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model, login
from django.contrib.auth.backends import BaseBackend
from django.contrib.auth.models import User
from django.http import HttpRequest, HttpResponseBase
from django.utils import timezone

from netrecon.core.durations import format_duration

logger = logging.getLogger(__name__)

HEADER_NAME = "Cf-Access-Jwt-Assertion"
LOGOUT_URL = "/cdn-cgi/access/logout"
IDENTITY_URL = "/cdn-cgi/access/get-identity"
BACKEND_PATH = "netrecon.core.cf_access.CloudflareAccessBackend"
JWKS_TIMEOUT = 5
JWKS_CACHE_LIFESPAN = 3600
ALLOWED_ALGORITHMS = ["RS256"]

_client_lock = threading.Lock()
_jwk_client: tuple[str, jwt.PyJWKClient] | None = None


class TokenStatus(StrEnum):
    VERIFIED = "verified"
    INVALID = "invalid"
    UNVERIFIED = "unverified"


@dataclass(frozen=True)
class ClaimTimestamp:
    claim: str
    dt: datetime
    iso: str
    relative: str | None = None


@dataclass(frozen=True)
class TokenInspection:
    status: TokenStatus
    reason: str
    alg: str | None
    kid: str | None
    claims_json: str | None
    timestamps: tuple[ClaimTimestamp, ...]


def is_enabled() -> bool:
    """Whether Cloudflare Access login is configured (both team domain and AUD set)."""
    return bool(settings.NETRECON_CF_ACCESS_TEAM_DOMAIN and settings.NETRECON_CF_ACCESS_AUD)


def jwks_url(team_domain: str) -> str:
    """The team's Cloudflare Access JWKS endpoint."""
    return f"{team_domain}/cdn-cgi/access/certs"


def _get_jwk_client(url: str) -> jwt.PyJWKClient:
    """Return a cached PyJWKClient for ``url``, constructing it lazily."""
    global _jwk_client
    with _client_lock:
        if _jwk_client is None or _jwk_client[0] != url:
            client = jwt.PyJWKClient(
                url,
                cache_jwk_set=True,
                lifespan=JWKS_CACHE_LIFESPAN,
                timeout=JWKS_TIMEOUT,
            )
            _jwk_client = (url, client)
        return _jwk_client[1]


def reset_jwk_client() -> None:
    """Clear the cached PyJWKClient (for tests)."""
    global _jwk_client
    with _client_lock:
        _jwk_client = None


def fetch_jwks_key_count() -> int:
    """Fetch the configured team's JWKS fresh and return the number of signing keys."""
    url = jwks_url(settings.NETRECON_CF_ACCESS_TEAM_DOMAIN)
    return len(_get_jwk_client(url).get_signing_keys(refresh=True))


def _verification_error_reason(error: jwt.PyJWTError) -> str:
    """Map a PyJWT verification error to a short human-readable failure reason."""
    if isinstance(error, jwt.PyJWKClientConnectionError):
        return "JWKS unreachable"
    if isinstance(error, jwt.PyJWKClientError):
        return "unknown kid"
    if isinstance(error, jwt.InvalidSignatureError):
        return "bad signature"
    if isinstance(error, jwt.InvalidAlgorithmError):
        return "disallowed alg"
    if isinstance(error, jwt.ExpiredSignatureError):
        return "expired"
    if isinstance(error, jwt.ImmatureSignatureError):
        return "not yet valid (nbf)"
    if isinstance(error, jwt.InvalidAudienceError):
        return "aud mismatch"
    if isinstance(error, jwt.InvalidIssuerError):
        return "iss mismatch"
    if isinstance(error, jwt.MissingRequiredClaimError):
        return f"missing claim: {error.claim}"
    if isinstance(error, jwt.InvalidIssuedAtError):
        return "bad iat"
    return str(error)


def _verify_jwt(token: str, *, log: bool = False) -> tuple[dict[str, Any] | None, str | None]:
    """Verify a user's ``token`` against the configured team's JWKS and claims.

    Returns ``(payload, None)`` on success or ``(None, reason)`` on failure.
    """
    if not is_enabled():
        return None, "Access login off"
    return _decode(token, aud=settings.NETRECON_CF_ACCESS_AUD, identity="email", log=log)


def _decode(token: str, *, aud: str, identity: str, log: bool) -> tuple[dict[str, Any] | None, str | None]:
    """Verify ``token`` for the application ``aud``, requiring a non-empty ``identity`` claim."""
    team_domain = settings.NETRECON_CF_ACCESS_TEAM_DOMAIN
    url = jwks_url(team_domain)
    try:
        signing_key = _get_jwk_client(url).get_signing_key_from_jwt(token)
        payload: dict[str, Any] = jwt.decode(
            token,
            key=signing_key.key,
            algorithms=ALLOWED_ALGORITHMS,
            audience=aud,
            issuer=team_domain,
            options={"require": ["exp", "iss", "aud", identity]},
        )
    except jwt.PyJWKClientConnectionError as error:
        if log:
            logger.warning("cf-access: JWKS unreachable: %s", error)
        return None, _verification_error_reason(error)
    except jwt.PyJWTError as error:
        if log:
            logger.info("cf-access: %s", error)
        return None, _verification_error_reason(error)

    value = payload.get(identity)
    if not isinstance(value, str) or not value.strip():
        if log:
            logger.info("cf-access: missing %s", identity)
        return None, f"empty {identity}"
    return payload, None


def deploy_is_enabled() -> bool:
    """Whether deploys with a service token are configured (team domain, deploy AUD and client IDs)."""
    return bool(
        settings.NETRECON_CF_ACCESS_TEAM_DOMAIN
        and settings.NETRECON_CF_DEPLOY_AUD
        and settings.NETRECON_CF_DEPLOY_CLIENT_IDS
    )


def rest_api_is_enabled() -> bool:
    """Whether REST API clients with a service token are configured (team domain, API AUD and client IDs)."""
    return bool(
        settings.NETRECON_CF_ACCESS_TEAM_DOMAIN
        and settings.NETRECON_CF_REST_API_AUD
        and settings.NETRECON_CF_REST_API_CLIENT_IDS
    )


def _trusted_client_id(token: str, *, aud: str, client_ids: Collection[str]) -> tuple[str | None, str]:
    """The client ID of the trusted service token whose Access JWT for ``aud`` is ``token``, or None and why not.

    A service token's JWT names its client ID in ``common_name``.
    """
    payload, reason = _decode(token, aud=aud, identity="common_name", log=True)
    if payload is None:
        return None, reason or "verification failed"
    client_id = str(payload["common_name"]).strip()
    if client_id not in client_ids:
        logger.info("cf-access: untrusted service token")
        return None, "untrusted service token"
    return client_id, ""


def verify_service_token(token: str) -> tuple[str | None, str]:
    """The client ID of the trusted deploy service token that ``token`` (an Access JWT) is for, or None and why not.

    Only the deploy endpoint's own Access application issues tokens for its AUD.
    """
    if not deploy_is_enabled():
        return None, "deploy off"
    return _trusted_client_id(
        token, aud=settings.NETRECON_CF_DEPLOY_AUD, client_ids=settings.NETRECON_CF_DEPLOY_CLIENT_IDS
    )


def verify_rest_api_service_token(token: str) -> tuple[str | None, str]:
    """The client ID of the trusted REST API service token that ``token`` (an Access JWT) is for, or None and why not.

    Only the REST API's own Access application issues tokens for its AUD.
    """
    if not rest_api_is_enabled():
        return None, "REST API service tokens off"
    return _trusted_client_id(
        token, aud=settings.NETRECON_CF_REST_API_AUD, client_ids=settings.NETRECON_CF_REST_API_CLIENT_IDS
    )


def verify_token(token: str) -> str | None:
    """Verify a Cloudflare Access JWT and return the stripped email claim, or None on any failure."""
    payload, _reason = _verify_jwt(token, log=True)
    if payload is None:
        return None
    return str(payload["email"]).strip()


def _parse_claim_timestamps(claims: dict[str, Any], now: datetime) -> tuple[ClaimTimestamp, ...]:
    """Extract numeric ``exp``, ``iat`` and ``nbf`` claims as UTC timestamps."""
    timestamps: list[ClaimTimestamp] = []
    for claim_name in ("exp", "iat", "nbf"):
        raw = claims.get(claim_name)
        if not isinstance(raw, (int, float)) or isinstance(raw, bool) or not math.isfinite(raw):
            continue
        try:
            dt = datetime.fromtimestamp(raw, tz=UTC)
        except OverflowError, OSError, ValueError:
            continue
        iso = f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}Z"
        relative: str | None = None
        if claim_name == "exp":
            if dt > now:
                relative = f"in {format_duration(dt - now, whole_seconds=True)}"
            elif dt < now:
                relative = f"expired {format_duration(now - dt, whole_seconds=True)} ago"
            else:
                relative = "expired"
        timestamps.append(ClaimTimestamp(claim=claim_name, dt=dt, iso=iso, relative=relative))
    return tuple(timestamps)


def inspect_token(token: str, *, now: datetime | None = None) -> TokenInspection:
    """Decode and (when enabled) verify a Cloudflare Access JWT for display.

    Never stores the raw token or its signature on the returned object.
    """
    current_time = now or timezone.now()
    try:
        header = jwt.get_unverified_header(token)
        claims: Any = jwt.decode(
            token,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "verify_iss": False,
            },
        )
    except jwt.PyJWTError as error:
        return TokenInspection(
            status=TokenStatus.INVALID,
            reason=f"malformed: {error}",
            alg=None,
            kid=None,
            claims_json=None,
            timestamps=(),
        )

    if not isinstance(claims, dict):
        return TokenInspection(
            status=TokenStatus.INVALID,
            reason="malformed: payload not an object",
            alg=None,
            kid=None,
            claims_json=None,
            timestamps=(),
        )

    raw_alg = header.get("alg")
    raw_kid = header.get("kid")
    alg = str(raw_alg) if raw_alg is not None else None
    kid = str(raw_kid) if raw_kid is not None else None
    claims_json = json.dumps(claims, indent=2, sort_keys=True, ensure_ascii=False)
    timestamps = _parse_claim_timestamps(claims, current_time)

    if not is_enabled():
        return TokenInspection(
            status=TokenStatus.UNVERIFIED,
            reason="Access login off",
            alg=alg,
            kid=kid,
            claims_json=claims_json,
            timestamps=timestamps,
        )

    payload, reason = _verify_jwt(token, log=False)
    if payload is not None:
        return TokenInspection(
            status=TokenStatus.VERIFIED,
            reason="",
            alg=alg,
            kid=kid,
            claims_json=claims_json,
            timestamps=timestamps,
        )
    return TokenInspection(
        status=TokenStatus.INVALID,
        reason=reason or "verification failed",
        alg=alg,
        kid=kid,
        claims_json=claims_json,
        timestamps=timestamps,
    )


class CloudflareAccessBackend(BaseBackend):
    """Authenticate an existing active Django user from a verified Cloudflare Access JWT."""

    @override
    def authenticate(
        self,
        request: HttpRequest | None,
        cf_access_token: str | None = None,
        **kwargs: Any,
    ) -> User | None:
        if not is_enabled() or not cf_access_token:
            return None
        email = verify_token(cf_access_token)
        if email is None:
            return None
        matches = list(get_user_model().objects.filter(email__iexact=email)[:2])
        if not matches:
            logger.info("cf-access: unknown email")
            return None
        if len(matches) > 1:
            logger.info("cf-access: ambiguous email")
            return None
        user = matches[0]
        if not user.is_active:
            logger.info("cf-access: inactive user")
            return None
        return user

    @override
    def get_user(self, user_id: Any) -> User | None:
        return get_user_model().objects.filter(pk=user_id, is_active=True).first()


class CloudflareAccessMiddleware:
    """Auto-login on GET and HEAD requests carrying a valid Cloudflare Access JWT."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        if (
            is_enabled()
            and request.method in ("GET", "HEAD")
            and not request.user.is_authenticated
            and (token := request.headers.get(HEADER_NAME))
        ):
            user = authenticate(request, cf_access_token=token)
            if user is not None:
                login(request, user)
        return self.get_response(request)
