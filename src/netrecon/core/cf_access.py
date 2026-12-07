"""Automatic login via Cloudflare Access RS256 JWTs.

Requests arriving through Cloudflare Access carry a signed JWT in the
``Cf-Access-Jwt-Assertion`` header. When both ``NETRECON_CF_ACCESS_TEAM_DOMAIN``
and ``NETRECON_CF_ACCESS_AUD`` are configured, GET and HEAD requests are verified
against the team's JWKS and logged in as the matching active Django user (matched
case-insensitively by email, with no autoprovisioning). Any error fails closed to
the normal admin login form.
"""

import logging
import threading
from collections.abc import Callable
from typing import Any, override

import jwt
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model, login
from django.contrib.auth.backends import BaseBackend
from django.contrib.auth.models import User
from django.http import HttpRequest, HttpResponseBase

logger = logging.getLogger(__name__)

HEADER_NAME = "Cf-Access-Jwt-Assertion"
LOGOUT_URL = "/cdn-cgi/access/logout"
JWKS_TIMEOUT = 5
JWKS_CACHE_LIFESPAN = 3600
ALLOWED_ALGORITHMS = ["RS256"]

_client_lock = threading.Lock()
_jwk_client: tuple[str, jwt.PyJWKClient] | None = None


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


def verify_token(token: str) -> str | None:
    """Verify a Cloudflare Access JWT and return the stripped email claim, or None on any failure."""
    team_domain = settings.NETRECON_CF_ACCESS_TEAM_DOMAIN
    aud = settings.NETRECON_CF_ACCESS_AUD
    if not (team_domain and aud):
        return None
    url = jwks_url(team_domain)
    try:
        signing_key = _get_jwk_client(url).get_signing_key_from_jwt(token)
    except jwt.PyJWKClientConnectionError as error:
        logger.warning("cf-access: JWKS unreachable: %s", error)
        return None
    except jwt.PyJWKClientError:
        logger.info("cf-access: unknown kid")
        return None
    except jwt.PyJWTError:
        logger.info("cf-access: invalid token")
        return None

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            key=signing_key.key,
            algorithms=ALLOWED_ALGORITHMS,
            audience=aud,
            issuer=team_domain,
            options={"require": ["exp", "iss", "aud", "email"]},
        )
    except jwt.ExpiredSignatureError:
        logger.info("cf-access: token expired")
        return None
    except jwt.InvalidAudienceError:
        logger.info("cf-access: aud mismatch")
        return None
    except jwt.InvalidIssuerError:
        logger.info("cf-access: iss mismatch")
        return None
    except jwt.InvalidSignatureError:
        logger.info("cf-access: invalid signature")
        return None
    except jwt.InvalidAlgorithmError:
        logger.info("cf-access: invalid algorithm")
        return None
    except jwt.MissingRequiredClaimError:
        logger.info("cf-access: missing claim")
        return None
    except jwt.PyJWTError:
        logger.info("cf-access: invalid token")
        return None

    email = payload.get("email")
    if not isinstance(email, str) or not email.strip():
        logger.info("cf-access: missing email")
        return None
    return email.strip()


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
