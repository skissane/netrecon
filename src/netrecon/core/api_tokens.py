"""Long-lived tokens for the REST API (issue #186), and its authentication.

An API token is a JWT signed with netrecon's own key (``jwt_auth``). It has an
audience of its own, ``API_AUDIENCE``, so a token signed with that key for
anything else can't stand in for it.

Each token has an ``APIToken`` row, keyed by its ``jti``, which records its
scope and can be revoked.

The token is shown once, when ``create_token`` makes it (the ``api_token``
management command, or the admin's API token page), and never stored.

Through Cloudflare Access, a client can instead show a service token that the
API's own Access application lets in (#303). Access vouches for it with a JWT,
and ``ServiceTokenAuth`` accepts one whose client ID netrecon trusts, for
reading only.
"""

import datetime
import logging
import secrets
from dataclasses import dataclass
from typing import Any, override

import jwt
from django.contrib.auth.models import User
from django.http import HttpRequest
from django.utils import timezone
from ninja.security import APIKeyHeader, HttpBearer, SessionAuthSuperUser

from netrecon.core import cf_access, jwt_auth
from netrecon.core.models import APIToken

logger = logging.getLogger(__name__)

API_AUDIENCE = "netrecon-api"
# How long a new token lasts unless asked otherwise, and at most.
DEFAULT_DAYS = 365
MAX_DAYS = 3650
# Methods a read-only token may use.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def create_token(user: User, name: str, *, scope: str, expires_at: datetime.datetime) -> tuple[APIToken, str]:
    """A new ``APIToken`` row for ``user``, and its signed JWT."""
    if scope not in APIToken.Scope.values:
        raise ValueError(f"unknown scope: {scope}")
    key, kid = jwt_auth.signing_key()
    row = APIToken.objects.create(
        user=user, name=name, jti=secrets.token_urlsafe(16), scope=scope, expires_at=expires_at
    )
    claims = {
        "iss": jwt_auth.JWT_ISSUER,
        "aud": API_AUDIENCE,
        "sub": str(user.pk),
        "jti": row.jti,
        "scope": scope,
        "iat": row.created_at,
        "exp": expires_at,
    }
    return row, jwt.encode(claims, key, algorithm=jwt_auth.JWT_ALGORITHM, headers={"kid": kid})


def token_problem(token: str, method: str) -> tuple[APIToken | None, str | None]:
    """``token``'s ``APIToken`` and ``None`` if it allows a ``method`` request,
    else ``None`` and why it doesn't."""
    key, _ = jwt_auth.signing_key()
    try:
        claims = jwt.decode(
            token,
            key.public_key(),
            algorithms=[jwt_auth.JWT_ALGORITHM],
            audience=API_AUDIENCE,
            issuer=jwt_auth.JWT_ISSUER,
            options={"require": ["exp", "sub", "jti"]},
        )
    except jwt.InvalidTokenError as e:
        return None, str(e)
    row = APIToken.objects.select_related("user").filter(jti=claims["jti"]).first()
    if row is None:
        return None, "unknown token"
    if row.revoked_at is not None:
        return None, "revoked"
    if str(row.user_id) != claims["sub"]:
        return None, "issued for another user"
    if not (row.user.is_active and row.user.is_superuser):
        return None, "user is not an active superuser"
    if row.scope != APIToken.Scope.READ_WRITE and method not in SAFE_METHODS:
        return None, f"scope {row.scope} does not allow {method}"
    return row, None


def revoke(row: APIToken) -> bool:
    """Revoke ``row``'s token; ``False`` if it already was."""
    if row.revoked_at is not None:
        return False
    row.revoked_at = timezone.now()
    row.save(update_fields=["revoked_at"])
    return True


class APITokenAuth(HttpBearer):
    """Ninja auth: an ``Authorization: Bearer`` API token.

    On success, ``request.auth`` is the ``APIToken``, and ``request.user`` is
    left as it was. A token that fails is logged, and the request gets a 401.
    """

    @override
    def authenticate(self, request: HttpRequest, token: str) -> Any:
        row, problem = token_problem(token, request.method or "")
        if row is None:
            logger.warning("rejected API token: %s", problem)
            return None
        return row


@dataclass(frozen=True)
class ServiceToken:
    """A Cloudflare Access service token that the REST API trusts."""

    client_id: str


class ServiceTokenAuth(APIKeyHeader):
    """Ninja auth: the JWT Cloudflare Access sends for a trusted service token.

    On success, ``request.auth`` is the ``ServiceToken``. It allows only reads,
    whatever the endpoint. A request with an ``Authorization`` header is left to
    ``APITokenAuth``, so a bad API token isn't rescued by a service token.
    """

    param_name = cf_access.HEADER_NAME

    @override
    def __call__(self, request: HttpRequest) -> Any:
        if not cf_access.rest_api_is_enabled() or "Authorization" in request.headers:
            return None
        return super().__call__(request)

    @override
    def authenticate(self, request: HttpRequest, key: str | None) -> Any:
        if not key:
            return None
        # cf_access logs why a token fails; nothing from the token goes in these lines.
        client_id = cf_access.verify_rest_api_service_token(key)[0]
        if client_id is None:
            logger.info("rejected service token")
            return None
        if request.method not in SAFE_METHODS:
            logger.warning("rejected service token: read-only")
            return None
        return ServiceToken(client_id)


class SessionAuth(SessionAuthSuperUser):
    """Ninja auth: a logged-in superuser's session, unless the request has an ``Authorization`` header.

    Such a request is ``APITokenAuth``'s alone, so a bad API token isn't rescued by a session.
    """

    @override
    def __call__(self, request: HttpRequest) -> Any:
        if "Authorization" in request.headers:
            return None
        return super().__call__(request)


# Every API endpoint accepts an API token, a trusted Cloudflare Access service
# token, or a logged-in superuser's session (so the API can be tried from the
# browser; Ninja checks CSRF for unsafe methods with a session). The API's data
# is what the admin shows superusers.
API_AUTH = [APITokenAuth(), ServiceTokenAuth(), SessionAuth()]
