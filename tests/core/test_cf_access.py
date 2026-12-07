import json
import logging
import time
from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth.models import User
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.core import cf_access

TEAM_DOMAIN = "https://example.cloudflareaccess.com"
AUD = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _make_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return jwk


def _sign_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    kid: str = "kid-1",
    email: str | None = "admin@example.com",
    aud: str | list[str] | None = AUD,
    iss: str | None = TEAM_DOMAIN,
    exp_offset: int = 300,
    include_exp: bool = True,
) -> str:
    payload: dict[str, Any] = {}
    if email is not None:
        payload["email"] = email
    if aud is not None:
        payload["aud"] = aud
    if iss is not None:
        payload["iss"] = iss
    if include_exp:
        payload["exp"] = int(time.time()) + exp_offset
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture(scope="module")
def rsa_keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    return _make_rsa_key(), _make_rsa_key()


@pytest.fixture(autouse=True)
def _reset_jwk_client() -> Iterator[None]:
    cf_access.reset_jwk_client()
    yield
    cf_access.reset_jwk_client()


@pytest.fixture
def cf_enabled(settings: Settings) -> Settings:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = TEAM_DOMAIN
    settings.NETRECON_CF_ACCESS_AUD = AUD
    return settings


@pytest.fixture
def mock_jwks(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
) -> dict[str, Any]:
    key1, _ = rsa_keys
    state: dict[str, Any] = {
        "jwks": {"keys": [_public_jwk(key1, "kid-1")]},
        "fetches": 0,
        "error": None,
    }

    def fake_fetch_data(self: jwt.PyJWKClient) -> dict[str, Any]:
        state["fetches"] += 1
        if state["error"] is not None:
            raise state["error"]
        return dict(state["jwks"])

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fake_fetch_data)
    return state


@pytest.mark.django_db
def test_valid_token_logs_in_on_get_and_head(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
) -> None:
    key1, _ = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    # Case-insensitive email match.
    token = _sign_jwt(key1, email="Admin@Example.COM")

    client = Client()
    response = client.get("/admin/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 200
    assert client.session["_auth_user_backend"] == "netrecon.core.cf_access.CloudflareAccessBackend"
    assert mock_jwks["fetches"] == 1

    # Subsequent request uses the Django session without re-verifying or refetching.
    assert client.get("/admin/").status_code == 200
    assert mock_jwks["fetches"] == 1

    # HEAD also auto-logs in a fresh session (reusing the cached JWKS).
    head_client = Client()
    head_response = head_client.head("/admin/", headers={cf_access.HEADER_NAME: token})
    assert head_response.status_code == 200
    assert "_auth_user_id" in head_client.session
    assert mock_jwks["fetches"] == 1


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("kwargs", "expected_log"),
    [
        ({"aud": "wrong-aud"}, "cf-access: Audience doesn't match"),
        ({"iss": "https://other.cloudflareaccess.com"}, "cf-access: Invalid issuer"),
        ({"exp_offset": -60}, "cf-access: Signature has expired"),
        ({"include_exp": False}, 'cf-access: Token is missing the "exp" claim'),
        ({"email": None}, 'cf-access: Token is missing the "email" claim'),
        ({"email": "   "}, "cf-access: missing email"),
    ],
)
def test_rejected_tokens_fail_closed(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
    kwargs: dict[str, Any],
    expected_log: str,
) -> None:
    key1, _ = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    token = _sign_jwt(key1, **kwargs)

    client = Client()
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = client.get("/admin/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 302
    assert "/admin/login/" in response["Location"]
    assert expected_log in caplog.text
    assert token not in caplog.text


@pytest.mark.django_db
def test_forged_signature_fails_closed(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, key2 = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    # Signed with key2, but claims kid-1 (which maps to key1 in JWKS).
    token = _sign_jwt(key2, kid="kid-1")

    client = Client()
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = client.get("/admin/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 302
    assert "/admin/login/" in response["Location"]
    assert "cf-access: Signature verification failed" in caplog.text


@pytest.mark.django_db
def test_wrong_algorithm_and_malformed_token_fail_closed(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    # Malformed token.
    client = Client()
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = client.get("/admin/", headers={cf_access.HEADER_NAME: "not-a-jwt"})
    assert response.status_code == 302
    assert "cf-access: Not enough segments" in caplog.text

    # HS256 token claiming kid-1 (algorithm confusion).
    caplog.clear()
    hs_token = jwt.encode(
        {"email": "admin@example.com", "aud": AUD, "iss": TEAM_DOMAIN, "exp": int(time.time()) + 300},
        "a-symmetric-secret-key-long-enough-32b",
        algorithm="HS256",
        headers={"kid": "kid-1"},
    )
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = client.get("/admin/", headers={cf_access.HEADER_NAME: hs_token})
    assert response.status_code == 302
    assert "cf-access: The specified alg value is not allowed" in caplog.text


@pytest.mark.django_db
def test_unknown_and_retired_kid(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
) -> None:
    key1, key2 = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    # Initial request caches kid-1.
    assert Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1, kid="kid-1")}).status_code == 200
    assert mock_jwks["fetches"] == 1

    # Key rotates to kid-2; unknown kid triggers a refetch and succeeds.
    mock_jwks["jwks"] = {"keys": [_public_jwk(key2, "kid-2")]}
    assert Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key2, kid="kid-2")}).status_code == 200
    assert mock_jwks["fetches"] == 2

    # Retired kid-1 is no longer in the JWKS and fails closed.
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1, kid="kid-1")})
    assert response.status_code == 302
    assert "cf-access: Unable to find a signing key" in caplog.text

    # Completely unknown kid also fails closed.
    caplog.clear()
    cf_access.reset_jwk_client()
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key2, kid="kid-never-existed")})
    assert response.status_code == 302
    assert "cf-access: Unable to find a signing key" in caplog.text


@pytest.mark.django_db
def test_jwks_unreachable_logs_warning_and_fails_closed(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
) -> None:
    key1, _ = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    mock_jwks["error"] = jwt.PyJWKClientConnectionError("timed out")

    with caplog.at_level(logging.WARNING, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1)})
    assert response.status_code == 302
    assert "/admin/login/" in response["Location"]
    assert "cf-access: JWKS unreachable" in caplog.text


@pytest.mark.django_db
def test_unknown_ambiguous_and_inactive_users_fail_closed(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
) -> None:
    key1, _ = rsa_keys

    # Unknown email: no autoprovisioning.
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1, email="nobody@example.com")})
    assert response.status_code == 302
    assert "cf-access: unknown email" in caplog.text
    assert User.objects.count() == 0

    # Inactive user.
    caplog.clear()
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret", is_active=False)
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1, email="admin@example.com")})
    assert response.status_code == 302
    assert "cf-access: inactive user" in caplog.text

    # Ambiguous email (two users with emails differing only by case).
    caplog.clear()
    User.objects.filter(username="netadmin").update(is_active=True)
    User.objects.create_user(username="other", email="ADMIN@example.com", password="secret", is_staff=True)
    with caplog.at_level(logging.INFO, logger="netrecon.core.cf_access"):
        response = Client().get("/admin/", headers={cf_access.HEADER_NAME: _sign_jwt(key1, email="admin@example.com")})
    assert response.status_code == 302
    assert "cf-access: ambiguous email" in caplog.text


@pytest.mark.django_db
def test_post_without_session_does_not_auto_login(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
) -> None:
    key1, _ = rsa_keys
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    token = _sign_jwt(key1)

    client = Client()
    response = client.post("/admin/settings/fingerbank-key/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 302
    assert "/admin/login/" in response["Location"]
    assert "_auth_user_id" not in client.session
    assert mock_jwks["fetches"] == 0


@pytest.mark.django_db
def test_logout_with_and_without_header(
    cf_enabled: Settings,
    mock_jwks: dict[str, Any],
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
) -> None:
    key1, _ = rsa_keys
    user = User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    token = _sign_jwt(key1)

    # POST /admin/logout/ with header logs out of Django and redirects to /cdn-cgi/access/logout.
    client = Client()
    client.force_login(user)
    response = client.post("/admin/logout/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 302
    assert response["Location"] == cf_access.LOGOUT_URL
    assert "_auth_user_id" not in client.session

    # POST /admin/logout/ without header uses normal Django admin logout.
    client.force_login(user)
    normal = client.post("/admin/logout/")
    assert normal.status_code == 200
    assert "_auth_user_id" not in client.session

    # GET /admin/logout/ is rejected with 405 (unchanged).
    client.force_login(user)
    assert client.get("/admin/logout/", headers={cf_access.HEADER_NAME: token}).status_code == 405


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("team_domain", "aud"),
    [
        ("", ""),
        (TEAM_DOMAIN, ""),
        ("", AUD),
    ],
)
def test_feature_off_ignores_header_and_never_builds_client(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    team_domain: str,
    aud: str,
) -> None:
    key1, _ = rsa_keys
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = team_domain
    settings.NETRECON_CF_ACCESS_AUD = aud
    user = User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")
    token = _sign_jwt(key1)

    def fail_if_called(*args: object, **kwargs: object) -> object:
        raise AssertionError("PyJWKClient should not be built when Cloudflare Access is disabled")

    monkeypatch.setattr(jwt, "PyJWKClient", fail_if_called)

    client = Client()
    response = client.get("/admin/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 302
    assert "/admin/login/" in response["Location"]

    # Logout with header also stays unchanged when the feature is off.
    client.force_login(user)
    logout_resp = client.post("/admin/logout/", headers={cf_access.HEADER_NAME: token})
    assert logout_resp.status_code == 200
