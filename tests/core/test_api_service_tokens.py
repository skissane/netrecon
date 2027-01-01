"""Tests for REST API clients with a Cloudflare Access service token (#303)."""

import logging
from datetime import timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth.models import User
from django.test import Client, RequestFactory
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.core import api_tokens, cf_access
from netrecon.core.api_tokens import ServiceToken, ServiceTokenAuth
from netrecon.core.models import APIToken
from tests.core.cf_jwt import AUD, TEAM_DOMAIN, sign_jwt
from tests.core.test_deploy import DEPLOY_AUD

REST_API_AUD = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
CLIENT_ID = "fedcba9876543210fedcba9876543210.access"
URL = "/api/v1/devices"


@pytest.fixture
def rest_api_on(settings: Settings, mock_jwks: dict[str, Any]) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = TEAM_DOMAIN
    settings.NETRECON_CF_ACCESS_AUD = AUD
    settings.NETRECON_CF_REST_API_AUD = REST_API_AUD
    settings.NETRECON_CF_REST_API_CLIENT_IDS = frozenset({CLIENT_ID})


def service_jwt(key: rsa.RSAPrivateKey, *, aud: str = REST_API_AUD, client_id: str = CLIENT_ID) -> str:
    return sign_jwt(key, email=None, aud=aud, extra_claims={"common_name": client_id, "sub": ""})


def get(client: Client, token: str, **headers: str) -> int:
    return client.get(URL, headers={cf_access.HEADER_NAME: token, **headers}).status_code


@pytest.mark.django_db
@pytest.mark.usefixtures("rest_api_on")
def test_trusted_service_token_reads(client: Client, rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> None:
    response = client.get(URL, headers={cf_access.HEADER_NAME: service_jwt(rsa_keys[0])})
    assert response.status_code == 200
    assert response.json() == {"count": 0, "items": []}


@pytest.mark.django_db
@pytest.mark.usefixtures("rest_api_on")
@pytest.mark.parametrize(
    ("aud", "client_id", "reason"),
    [
        (REST_API_AUD, "other.access", "untrusted service token"),
        (DEPLOY_AUD, CLIENT_ID, "Audience doesn't match"),
        (AUD, CLIENT_ID, "Audience doesn't match"),
    ],
)
def test_other_service_tokens_refused(
    client: Client,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    caplog: pytest.LogCaptureFixture,
    aud: str,
    client_id: str,
    reason: str,
) -> None:
    with caplog.at_level(logging.INFO, logger="netrecon.core"):
        assert get(client, service_jwt(rsa_keys[0], aud=aud, client_id=client_id)) == 401
    assert "rejected service token" in caplog.text
    assert reason in caplog.text


@pytest.mark.django_db
@pytest.mark.usefixtures("rest_api_on")
def test_wrong_key_and_login_jwt_refused(client: Client, rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> None:
    assert get(client, service_jwt(rsa_keys[1])) == 401
    # A person's JWT for the API's application names no service token.
    assert get(client, sign_jwt(rsa_keys[0], aud=REST_API_AUD)) == 401
    assert get(client, "not-a-jwt") == 401


@pytest.mark.django_db
def test_off_until_configured(
    client: Client,
    settings: Settings,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    mock_jwks: dict[str, object],
) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = TEAM_DOMAIN
    settings.NETRECON_CF_REST_API_AUD = REST_API_AUD
    settings.NETRECON_CF_REST_API_CLIENT_IDS = frozenset()
    assert not cf_access.rest_api_is_enabled()
    assert get(client, service_jwt(rsa_keys[0])) == 401
    assert cf_access.verify_rest_api_service_token(service_jwt(rsa_keys[0])) == (None, "REST API service tokens off")
    assert mock_jwks["fetches"] == 0


@pytest.mark.django_db
@pytest.mark.usefixtures("rest_api_on")
def test_authorization_header_goes_to_api_token_alone(
    client: Client, rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]
) -> None:
    token = service_jwt(rsa_keys[0])
    assert get(client, token, Authorization="Bearer not-a-token") == 401
    user = User.objects.create_superuser("api")
    expires_at = timezone.now() + timedelta(days=1)
    _row, api_token = api_tokens.create_token(user, "script", scope=APIToken.Scope.READ, expires_at=expires_at)
    assert get(client, token, Authorization=f"Bearer {api_token}") == 200


@pytest.mark.usefixtures("rest_api_on")
@pytest.mark.parametrize(("method", "allowed"), [("get", True), ("head", True), ("post", False), ("delete", False)])
def test_read_only(rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey], method: str, allowed: bool) -> None:
    request = getattr(RequestFactory(), method)(URL, headers={cf_access.HEADER_NAME: service_jwt(rsa_keys[0])})
    assert ServiceTokenAuth()(request) == (ServiceToken(CLIENT_ID) if allowed else None)


@pytest.mark.usefixtures("rest_api_on")
def test_no_header() -> None:
    assert ServiceTokenAuth()(RequestFactory().get(URL)) is None


@pytest.mark.usefixtures("rest_api_on")
def test_deploy_token_stays_out(rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey], settings: Settings) -> None:
    settings.NETRECON_CF_DEPLOY_AUD = DEPLOY_AUD
    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({CLIENT_ID})
    # The same client ID can't use the REST API's JWT to deploy, or the reverse.
    assert cf_access.verify_service_token(service_jwt(rsa_keys[0]))[0] is None
    assert cf_access.verify_rest_api_service_token(service_jwt(rsa_keys[0], aud=DEPLOY_AUD))[0] is None
    assert cf_access.verify_rest_api_service_token(service_jwt(rsa_keys[0])) == (CLIENT_ID, "")


@pytest.mark.django_db
def test_authorization_header_skips_the_session(admin_client: Client) -> None:
    assert admin_client.get(URL).status_code == 200
    assert admin_client.get(URL, headers={"Authorization": "Bearer not-a-token"}).status_code == 401
