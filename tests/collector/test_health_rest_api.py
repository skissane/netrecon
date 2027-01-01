"""Tests for the Health page's check of the REST API's Access application (#303)."""

from datetime import timedelta
from typing import Any

import pytest
from django.contrib.auth.models import User
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api
from netrecon.collector import health
from netrecon.collector.health import Check, Status
from tests.cloudflare.deploy_fixture import ACCOUNT, TOKENS
from tests.cloudflare.fake_api import TOKEN, FakeAPI

NAME = health.CLOUDFLARE_REST_API
CLIENT_ID = "fedcba9876543210fedcba9876543210.access"
API_AUD = "eeee"


def add_rest_api_app(fake: FakeAPI, *, expires_in: timedelta) -> dict[str, Any]:
    """Adds a REST API application for netrecon.example.com, returning its token."""
    fake.responses[f"{ACCOUNT}/access/apps"].append(
        {
            "id": "app-api",
            "name": "netrecon REST API",
            "domain": "netrecon.example.com/api/v1",
            "type": "self_hosted",
            "aud": API_AUD,
        }
    )
    fake.responses[f"{ACCOUNT}/access/apps/app-api/policies"] = [
        {
            "id": "pol-people",
            "name": "netrecon",
            "decision": "allow",
            "precedence": 1,
            "include": [{"email": {"email": "owner@example.com"}}],
        },
        {
            "id": "pol-api",
            "name": "netrecon REST API",
            "decision": "non_identity",
            "precedence": 2,
            "include": [{"service_token": {"token_id": "tok-api"}}],
        },
    ]
    token = {
        "id": "tok-api",
        "name": "netrecon REST API",
        "client_id": CLIENT_ID,
        "expires_at": (timezone.now() + expires_in).isoformat(),
    }
    fake.responses[TOKENS] = [token]
    return token


@pytest.fixture
def fake(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> FakeAPI:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    settings.NETRECON_CF_REST_API_AUD = API_AUD
    settings.NETRECON_CF_REST_API_CLIENT_IDS = frozenset({CLIENT_ID})
    settings.NETRECON_WEB_PORT = 8000
    User.objects.create(username="netadmin", email="owner@example.com")
    return fake


def checks() -> dict[str, Check]:
    return {check.name: check for check in health.cloudflare_checks()}


@pytest.mark.django_db
def test_rest_api_health(fake: FakeAPI, settings: Settings) -> None:
    token = add_rest_api_app(fake, expires_in=timedelta(days=200))
    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "teamName": "example", "audTag": ["aaaa", API_AUD]}}
    found = checks()
    assert found[health.CLOUDFLARE].status == Status.OK
    assert health.CLOUDFLARE_DEPLOY not in found
    assert found[NAME] == Check(NAME, Status.OK, "netrecon.example.com/api/v1: service auth for trusted tokens only")

    # The tunnel must accept the REST API application's AUD as well as netrecon's own.
    rule["originRequest"]["access"]["audTag"] = ["aaaa"]
    assert checks()[health.CLOUDFLARE].detail == "netrecon.example.com: tunnel audTag mismatch"

    token["expires_at"] = (timezone.now() + timedelta(days=9, hours=1)).isoformat()
    assert checks()[NAME] == Check(
        NAME, Status.WARNING, "service token netrecon REST API expires in 9 days; run netrecon-cf apply --rest-api"
    )

    token["expires_at"] = (timezone.now() - timedelta(days=1)).isoformat()
    assert checks()[NAME] == Check(NAME, Status.FAILED, "netrecon.example.com: service token netrecon REST API expired")

    token["expires_at"] = (timezone.now() + timedelta(days=200)).isoformat()
    settings.NETRECON_CF_REST_API_CLIENT_IDS = frozenset({"other.access"})
    assert f"untrusted service tokens: {CLIENT_ID}" in checks()[NAME].detail

    settings.NETRECON_CF_REST_API_AUD = "changed"
    assert checks()[NAME] == Check(NAME, Status.FAILED, "expected one REST API application with the REST API AUD")

    settings.NETRECON_CF_REST_API_CLIENT_IDS = frozenset()
    assert NAME not in checks()
