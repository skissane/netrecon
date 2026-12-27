from datetime import timedelta

import pytest
from django.contrib.auth.models import User
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api
from netrecon.collector import health
from netrecon.collector.health import Check, Status
from tests.cloudflare.deploy_fixture import ACCOUNT, CLIENT_ID, DEPLOY_AUD, TOKENS, add_deploy_app
from tests.cloudflare.fake_api import TOKEN, FakeAPI

NAME = health.CLOUDFLARE_DEPLOY


@pytest.fixture
def fake(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> FakeAPI:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    settings.NETRECON_CF_DEPLOY_AUD = DEPLOY_AUD
    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({CLIENT_ID})
    settings.NETRECON_WEB_PORT = 8000
    User.objects.create(username="netadmin", email="owner@example.com")
    return fake


def checks() -> dict[str, Check]:
    return {check.name: check for check in health.cloudflare_checks()}


@pytest.mark.django_db
def test_deploy_health(fake: FakeAPI, settings: Settings) -> None:
    add_deploy_app(fake, expires_at=timezone.now() + timedelta(days=200))
    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "teamName": "example", "audTag": ["aaaa", DEPLOY_AUD]}}
    found = checks()
    assert found[health.CLOUDFLARE].status == Status.OK
    assert found[NAME] == Check(
        NAME, Status.OK, "netrecon.example.com/api/v1/deploy: service auth for trusted tokens only"
    )

    # The tunnel must accept the deploy application's AUD as well as netrecon's own.
    rule["originRequest"]["access"]["audTag"] = ["aaaa"]
    assert checks()[health.CLOUDFLARE].detail == "netrecon.example.com: tunnel audTag mismatch"

    fake.responses[TOKENS][0]["expires_at"] = (timezone.now() + timedelta(days=9, hours=1)).isoformat()
    assert checks()[NAME] == Check(
        NAME, Status.WARNING, "service token netrecon deploy expires in 9 days; run netrecon-cf apply --deploy"
    )

    # Cleanup that disables idle tokens would disable the deploy token between deploys.
    organization = fake.responses[f"{ACCOUNT}/access/organizations"]
    organization["service_token_inactivity"] = {"enabled": True, "inactivity_threshold_days": 60, "action": "disable"}
    assert checks()[NAME].detail == (
        "service token netrecon deploy expires in 9 days; run netrecon-cf apply --deploy; "
        "inactivity cleanup disables service tokens unused for 60 days"
    )
    fake.responses[TOKENS][0]["expires_at"] = (timezone.now() + timedelta(days=200)).isoformat()
    assert checks()[NAME] == Check(
        NAME, Status.WARNING, "inactivity cleanup disables service tokens unused for 60 days"
    )
    # Cleanup that deletes idle tokens spares those a policy names.
    organization["service_token_inactivity"]["action"] = "delete"
    assert checks()[NAME].status == Status.OK

    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({"other.access"})
    found_check = checks()[NAME]
    assert found_check.status == Status.FAILED
    assert "untrusted service tokens: " + CLIENT_ID in found_check.detail

    del fake.responses[TOKENS]
    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({CLIENT_ID})
    assert checks()[NAME] == Check(NAME, Status.WARNING, "netrecon.example.com: can't list service tokens")

    settings.NETRECON_CF_DEPLOY_AUD = "changed"
    assert checks()[NAME] == Check(NAME, Status.FAILED, "expected one deploy application with the deploy AUD")

    fake.responses.clear()
    assert checks()[NAME] == Check(NAME, Status.OK, health.CLOUDFLARE_UNVERIFIED)

    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset()
    assert NAME not in checks()
