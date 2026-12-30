"""Tests for the Health page's checks of published apps' service tokens and AUD (#285), and their paths (#296)."""

from datetime import timedelta
from typing import Any

import pytest
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api
from netrecon.collector import health
from netrecon.collector.health import Check, Status
from netrecon.core.models import PublishedApp, PublishedAppPath, PublishedAppToken
from tests.cloudflare.fake_api import TOKEN, FakeAPI

HOST = "wiki.example.com"
NAME = "Published app Wiki"


def response(fake: FakeAPI, suffix: str) -> Any:
    return next(v for k, v in fake.responses.items() if k.endswith(suffix))


@pytest.mark.django_db
def test_published_app_tokens(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    # The fixture's app-1 and tunnel route, moved to the published app's hostname.
    response(fake, "/access/apps")[1]["domain"] = HOST
    response(fake, "/dns_records")[1]["name"] = HOST
    rule = response(fake, "/configurations")["config"]["ingress"][0]
    rule.update(hostname=HOST, originRequest={"access": {"required": True, "audTag": ["aaaa"], "teamName": "example"}})
    app = PublishedApp.objects.create(name="Wiki", hostname=HOST, port=8000, allowed_emails="owner@example.com")
    token = PublishedAppToken.objects.create(app=app, name="backup")

    def app_check() -> Check:
        return health.cloudflare_checks()[-1]

    assert app_check() == Check(NAME, Status.FAILED, f"{HOST}: expected one service auth policy, found 0")
    rule = {"service_token": {"token_id": "tok-1"}}
    policy = {"id": "pol-3", "name": "Tokens", "decision": "non_identity", "precedence": 3, "include": [rule]}
    response(fake, "/app-1/policies").append(policy)
    cf_token = {"id": "tok-1", "name": "backup", "client_id": "made-up.access", "expires_at": "2099-01-01T00:00:00Z"}
    response(fake, "/service_tokens").append(cf_token)
    assert app_check() == Check(NAME, Status.OK, f"{HOST}: Access policies, tunnel route and DNS match")

    cf_token["expires_at"] = (timezone.now() + timedelta(days=10, hours=1)).isoformat()
    detail = f"{HOST}: service token backup expires in 10 days; run netrecon-cf apply"
    assert app_check() == Check(NAME, Status.WARNING, detail)
    organization = response(fake, "/access/organizations")
    organization["service_token_inactivity"] = {"enabled": True, "action": "disable", "inactivity_threshold_days": 30}
    assert app_check().detail.endswith("; inactivity cleanup disables service tokens unused for 30 days")

    cf_token["name"] = "renamed"
    detail = f"{HOST}: policy lets in unlisted service tokens: renamed; service tokens not in policy: backup"
    assert app_check() == Check(NAME, Status.FAILED, detail)
    tokens = next(k for k in fake.responses if k.endswith("/service_tokens"))
    fake.responses.pop(tokens)
    assert app_check() == Check(NAME, Status.WARNING, f"{HOST}: can't list service tokens")

    token.delete()
    assert app_check() == Check(NAME, Status.FAILED, f'{HOST}: unexpected service auth policy "Tokens"')


@pytest.mark.django_db
def test_published_app_aud_and_tunnel_check(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    response(fake, "/access/apps")[1]["domain"] = HOST
    response(fake, "/dns_records")[1]["name"] = HOST
    rule = response(fake, "/configurations")["config"]["ingress"][0]
    rule["hostname"] = HOST
    app = PublishedApp.objects.create(name="Wiki", hostname=HOST, port=8000, allowed_emails="owner@example.com")
    assert health.cloudflare_checks()[-1] == Check(NAME, Status.FAILED, f"{HOST}: tunnel Access check off")
    rule["originRequest"] = {"access": {"required": True, "audTag": ["aaaa"], "teamName": "example"}}
    app.aud = "bbbbbbbbbbbbbbbb"
    app.save()
    detail = f"{HOST}: Access AUD mismatch; tunnel audTag mismatch"
    assert health.cloudflare_checks()[-1] == Check(NAME, Status.FAILED, detail)


@pytest.mark.django_db
def test_published_app_token_paths(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    apps = response(fake, "/access/apps")
    apps[1]["domain"] = HOST
    response(fake, "/dns_records")[1]["name"] = HOST
    rule = response(fake, "/configurations")["config"]["ingress"][0]
    rule.update(hostname=HOST, originRequest={"access": {"required": True, "audTag": ["aaaa"], "teamName": "example"}})
    app = PublishedApp.objects.create(name="Wiki", hostname=HOST, port=8000, allowed_emails="owner@example.com")
    PublishedAppToken.objects.create(app=app, name="backup", paths="/api/worker")
    path = PublishedAppPath.objects.create(app=app, path="/api/worker")

    def app_check() -> Check:
        return health.cloudflare_checks()[-1]

    detail = f"{HOST}: /api/worker: no Access applications cover {HOST}/api/worker"
    assert app_check() == Check(NAME, Status.FAILED, detail)
    apps.append({"id": "app-9", "type": "self_hosted", "domain": f"{HOST}/api/worker", "aud": "cccc"})
    token_rule = {"service_token": {"token_id": "tok-1"}}
    policy = {"id": "pol-9", "name": "Tokens", "decision": "non_identity", "precedence": 1, "include": [token_rule]}
    policies = next(k for k in fake.responses if k.endswith("/app-1/policies"))
    fake.responses[policies.replace("app-1", "app-9")] = [policy]
    token = {"id": "tok-1", "name": "backup", "client_id": "made-up.access", "expires_at": "2099-01-01T00:00:00Z"}
    response(fake, "/service_tokens").append(token)
    # The tunnel must accept the path's AUD too.
    assert app_check() == Check(NAME, Status.FAILED, f"{HOST}: tunnel audTag mismatch")
    rule["originRequest"]["access"]["audTag"] = ["aaaa", "cccc"]
    assert app_check() == Check(NAME, Status.OK, f"{HOST}: Access policies, tunnel route and DNS match")

    path.aud = "dddd"
    path.save()
    assert app_check() == Check(NAME, Status.FAILED, f"{HOST}: /api/worker: path AUD mismatch")
    path.aud = "cccc"
    path.save()
    # Only the path lets the token in.
    fake.responses[policies].append({**policy, "id": "pol-3", "precedence": 3})
    assert app_check() == Check(NAME, Status.FAILED, f'{HOST}: unexpected service auth policy "Tokens"')
    # A token for the whole hostname too.
    PublishedAppToken.objects.create(app=app, name="sync")
    sync = {"id": "tok-2", "name": "sync", "client_id": "sync.access", "expires_at": "2099-01-01T00:00:00Z"}
    response(fake, "/service_tokens").append(sync)
    fake.responses[policies][-1]["include"] = [{"service_token": {"token_id": "tok-2"}}]
    assert app_check() == Check(NAME, Status.OK, f"{HOST}: Access policies, tunnel route and DNS match")
