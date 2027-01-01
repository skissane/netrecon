"""Tests for the REST API's Access application (#303): netrecon-cf check and apply --rest-api."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from netrecon.cloudflare import check, dump, rest_api, token_paths
from netrecon.cloudflare.api import JSONObject
from tests.cloudflare.deploy_fixture import ACCOUNT, TOKENS
from tests.cloudflare.fake_api import FakeAPI
from tests.cloudflare.test_apply import ALERTS, DeployAPI

HOST = "netrecon.example.com"
DOMAIN = f"{HOST}/api/v1"
CLIENT_ID = "fedcba9876543210fedcba9876543210.access"
API_AUD = "eeee"


def _policies() -> list[dict[str, Any]]:
    return [
        {
            "id": "pol-people",
            "name": "netrecon",
            "decision": "allow",
            "precedence": 1,
            "include": [{"email": {"email": "owner@example.com"}}],
            "exclude": [],
            "require": [],
        },
        {
            "id": "pol-api",
            "name": "netrecon REST API",
            "decision": "non_identity",
            "precedence": 2,
            "include": [{"service_token": {"token_id": "tok-api"}}],
            "exclude": [],
            "require": [],
        },
    ]


def raw_config(*, expires_at: datetime | None = None) -> dict[str, Any]:
    """dump.fetch's result for the fixture, with a REST API application and its token."""
    fake = FakeAPI()
    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "teamName": "example", "audTag": ["aaaa", API_AUD]}}
    apps = fake.responses[f"{ACCOUNT}/access/apps"]
    for app in apps:
        app["policies"] = fake.responses.get(f"{ACCOUNT}/access/apps/{app['id']}/policies", [])
    apps.append({"id": "app-api", "name": "netrecon REST API", "domain": DOMAIN, "type": "self_hosted", "aud": API_AUD})
    apps[-1]["policies"] = _policies()
    expiry = expires_at or datetime.now(UTC) + timedelta(days=200)
    return {
        "account": fake.responses["/accounts"][0],
        "organization": fake.responses[f"{ACCOUNT}/access/organizations"],
        "apps": apps,
        "tunnels": [{"id": "11111111-2222-3333-4444-555555555555", "configuration": {"config": {"ingress": [rule]}}}],
        "service_tokens": [
            {"id": "tok-api", "name": "netrecon REST API", "client_id": CLIENT_ID, "expires_at": expiry.isoformat()}
        ],
    }


def results(raw: dict[str, Any], emails: tuple[str, ...] = ("owner@example.com",)) -> dict[str, check.CheckResult]:
    report = check.check_config(dump.normalize(raw), hostname=HOST, emails=list(emails))
    return {result.name: result for result in report.results}


def test_find_app_matches_the_api_path_only() -> None:
    for entry, found in (
        (f"https://{DOMAIN}/", True),
        (f"{DOMAIN}/*", True),
        (HOST, False),
        (f"{DOMAIN}/deploy", False),
    ):
        assert bool(rest_api.find_apps({"apps": [{"domain": entry}]}, HOST)) is found, entry


def test_check_ok_with_install_flags() -> None:
    raw = raw_config()
    found = results(raw)
    assert found[check.REST_API] == check.CheckResult(
        check.REST_API, check.OK, f"{DOMAIN} lets in netrecon REST API and owner@example.com"
    )
    assert found[check.TUNNEL_ACCESS].status == check.OK
    report = check.check_config(dump.normalize(raw), hostname=HOST, emails=["owner@example.com"])
    assert f"--cf-access-aud=aaaa --cf-rest-api-aud={API_AUD} --cf-rest-api-client-ids={CLIENT_ID}" in (
        check.format_report(report)
    )


def test_check_problems() -> None:
    raw = raw_config(expires_at=datetime.now(UTC) + timedelta(days=5))
    detail = results(raw, ("owner@example.com", "other@example.com"))[check.REST_API].detail
    assert "expires in 4 days" in detail
    assert "missing allowed emails: other@example.com" in detail

    # Tokens only, as for the deploy path, would shut netrecon's users out of the API's docs.
    raw = raw_config()
    raw["apps"][-1]["policies"] = _policies()[1:]
    assert "missing allowed emails: owner@example.com" in results(raw)[check.REST_API].detail

    raw = raw_config()
    raw["apps"][-1]["policies"] = _policies()[:1]
    assert "expected one service auth policy, found 0" in results(raw)[check.REST_API].detail

    # The tunnel must accept the API application's JWTs too.
    raw = raw_config()
    raw["tunnels"][0]["configuration"]["config"]["ingress"][0]["originRequest"]["access"]["audTag"] = ["aaaa"]
    assert results(raw)[check.TUNNEL_ACCESS].status == check.FAILED


def test_drift_trust() -> None:
    config = dump.normalize(raw_config())
    found = rest_api.drift(config, HOST, aud=API_AUD, client_ids={CLIENT_ID})
    assert (found.problems, [t.client_id for t in found.allowed]) == ([], [CLIENT_ID])
    assert rest_api.drift(config, HOST, aud="other", client_ids={"x.access"}).problems == [
        "REST API AUD mismatch",
        f"policy lets in untrusted service tokens: {CLIENT_ID}",
        "trusted client IDs not in policy: x.access",
    ]


class RestApiAPI(DeployAPI):
    def rest_api_app(self) -> JSONObject:
        return next(app for app in self.responses[self.apps] if app.get("domain") == DOMAIN)


def test_create_and_repeat(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: Path) -> None:
    api = RestApiAPI(monkeypatch)
    assert api.run("--rest-api", "--dry-run") == 0
    out = capsys.readouterr().out
    assert "create service token netrecon REST API netrecon.example.com" in out
    assert f"create Access application {DOMAIN}" in out
    assert 'create Access policy "netrecon": allow owner@example.com' in out
    assert "netrecon.example.com: Access check for the REST API application too" in out
    assert (
        "run sudo netrecon-upgrade --cf-rest-api-aud=... --cf-rest-api-client-ids=... (printed, without --ssh)" in out
    )
    assert not api.writes

    assert api.run("--rest-api", "--yes") == 0
    assert api.writes == [
        ("POST", TOKENS),
        ("POST", api.apps),
        ("POST", api.apps + "/new/policies"),
        ("POST", api.apps + "/new/policies"),
        ("POST", ALERTS),
        ("PUT", api.config),
    ]
    people, tokens = api.responses[api.apps + "/new/policies"]
    assert (people["decision"], people["include"]) == ("allow", [{"email": {"email": "owner@example.com"}}])
    assert (tokens["decision"], tokens["include"]) == ("non_identity", [{"service_token": {"token_id": "tok-1"}}])
    rule = api.responses[api.config]["config"]["ingress"][0]
    assert rule["originRequest"]["access"]["audTag"] == ["aaaa", "new-aud"]
    assert (secrets / "netrecon-rest-api.env").read_text() == (
        "CF_ACCESS_CLIENT_ID=made-up.access\nCF_ACCESS_CLIENT_SECRET=secret-1\n"
    )
    assert api.secrets == {}
    out = capsys.readouterr().out
    assert "secret-1" not in out
    assert "on netrecon's host, run: sudo netrecon-upgrade --cf-rest-api-aud=new-aud" in out
    assert f"OK       REST API app: {DOMAIN} lets in netrecon REST API netrecon.example.com" in out

    api.writes.clear()
    assert api.run("--rest-api", "--yes") == 0
    assert not api.writes
    assert "nothing to do" in capsys.readouterr().out


def test_refresh_rotate_and_people(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: Path
) -> None:
    api = RestApiAPI(monkeypatch)
    assert api.run("--rest-api", "--yes") == 0
    api.writes.clear()

    api.responses[TOKENS][0]["expires_at"] = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    assert api.run("--yes") == 1
    assert api.run("--rest-api", "--yes") == 0
    assert api.writes == [("POST", TOKENS + "/tok-1/refresh")]

    api.writes.clear()
    assert api.run("--rotate-rest-api-token", "--yes") == 0
    assert api.writes == [("POST", TOKENS + "/tok-1/rotate")]
    assert "CF_ACCESS_CLIENT_SECRET=secret-2" in (secrets / "netrecon-rest-api.env").read_text()

    # A new user of netrecon's gets into the API's application too.
    api.writes.clear()
    assert api.run("--email", "other@example.com", "--rest-api", "--yes") == 0
    people = api.rest_api_app()
    emails = [rule["email"]["email"] for rule in api.responses[api.apps + "/new/policies"][0]["include"]]
    assert people["domain"] == DOMAIN
    assert emails == ["other@example.com", "owner@example.com"]
    assert 'replace Access policy "netrecon": allow other@example.com, owner@example.com' in capsys.readouterr().out


def test_refusals(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: Path) -> None:
    api = RestApiAPI(monkeypatch)
    assert api.run("--rest-api", "--yes") == 0
    api.responses[api.apps + "/new/policies"].pop()
    api.writes.clear()
    assert api.run("--rest-api", "--yes") == 1
    assert "REST API application: expected one service auth policy, found 0; edit by hand" in capsys.readouterr().err
    assert not api.writes


def test_deploy_and_rest_api_share_one_alert(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = RestApiAPI(monkeypatch)
    # Both new in one run: the app ids the fake hands out would clash, so only plan it.
    assert api.run("--deploy", "--rest-api", "--dry-run") == 0
    out = capsys.readouterr().out
    assert out.count('create notification "Expiring Access service tokens"') == 1
    assert "Access check for the deploy application too" in out
    assert "Access check for the REST API application too" in out
    assert "--cf-deploy-aud=... --cf-deploy-client-ids=... --cf-rest-api-aud=... --cf-rest-api-client-ids=..." in out


def test_check_cleanup_note_and_no_app() -> None:
    raw = raw_config()
    raw["organization"]["service_token_inactivity"] = {
        "enabled": True,
        "inactivity_threshold_days": 30,
        "action": "disable",
    }
    assert results(raw)[check.REST_API].detail == "inactivity cleanup disables service tokens unused for 30 days"
    config = dump.normalize(raw_config())
    assert rest_api.install_flags(config, "other.example.com") is None
    assert token_paths.client_ids(config, "other.example.com", rest_api.PATH) == []


def test_apply_refuses_ambiguous_apps_and_rotating_several(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], secrets: Path
) -> None:
    api = RestApiAPI(monkeypatch)
    assert api.run("--rest-api", "--yes") == 0
    second = {**api.responses[TOKENS][0], "id": "tok-2", "name": "script", "client_id": "script.access"}
    api.responses[TOKENS].append(second)
    api.responses[api.apps + "/new/policies"][1]["include"].append({"service_token": {"token_id": "tok-2"}})
    api.writes.clear()
    assert api.run("--rotate-rest-api-token", "--yes") == 1
    assert "lets in several service tokens; rotate by hand" in capsys.readouterr().err

    api.responses[api.apps].append({**api.rest_api_app(), "id": "app-2"})
    api.responses[api.apps + "/app-2/policies"] = []
    assert api.run("--rest-api", "--yes") == 1
    assert f"multiple Access applications cover {DOMAIN}; edit by hand" in capsys.readouterr().err
    assert not api.writes
