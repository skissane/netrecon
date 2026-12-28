from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from netrecon.cloudflare import check, deploy, dump, service_tokens
from tests.cloudflare.deploy_fixture import CLIENT_ID, DEPLOY_AUD, add_deploy_app
from tests.cloudflare.fake_api import FakeAPI

NOW = datetime(2026, 12, 27, tzinfo=UTC)
HOST = "netrecon.example.com"


def config(**edits: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    fake = FakeAPI()
    policy = add_deploy_app(fake, expires_at=edits.pop("expires_at", NOW + timedelta(days=200)))
    raw = {key.rsplit("/", 1)[-1]: value for key, value in fake.responses.items()}
    apps = raw["apps"]
    for app in apps:
        app["policies"] = fake.responses[f"/accounts/0123456789abcdef0123456789abcdef/access/apps/{app['id']}/policies"]
    return {"access_apps": apps, "service_tokens": raw["service_tokens"]}, policy


def test_find_app_matches_the_deploy_path_only() -> None:
    cfg, _ = config()
    assert deploy.app_aud(cfg, HOST) == DEPLOY_AUD
    assert deploy.app_aud(cfg, "other.example.com") is None
    for entry, found in (
        (f"https://{HOST}/api/v1/deploy/", True),
        (f"{HOST}/api/v1/deploy/*", True),
        (f"{HOST}/api/v1", False),
        (f"{HOST}/api/v1/deploy/status", False),
        ("[", False),
    ):
        assert bool(deploy.find_apps({"apps": [{"domain": entry}]}, HOST)) is found, entry
    # The hostname's own application doesn't cover the deploy path, as far as check is concerned.
    assert check.check_access_app(cfg, HOST)[1] is not None


def test_drift_ok_and_install_flags() -> None:
    cfg, _ = config()
    found = deploy.drift(cfg, HOST, aud=DEPLOY_AUD, client_ids={CLIENT_ID}, now=NOW)
    assert (found.problems, found.expiring, [t.client_id for t in found.allowed]) == ([], [], [CLIENT_ID])
    assert deploy.install_flags(cfg, HOST) == f"--cf-deploy-aud={DEPLOY_AUD} --cf-deploy-client-ids={CLIENT_ID}"
    assert deploy.install_flags(cfg, "other.example.com") is None
    cfg.pop("service_tokens")
    assert deploy.drift(cfg, HOST, client_ids={"x"}, now=NOW).problems == []


type Edit = Callable[[dict[str, Any], dict[str, Any]], object]


def edit_policy(**changes: Any) -> Edit:
    def edit(cfg: dict[str, Any], policy: dict[str, Any]) -> None:
        policy.update(changes)

    return edit


@pytest.mark.parametrize(
    ("edit", "problem"),
    [
        (edit_policy(decision="allow"), "policy decision 'allow', expected 'non_identity'"),
        (edit_policy(include=[{"everyone": {}}]), "policy must include only service tokens"),
        (edit_policy(include=[]), "policy must include only service tokens"),
        (edit_policy(require=[{"everyone": {}}]), "policy has require or exclude rules"),
        (
            edit_policy(include=[{"service_token": {"token_id": "gone"}}]),
            "policy names missing service tokens: gone",
        ),
        (lambda cfg, policy: cfg["access_apps"][-1]["policies"].append({}), "expected one policy, found 2"),
        (lambda cfg, policy: cfg["access_apps"][-1].update(type="ssh"), "deploy application type 'ssh'"),
        (lambda cfg, policy: cfg["access_apps"][-1].update(aud="x"), "deploy AUD mismatch"),
        (lambda cfg, policy: cfg["access_apps"].append(dict(cfg["access_apps"][-1])), "multiple Access applications"),
        (lambda cfg, policy: cfg["service_tokens"][0].update(client_id="other.access"), "untrusted service tokens"),
        (
            lambda cfg, policy: cfg["service_tokens"][0].update(expires_at="2026-12-01T00:00:00Z"),
            "service token netrecon deploy expired",
        ),
    ],
)
def test_drift_problems(edit: Edit, problem: str) -> None:
    cfg, policy = config()
    edit(cfg, policy)
    problems = deploy.drift(cfg, HOST, aud=DEPLOY_AUD, client_ids={CLIENT_ID}, now=NOW).problems
    assert any(problem in p for p in problems), problems


def test_drift_unused_client_id_and_expiring() -> None:
    cfg, _ = config(expires_at=NOW + timedelta(days=10, hours=1))
    found = deploy.drift(cfg, HOST, client_ids={CLIENT_ID, "spare.access"}, now=NOW)
    assert found.problems == ["trusted client IDs not in policy: spare.access"]
    assert service_tokens.expiry_note(found.expiring[0], NOW) == "service token netrecon deploy expires in 10 days"
    cfg["service_tokens"][0]["expires_at"] = "soon"
    assert deploy.drift(cfg, HOST, now=NOW).expiring == []
    cfg["service_tokens"][0]["expires_at"] = "2027-06-01T00:00:00"
    assert service_tokens.tokens(cfg)["tok-1"].expires_at == datetime(2027, 6, 1, tzinfo=UTC)
    assert deploy.drift({"access_apps": []}, HOST).problems == [f"no Access applications cover {HOST}/api/v1/deploy"]


def test_check_config_checks_the_deploy_app_and_audtag() -> None:
    fake = FakeAPI()
    add_deploy_app(fake, expires_at=datetime.now(UTC) + timedelta(days=5))
    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "teamName": "example", "audTag": ["aaaa"]}}
    raw: dict[str, Any] = {
        "account": fake.responses["/accounts"][0],
        "organization": fake.responses["/accounts/0123456789abcdef0123456789abcdef/access/organizations"],
        "apps": fake.responses["/accounts/0123456789abcdef0123456789abcdef/access/apps"],
        "tunnels": [
            {
                "id": "11111111-2222-3333-4444-555555555555",
                "name": "home",
                "configuration": {"config": {"ingress": [rule]}},
            }
        ],
        "service_tokens": fake.responses["/accounts/0123456789abcdef0123456789abcdef/access/service_tokens"],
    }
    for app in raw["apps"]:
        app["policies"] = fake.responses.get(
            f"/accounts/0123456789abcdef0123456789abcdef/access/apps/{app['id']}/policies", []
        )
    report = check.check_config(dump.normalize(raw), hostname=HOST, emails=["owner@example.com"])
    results = {r.name: r for r in report.results}
    assert results[check.TUNNEL_ACCESS].status == check.FAILED
    assert "!= ['aaaa', 'dddd']" in results[check.TUNNEL_ACCESS].detail
    assert results[check.DEPLOY].status == check.FAILED
    assert "expires in 4 days" in results[check.DEPLOY].detail
    flags = check.format_report(report)
    assert f"--cf-access-aud=aaaa --cf-deploy-aud=dddd --cf-deploy-client-ids={CLIENT_ID}" in flags

    rule["originRequest"]["access"]["audTag"] = ["dddd", "aaaa"]
    raw["service_tokens"][0]["expires_at"] = (datetime.now(UTC) + timedelta(days=60)).isoformat()
    report = check.check_config(dump.normalize(raw), hostname=HOST, emails=["owner@example.com"])
    results = {r.name: r for r in report.results}
    assert results[check.TUNNEL_ACCESS].status == check.OK
    assert results[check.DEPLOY] == check.CheckResult(
        check.DEPLOY, check.OK, f"{HOST}/api/v1/deploy lets in only netrecon deploy"
    )

    raw["organization"]["service_token_inactivity"] = {
        "enabled": True,
        "inactivity_threshold_days": 90,
        "action": "disable",
    }
    report = check.check_config(dump.normalize(raw), hostname=HOST, emails=["owner@example.com"])
    assert {r.name: r for r in report.results}[check.DEPLOY] == check.CheckResult(
        check.DEPLOY, check.FAILED, "inactivity cleanup disables service tokens unused for 90 days"
    )


@pytest.mark.parametrize(
    ("cleanup", "noted"),
    [
        ({"enabled": True, "inactivity_threshold_days": 30, "action": "disable"}, True),
        ({"enabled": True, "inactivity_threshold_days": 30, "action": "delete"}, False),
        ({"enabled": False, "inactivity_threshold_days": 30, "action": "disable"}, False),
        (None, False),
    ],
)
def test_cleanup_note(cleanup: dict[str, object] | None, noted: bool) -> None:
    organization = {} if cleanup is None else {"service_token_inactivity": cleanup}
    assert (service_tokens.cleanup_note({"organization": organization}) is not None) == noted
    assert service_tokens.cleanup_note({}) is None


def test_has_expiry_alert() -> None:
    assert not service_tokens.has_expiry_alert([])
    assert not service_tokens.has_expiry_alert([{"alert_type": "other", "enabled": True}])
    assert not service_tokens.has_expiry_alert([{"alert_type": service_tokens.EXPIRY_ALERT_TYPE, "enabled": False}])
    assert service_tokens.has_expiry_alert([{"alert_type": service_tokens.EXPIRY_ALERT_TYPE, "enabled": True}])


def test_tokens_without_expiry() -> None:
    found = service_tokens.tokens({"service_tokens": [{"id": "t", "expires_at": None}, {"name": "no id"}]})
    assert list(found) == ["t"]
    assert found["t"].expires_at is None


def test_install_flags_without_tokens() -> None:
    cfg, _ = config()
    cfg["service_tokens"] = []
    assert deploy.install_flags(cfg, HOST) == f"--cf-deploy-aud={DEPLOY_AUD}"
