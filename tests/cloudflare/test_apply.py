import json
import subprocess
from collections.abc import Callable, Sequence
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, override

import pytest

from netrecon.cloudflare import apply, cli, published
from netrecon.cloudflare.api import BASE_URL, CloudflareError, JSONObject
from tests.cloudflare.fake_api import TOKEN, FakeAPI
from tests.cloudflare.test_cli import system

ARGS = ["apply", "--hostname", "netrecon.example.com", "--email", "owner@example.com"]
DNS = "/zones/zone-1/dns_records"


class WritableAPI(FakeAPI):
    def __init__(self) -> None:
        super().__init__()
        self.apps = f"/accounts/{self.responses['/accounts'][0]['id']}/access/apps"
        self.config = next(k for k in self.responses if k.endswith("/configurations"))
        self.writes: list[tuple[str, str]] = []

    def send(self, url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        assert token == TOKEN
        path = url.removeprefix(BASE_URL)
        self.writes.append((method, path))
        if path == self.config:
            assert method == "PUT"
            self.responses[path].update(payload)
        elif method == "POST":
            payload["id"] = "new"
            if path == self.apps:
                payload["aud"] = "new-aud"
                self.responses[path + "/new/policies"] = []
            self.responses[path].append(payload)
        else:
            collection, _, key = path.rpartition("/")
            obj = next(item for item in self.responses[collection] if item["id"] == key)
            obj.update(payload)
        return 200, json.dumps({"success": True, "result": payload}).encode()

    def run(self, *flags: str) -> int:
        return cli.main([*ARGS, *flags], system(), self, send=self.send)


def test_create_and_repeat(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()
    api.responses[DNS].pop(1)
    config = api.responses[api.config]["config"]
    config["ingress"][0]["hostname"] = "other.example.com"
    before = config["ingress"].copy()
    assert api.run("--dry-run", "--yes") == 0
    assert not api.writes
    assert "create Access application" in capsys.readouterr().out
    assert api.run("--yes") == 0
    assert api.writes == [("POST", api.apps), ("POST", api.apps + "/new/policies"), ("PUT", api.config), ("POST", DNS)]
    updated = api.responses[api.config]["config"]
    assert updated["ingress"][::2] == before
    assert updated["warp-routing"] == config["warp-routing"]
    assert "All 5 checks passed" in capsys.readouterr().out
    assert api.run() == 0
    assert len(api.writes) == 4


def test_repair(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WritableAPI()
    path = api.apps + "/app-1/policies"
    policies = api.responses[path]
    policies[1]["include"] = [{"everyone": {}}]
    rule = api.responses[api.config]["config"]["ingress"][0]
    rule.update(service="http://web:9000", originRequest={"access": {"required": True}, "connectTimeout": 10})
    api.responses[DNS][1]["proxied"] = False
    monkeypatch.setattr("builtins.input", lambda prompt: "")
    assert api.run() == 1
    assert not api.writes
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert api.run() == 0
    assert api.writes == [("PUT", path + "/pol-1"), ("PUT", api.config), ("PATCH", DNS + "/rec-1")]
    assert policies[1]["include"] == [{"email": {"email": "owner@example.com"}}]
    assert policies[0]["decision"] == "deny"
    updated = api.responses[api.config]["config"]["ingress"][0]
    assert updated["service"] == "http://web:8000"
    assert updated["originRequest"] == {
        "connectTimeout": 10,
        "access": {"required": True, "teamName": "example", "audTag": ["aaaa"]},
    }


def test_new_audience() -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()
    api.responses[api.config]["config"]["ingress"][0]["originRequest"]["access"] = {"required": True}
    assert api.run("--yes") == 0
    assert api.responses[api.config]["config"]["ingress"][0]["originRequest"]["access"]["audTag"] == ["new-aud"]


def test_conflicts_prevent_writes() -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()
    api.responses[DNS].append(api.responses[DNS][1])
    assert api.run("--yes") == 1
    assert not api.writes


def test_concurrent_edit(monkeypatch: pytest.MonkeyPatch) -> None:
    api = WritableAPI()

    def confirm(prompt: str) -> str:
        api.responses[api.config]["config"]["warp-routing"]["enabled"] = True
        return "y"

    monkeypatch.setattr("builtins.input", confirm)
    assert api.run("--port", "9000") == 1
    assert not api.writes


def test_failed_verification() -> None:
    api = WritableAPI()
    api.responses[DNS][1]["proxied"] = False

    def ignored(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        return 200, b'{"success":true,"result":{}}'

    assert cli.main([*ARGS, "--yes"], system(), api, send=ignored) == 1


@pytest.mark.parametrize("problem", ["wildcard", "reusable", "multiple", "duplicate"])
def test_ambiguous_or_shared_access(problem: str) -> None:
    api = WritableAPI()
    app = api.responses[api.apps][-1]
    policies = api.responses[api.apps + "/app-1/policies"]
    if problem == "wildcard":
        app["domain"] = "*.example.com"
    elif problem == "reusable":
        policies[-1]["reusable"] = True
    elif problem == "multiple":
        policies.append(dict(policies[-1], id="another"))
    else:
        api.responses[api.apps].append(app)
    assert api.run("--yes", "--email", "other@example.com") == 1
    assert not api.writes


def test_failed_write_stops_before_routing() -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()
    api.responses[DNS].pop(1)

    def denied(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        assert url.endswith("/apps")
        return 403, b""

    assert cli.main([*ARGS, "--yes"], system(), api, send=denied) == 1


def test_nothing_to_do(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    assert api.run("--yes") == 0
    assert not api.writes
    assert capsys.readouterr().out.startswith("nothing to do\n")


def test_new_policy_after_deny_policies() -> None:
    api = WritableAPI()
    policies = api.responses[api.apps + "/app-1/policies"]
    policies[0].update(include=[{"email": {"email": "blocked@example.com"}}], precedence=4)
    policies.pop()
    assert api.run("--yes") == 0
    assert api.writes == [("POST", api.apps + "/app-1/policies")]
    assert policies[-1]["precedence"] == 5


def test_replacing_policy_drops_require(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[api.apps + "/app-1/policies"][1]["require"] = [{"email": {"email": "owner@example.com"}}]
    assert api.run("--dry-run", "--email", "other@example.com") == 0
    assert "; drops its require and exclude rules" in capsys.readouterr().out


def test_eof_cancels(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def eof(prompt: str) -> str:
        raise EOFError

    api = WritableAPI()
    api.responses[DNS][1]["proxied"] = False
    monkeypatch.setattr("builtins.input", eof)
    assert api.run() == 1
    assert not api.writes
    assert capsys.readouterr().out.endswith("cancelled\n")


@pytest.mark.parametrize(
    ("flags", "message"),
    [
        (["--hostname", "*.example.com"], "bad hostname: *.example.com"),
        (["--email", "*@example.com"], "bad email: *@example.com"),
        (["--port", "9000", "--origin", "bad host"], "bad origin host: bad host"),
        (["--tunnel", "nope"], "no matching remotely managed tunnel"),
    ],
)
def test_bad_arguments(flags: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[DNS][1]["proxied"] = False
    assert api.run("--yes", *flags) == 1
    assert not api.writes
    assert capsys.readouterr().err == f"netrecon-cf: {message}\n"


def edit_decision(api: WritableAPI) -> None:
    api.responses[api.apps + "/app-1/policies"][1]["decision"] = "isolate"


def edit_dns_type(api: WritableAPI) -> None:
    api.responses[DNS][1]["type"] = "TXT"


def edit_zones(api: WritableAPI) -> None:
    api.responses["/zones?account.id=0123456789abcdef0123456789abcdef"] = []


def edit_team(api: WritableAPI) -> None:
    api.responses["/accounts/0123456789abcdef0123456789abcdef/access/organizations"]["auth_domain"] = ""
    rule = api.responses[api.config]["config"]["ingress"][0]
    rule["originRequest"]["access"] = {"required": True, "teamName": "example", "audTag": ["stale"]}


def edit_deny_first(api: WritableAPI) -> None:
    api.responses[api.apps + "/app-1/policies"][0]["precedence"] = 0


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (edit_deny_first, 'deny policy "Deny" blocks other@example.com; deny policy "Deny" blocks owner@example.com'),
        (edit_decision, 'unsupported decision in policy "Owner"; edit by hand'),
        (edit_dns_type, "conflicting DNS records for netrecon.example.com; edit by hand"),
        (edit_zones, "no DNS zone for netrecon.example.com"),
        (edit_team, "no Zero Trust team domain"),
    ],
)
def test_refusals(edit: Callable[[WritableAPI], None], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    edit(api)
    assert api.run("--yes", "--email", "other@example.com") == 1
    assert not api.writes
    assert capsys.readouterr().err == f"netrecon-cf: {message}\n"


def test_new_app_without_id(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()

    def empty(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        return 200, b'{"success":true,"result":{}}'

    assert cli.main([*ARGS, "--yes"], system(), api, send=empty) == 1
    assert capsys.readouterr().err == "netrecon-cf: new Access application has no id\n"


def test_tunnel_choice(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[api.config]["config"]["ingress"][0]["hostname"] = "other.example.com"
    tunnels = api.responses["/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel?is_deleted=false"]
    tunnels.append({"id": "t2", "name": "spare", "remote_config": True})
    api.responses[api.config.replace(tunnels[0]["id"], "t2")] = {"config": None}
    assert api.run("--yes") == 1
    assert capsys.readouterr().err == (
        "netrecon-cf: several remotely managed tunnels; use --tunnel:"
        " home (11111111-2222-3333-4444-555555555555), spare (t2)\n"
    )
    assert api.run("--dry-run", "--tunnel", "spare") == 0
    assert "  update tunnel spare (t2): netrecon.example.com -> http://localhost:8000\n" in capsys.readouterr().out


TUNNELS = "/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel?is_deleted=false"


def edit_two_tunnels(api: WritableAPI) -> None:
    api.responses[TUNNELS].append({"id": "t2", "name": "spare", "remote_config": True})
    api.responses[api.config.replace(api.responses[TUNNELS][0]["id"], "t2")] = deepcopy(api.responses[api.config])


def edit_ipv6_origin(api: WritableAPI) -> None:
    api.responses[api.config]["config"]["ingress"][0]["service"] = "http://[::1]:9000"


def edit_no_aud(api: WritableAPI) -> None:
    api.responses[api.apps][-1]["aud"] = ""
    api.responses[api.config]["config"]["ingress"][0]["originRequest"]["access"] = {"required": True}


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (
            edit_two_tunnels,
            "multiple tunnels route netrecon.example.com: home (11111111-2222-3333-4444-555555555555), spare (t2)",
        ),
        (edit_no_aud, "Access application has no AUD"),
        (edit_ipv6_origin, "bad origin host: ::1; give an origin"),
    ],
)
def test_routing_refusals(
    edit: Callable[[WritableAPI], None], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api = WritableAPI()
    edit(api)
    assert api.run("--yes") == 1
    assert not api.writes
    assert capsys.readouterr().err == f"netrecon-cf: {message}\n"


def test_new_app_without_aud(capsys: pytest.CaptureFixture[str]) -> None:
    api = WritableAPI()
    api.responses[api.apps].pop()
    api.responses[api.config]["config"]["ingress"][0]["originRequest"]["access"] = {"required": True}

    def no_aud(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        return 200, json.dumps({"success": True, "result": {"id": "new"}}).encode()

    assert cli.main([*ARGS, "--yes"], system(), api, send=no_aud) == 1
    assert capsys.readouterr().err == "netrecon-cf: new Access application has no AUD\n"


def test_no_fix(capsys: pytest.CaptureFixture[str]) -> None:
    # A stray record in the parent zone fails the check, but apply only edits the delegated zone's record.
    api = WritableAPI()
    zones = "/zones?account.id=0123456789abcdef0123456789abcdef"
    api.responses[zones].append({"id": "zone-2", "name": "netrecon.example.com"})
    api.responses["/zones/zone-2/dns_records"] = [api.responses[DNS].pop(1)]
    api.responses[DNS].append(
        {"id": "rec-9", "name": "netrecon.example.com", "type": "CNAME", "content": "old.cfargotunnel.com"}
    )
    assert api.run("--yes") == 1
    assert not api.writes
    assert capsys.readouterr().err.startswith("netrecon-cf: no fix for:\n")


TOKENS = "/accounts/0123456789abcdef0123456789abcdef/access/service_tokens"
ALERTS = "/accounts/0123456789abcdef0123456789abcdef/alerting/v3/policies"
DEPLOY_DOMAIN = "netrecon.example.com/api/v1/deploy"


class DeployAPI(WritableAPI):
    """Also creates, refreshes and rotates service tokens, and records the GitHub secrets apply stores."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__()
        self.secrets: dict[str, str] = {}
        monkeypatch.setattr(apply, "set_github_secret", self.secrets.__setitem__)
        rule = self.responses[self.config]["config"]["ingress"][0]
        rule["originRequest"]["access"] = {"required": True, "teamName": "example", "audTag": ["aaaa"]}
        self.responses[ALERTS] = []

    @override
    def send(self, url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        path = url.removeprefix(BASE_URL)
        if path == TOKENS:
            self.writes.append((method, path))
            created = {**payload, "id": "tok-1", "client_id": "made-up.access", "client_secret": "secret-1"}
            self.responses[TOKENS].append({**created, "client_secret": None, "expires_at": "2099-01-01T00:00:00Z"})
            return 200, json.dumps({"success": True, "result": created}).encode()
        if path.startswith(TOKENS + "/"):
            self.writes.append((method, path))
            token_id, _, action = path.removeprefix(TOKENS + "/").partition("/")
            stored = next(t for t in self.responses[TOKENS] if t["id"] == token_id)
            stored["expires_at"] = "2099-01-01T00:00:00Z"
            result = {**stored, "client_secret": "secret-2"} if action == "rotate" else stored
            return 200, json.dumps({"success": True, "result": result}).encode()
        if path == ALERTS:
            self.writes.append((method, path))
            self.responses[ALERTS].append({**payload, "id": "alert-1"})
            return 200, json.dumps({"success": True, "result": {"id": "alert-1"}}).encode()
        return super().send(url, token, method, payload)

    def deploy_app(self) -> JSONObject:
        return next(app for app in self.responses[self.apps] if app.get("domain") == DEPLOY_DOMAIN)


def test_deploy_create_and_repeat(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = DeployAPI(monkeypatch)
    assert api.run("--deploy", "--dry-run") == 0
    out = capsys.readouterr().out
    assert "create service token netrecon deploy netrecon.example.com" in out
    assert "netrecon.example.com: Access check for the deploy application too" in out
    assert 'create notification "Expiring Access service tokens": email owner@example.com' in out
    assert not api.writes
    assert api.run("--deploy", "--yes") == 0
    assert api.writes == [
        ("POST", TOKENS),
        ("POST", api.apps),
        ("POST", api.apps + "/new/policies"),
        ("POST", ALERTS),
        ("PUT", api.config),
    ]
    assert api.responses[ALERTS] == [
        {
            "id": "alert-1",
            "name": "Expiring Access service tokens",
            "alert_type": "expiring_service_token_alert",
            "enabled": True,
            "mechanisms": {"email": [{"id": "owner@example.com"}]},
        }
    ]
    assert api.secrets == {
        "DEPLOY_HOSTNAME": "netrecon.example.com",
        "DEPLOY_CLIENT_ID": "made-up.access",
        "DEPLOY_CLIENT_SECRET": "secret-1",
    }
    policy = api.responses[api.apps + "/new/policies"][0]
    assert policy["decision"] == "non_identity"
    assert policy["include"] == [{"service_token": {"token_id": "tok-1"}}]
    rule = api.responses[api.config]["config"]["ingress"][0]
    assert rule["originRequest"]["access"]["audTag"] == ["aaaa", "new-aud"]
    out = capsys.readouterr().out
    assert "secret-1" not in out
    assert f"OK       Deploy app: {DEPLOY_DOMAIN} lets in only netrecon deploy netrecon.example.com" in out
    assert "--cf-deploy-aud=new-aud --cf-deploy-client-ids=made-up.access" in out
    assert "All 6 checks passed" in out

    api.writes.clear()
    assert api.run("--deploy", "--yes") == 0
    assert not api.writes
    assert "nothing to do" in capsys.readouterr().out


def test_deploy_refresh_rotate_and_restore_aud(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = DeployAPI(monkeypatch)
    assert api.run("--deploy", "--yes") == 0
    api.writes.clear()
    api.secrets.clear()

    # Expiring soon: check fails until apply --deploy refreshes it.
    soon = datetime.now(UTC) + timedelta(days=3)
    api.responses[TOKENS][0]["expires_at"] = soon.isoformat()
    assert api.run("--yes") == 1
    assert "expires in 2 days" in capsys.readouterr().out
    assert api.run("--deploy", "--yes") == 0
    assert api.writes == [("POST", TOKENS + "/tok-1/refresh")]
    assert api.secrets == {}

    api.writes.clear()
    assert api.run("--rotate-deploy-token", "--yes") == 0
    assert api.writes == [("POST", TOKENS + "/tok-1/rotate")]
    assert api.secrets["DEPLOY_CLIENT_SECRET"] == "secret-2"

    # A tunnel that lost the deploy AUD gets it back with the usual fix.
    rule = api.responses[api.config]["config"]["ingress"][0]
    rule["originRequest"]["access"]["audTag"] = ["aaaa"]
    api.writes.clear()
    assert api.run("--yes") == 0
    assert api.writes == [("PUT", api.config)]
    rule = api.responses[api.config]["config"]["ingress"][0]
    assert rule["originRequest"]["access"]["audTag"] == ["aaaa", "new-aud"]


def test_deploy_refusals(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = DeployAPI(monkeypatch)
    assert api.run("--deploy", "--yes") == 0
    api.deploy_app()["policies"] = [{"id": "x"}]
    api.responses[api.apps + "/new/policies"][0]["decision"] = "allow"
    api.writes.clear()
    assert api.run("--deploy", "--yes") == 1
    assert "deploy application: policy decision 'allow', expected 'non_identity'" in capsys.readouterr().err
    api.responses[api.apps + "/new/policies"][0]["decision"] = "non_identity"
    api.responses[api.apps + "/new/policies"][0]["include"].append({"service_token": {"token_id": "tok-1"}})
    assert api.run("--rotate-deploy-token", "--yes") == 1
    assert "lets in several service tokens; rotate by hand" in capsys.readouterr().err
    assert not api.writes


def test_deploy_secret_store_fails(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = DeployAPI(monkeypatch)

    def fail(name: str, value: str) -> None:
        raise CloudflareError("gh: command not found")

    monkeypatch.setattr(apply, "set_github_secret", fail)
    assert api.run("--deploy", "--yes") == 1
    assert api.writes[0] == ("POST", TOKENS)
    err = capsys.readouterr().err
    assert "gh: command not found; fix it, then run apply --deploy --rotate-deploy-token" in err


def test_set_github_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], str]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs["input"]))
        code = 1 if command[3] == "BAD" else 0
        return subprocess.CompletedProcess(command, code, "", "HTTP 404" if code else "")

    monkeypatch.setattr(subprocess, "run", run)
    apply.set_github_secret("DEPLOY_CLIENT_SECRET", "s3cret")
    assert calls == [(["gh", "secret", "set", "DEPLOY_CLIENT_SECRET", "--env", "deploy"], "s3cret")]
    with pytest.raises(CloudflareError, match="gh secret set BAD: HTTP 404"):
        apply.set_github_secret("BAD", "x")

    def missing(command: list[str], **kwargs: Any) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(CloudflareError, match="gh: command not found"):
        apply.set_github_secret("X", "x")


def test_deploy_needs_own_hostname(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    apps = tmp_path / "apps.yaml"
    apps.write_text(
        "netrecon: []\napps:\n"
        "- {name: Other, hostname: other.example.com, port: 80, origin: '', emails: [a@example.com]}\n"
    )
    api = WritableAPI()
    assert cli.main(["apply", "--apps", str(apps), "--deploy", "--yes"], system(), api, send=api.send) == 1
    assert "--deploy needs netrecon's own hostname" in capsys.readouterr().err
    assert cli.main(["apply", "--apps", str(apps), "--rest-api", "--yes"], system(), api, send=api.send) == 1
    assert "--rest-api needs netrecon's own hostname" in capsys.readouterr().err


def test_deploy_apply_refuses_ambiguous_or_secretless(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = DeployAPI(monkeypatch)
    api.responses[api.apps].append({"id": "a", "domain": DEPLOY_DOMAIN, "type": "self_hosted"})
    api.responses[api.apps].append({"id": "b", "domain": DEPLOY_DOMAIN, "type": "self_hosted"})
    api.responses[api.apps + "/a/policies"] = api.responses[api.apps + "/b/policies"] = []
    assert api.run("--deploy", "--yes") == 1
    assert f"multiple Access applications cover {DEPLOY_DOMAIN}; edit by hand" in capsys.readouterr().err
    with pytest.raises(CloudflareError, match="service token has no client ID or secret"):
        apply._store_token("netrecon.example.com", {"client_id": "x"})


def test_deploy_create_without_tunnel_access_check(monkeypatch: pytest.MonkeyPatch) -> None:
    api = DeployAPI(monkeypatch)
    api.responses[api.config]["config"]["ingress"][0]["originRequest"] = {}
    api.responses[ALERTS] = [{"alert_type": "expiring_service_token_alert", "enabled": True}]
    assert api.run("--deploy", "--yes") == 0
    assert api.writes == [("POST", TOKENS), ("POST", api.apps), ("POST", api.apps + "/new/policies")]


def test_deploy_alert_for_existing_app(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = DeployAPI(monkeypatch)
    assert api.run("--deploy", "--yes") == 0
    # A disabled alert doesn't count.
    api.responses[ALERTS][0]["enabled"] = False
    api.writes.clear()
    assert api.run("--deploy", "--yes") == 0
    assert api.writes == [("POST", ALERTS)]

    # A token that can't read notifications leaves them be.
    del api.responses[ALERTS]
    api.writes.clear()
    assert api.run("--deploy", "--yes") == 0
    assert not api.writes
    assert "expiry notification not checked" in capsys.readouterr().err


def test_deploy_configures_host_before_storing_secrets(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = DeployAPI(monkeypatch)
    own = published.App(hostname="netrecon.example.com", port=8000, emails=("owner@example.com",))
    monkeypatch.setattr(cli, "_targets", lambda args: [own])
    events: list[str] = []
    monkeypatch.setattr(apply, "set_github_secret", lambda name, value: events.append(name))
    monkeypatch.setattr(apply, "configure_host", lambda host, flags: events.append(f"{host} {' '.join(flags)}"))
    assert cli.main(["apply", "--ssh", "nethost", "--deploy", "--yes"], system(), api, send=api.send) == 0
    assert events == [
        "nethost --cf-deploy-aud=new-aud --cf-deploy-client-ids=made-up.access",
        "DEPLOY_HOSTNAME",
        "DEPLOY_CLIENT_ID",
        "DEPLOY_CLIENT_SECRET",
    ]
    out = capsys.readouterr().out
    plan = out[: out.index("nethost: sudo")]
    assert plan.rstrip().endswith(
        "run sudo netrecon-upgrade --cf-deploy-aud=... --cf-deploy-client-ids=... on nethost\n"
        "  set GitHub secrets DEPLOY_HOSTNAME, DEPLOY_CLIENT_ID and DEPLOY_CLIENT_SECRET in deploy"
    )


def test_deploy_host_fails_secrets_still_stored(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = DeployAPI(monkeypatch)
    own = published.App(hostname="netrecon.example.com", port=8000, emails=("owner@example.com",))
    monkeypatch.setattr(cli, "_targets", lambda args: [own])

    def fail(host: str, flags: Sequence[str]) -> None:
        raise CloudflareError(f"{host}: netrecon-upgrade failed (exit 1)")

    monkeypatch.setattr(apply, "configure_host", fail)
    assert cli.main(["apply", "--ssh", "nethost", "--deploy", "--yes"], system(), api, send=api.send) == 1
    assert api.secrets["DEPLOY_CLIENT_SECRET"] == "secret-1"
    err = capsys.readouterr().err
    assert "nethost: netrecon-upgrade failed (exit 1); run sudo netrecon-upgrade --cf-deploy-aud=new-aud" in err


def test_configure_host(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 1 if command[3] == "bad" else 0)

    monkeypatch.setattr(subprocess, "run", run)
    apply.configure_host("nethost", ["--cf-deploy-aud=x"])
    assert calls == [["ssh", "-t", "--", "nethost", "sudo netrecon-upgrade --cf-deploy-aud=x"]]
    with pytest.raises(CloudflareError, match="^bad: netrecon-upgrade failed \\(exit 1\\)$"):
        apply.configure_host("bad", [])

    def missing(command: list[str], **kwargs: Any) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(CloudflareError, match="ssh: command not found"):
        apply.configure_host("nethost", [])
