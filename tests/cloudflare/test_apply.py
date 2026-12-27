import json
from collections.abc import Callable
from copy import deepcopy

import pytest

from netrecon.cloudflare import cli
from netrecon.cloudflare.api import BASE_URL, JSONObject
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
    api.responses[api.apps + "/app-1/policies"][1]["decision"] = "non_identity"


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
