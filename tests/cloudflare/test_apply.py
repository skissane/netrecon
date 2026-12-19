import json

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
    assert "Create Access application" in capsys.readouterr().out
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
