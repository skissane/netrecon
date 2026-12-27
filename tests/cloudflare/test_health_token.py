import json
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, override

import pytest

from netrecon.cloudflare import apply, cli, credentials, health_token, published
from netrecon.cloudflare.api import BASE_URL, Client, CloudflareError, JSONObject
from tests.cloudflare.fake_api import TOKEN
from tests.cloudflare.test_apply import DeployAPI, WritableAPI
from tests.cloudflare.test_cli import system
from tests.cloudflare.test_credentials import CREDENTIALS, make_system, write_config

ACCOUNT = "/accounts/0123456789abcdef0123456789abcdef"
TOKENS = f"{ACCOUNT}/tokens"
GROUPS = [
    {"id": f"g-{i}", "name": name, "scopes": [health_token.ACCOUNT_SCOPE]}
    for i, name in enumerate(health_token.ACCOUNT_PERMISSIONS)
] + [
    # The same name at another scope is skipped.
    {"id": "g-zone-access", "name": "Access: Apps and Policies Read", "scopes": [health_token.ZONE_SCOPE]},
    {"id": "g-zone", "name": "Zone Read", "scopes": [health_token.ZONE_SCOPE]},
    {"id": "g-dns", "name": "DNS Read", "scopes": [health_token.ZONE_SCOPE]},
]
NEW_VALUE = "cfat_new-token-value_0123456789"
OWN = published.App(hostname="netrecon.example.com", port=8000, emails=("owner@example.com",))


class TokenAPI(WritableAPI):
    """Also creates, verifies and deletes account API tokens, and runs the host's commands."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, host_token: str | None = "") -> None:
        super().__init__()
        self.responses[f"{TOKENS}/permission_groups"] = GROUPS
        # Tokens Cloudflare verifies, by secret: (id, status, account-owned).
        self.verified: dict[str, tuple[str, str, bool]] = {}
        self.created: list[JSONObject] = []
        self.delete_status = 200
        self.value: str | None = NEW_VALUE
        self.host_token = host_token
        self.reads: list[str | None] = []
        self.configured: list[tuple[str, list[str]]] = []
        monkeypatch.setattr(health_token, "read_host_token", self.read_host_token)
        monkeypatch.setattr(apply, "configure_host", self.configure_host)
        # --ssh would ask the host for its apps.
        monkeypatch.setattr(cli, "_targets", lambda args: [OWN])

    def read_host_token(self, host: str | None, log: Callable[[str], None]) -> str | None:
        self.reads.append(host)
        return self.host_token

    def configure_host(self, host: str, flags: Sequence[str]) -> None:
        self.configured.append((host, list(flags)))

    @override
    def __call__(self, url: str, token: str) -> tuple[int, bytes]:
        path = url.removeprefix(BASE_URL).partition("?")[0]
        if token == TOKEN:
            return super().__call__(url, token)
        found = self.verified.get(token)
        if found is None or (path == "/user/tokens/verify") == found[2]:
            return 401, json.dumps(
                {"success": False, "errors": [{"code": 1000, "message": "Invalid API Token"}]}
            ).encode()
        return 200, json.dumps({"success": True, "result": {"id": found[0], "status": found[1]}}).encode()

    @override
    def send(self, url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        path = url.removeprefix(BASE_URL)
        if path.startswith(TOKENS):
            assert token == TOKEN
            self.writes.append((method, path))
            if method == "DELETE":
                if self.delete_status != 200:
                    return self.delete_status, json.dumps({"success": False, "errors": [{"message": "no"}]}).encode()
                return 200, json.dumps({"success": True, "result": {"id": path.rpartition("/")[2]}}).encode()
            self.created.append(payload)
            return 200, json.dumps({"success": True, "result": {"id": "new-tok", "value": self.value}}).encode()
        return super().send(url, token, method, payload)


def test_create(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch)
    assert api.run("--ssh", "nethost", "--health-token", "--dry-run") == 0
    out = capsys.readouterr().out
    assert (
        'create API token "netrecon health netrecon.example.com": read Access, tunnels, and DNS in example.com' in out
    )
    assert "run sudo netrecon-upgrade --cf-api-token=... on nethost" in out
    assert not api.writes
    assert api.run("--ssh", "nethost", "--health-token", "--yes") == 0
    assert api.reads == ["nethost", "nethost"]
    assert api.writes == [("POST", TOKENS)]
    assert api.created == [
        {
            "name": "netrecon health netrecon.example.com",
            "policies": [
                {
                    "effect": "allow",
                    "resources": {"com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*"},
                    "permission_groups": [{"id": f"g-{i}"} for i in range(5)],
                },
                {
                    "effect": "allow",
                    "resources": {"com.cloudflare.api.account.zone.zone-1": "*"},
                    "permission_groups": [{"id": "g-zone"}, {"id": "g-dns"}],
                },
            ],
        }
    ]
    assert api.configured == [("nethost", [f"--cf-api-token={NEW_VALUE}"])]
    out = capsys.readouterr().out
    assert "nethost: sudo netrecon-upgrade --cf-api-token=...\n" in out
    assert NEW_VALUE not in out


def test_working_token_kept(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch, host_token="old-secret")
    api.verified["old-secret"] = ("old-tok", "active", True)
    assert api.run("--health-token", "--yes") == 0
    assert not api.writes
    out = capsys.readouterr().out
    assert "API token old-tok: active" in out
    assert "nothing to do" in out


@pytest.mark.parametrize("status", ["active", "disabled"])
def test_rotate_deletes_old_account_token(
    status: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = TokenAPI(monkeypatch, host_token="old-secret")
    api.verified["old-secret"] = ("old-tok", status, True)
    flag = "--rotate-health-token" if status == "active" else "--health-token"
    assert api.run("--ssh", "nethost", flag, "--yes") == 0
    assert api.writes == [("POST", TOKENS), ("DELETE", f"{TOKENS}/old-tok")]
    out = capsys.readouterr().out
    assert "  run sudo netrecon-upgrade --cf-api-token=... on nethost\n  delete API token old-tok\n" in out
    assert "deleted API token old-tok" in out


def test_rotate_keeps_user_token(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch, host_token="old-secret")
    api.verified["old-secret"] = ("user-tok", "active", False)
    assert api.run("--rotate-health-token", "--yes") == 0
    assert api.writes == [("POST", TOKENS)]
    assert "keep user API token user-tok; delete it by hand" in capsys.readouterr().out


def test_failed_delete_warns(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch, host_token="old-secret")
    api.verified["old-secret"] = ("old-tok", "active", True)
    api.delete_status = 403
    assert api.run("--rotate-health-token", "--yes") == 0
    assert f"DELETE {TOKENS}/old-tok: no; delete API token old-tok by hand" in capsys.readouterr().err


def test_unverified_or_unknown_token_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    api = TokenAPI(monkeypatch, host_token="revoked")
    assert api.run("--health-token", "--yes") == 0
    api.host_token = None
    assert api.run("--health-token", "--yes") == 0
    assert api.writes == [("POST", TOKENS), ("POST", TOKENS)]


def test_without_ssh_prints_command(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch)
    assert api.run("--health-token", "--yes") == 0
    assert not api.configured
    assert f"on netrecon's host, run: sudo netrecon-upgrade --cf-api-token={NEW_VALUE}\n" in capsys.readouterr().out


def test_host_fails(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch)

    def fail(host: str, flags: Sequence[str]) -> None:
        raise CloudflareError(f"{host}: netrecon-upgrade failed (exit 1)")

    monkeypatch.setattr(apply, "configure_host", fail)
    assert api.run("--ssh", "nethost", "--health-token", "--yes") == 1
    err = capsys.readouterr().err
    assert f"failed (exit 1); run sudo netrecon-upgrade --cf-api-token={NEW_VALUE} there" in err


def test_with_deploy_one_upgrade(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = DeployAPI(monkeypatch)
    api.responses[f"{TOKENS}/permission_groups"] = GROUPS
    monkeypatch.setattr(health_token, "read_host_token", lambda host, log: "")
    monkeypatch.setattr(cli, "_targets", lambda args: [OWN])
    monkeypatch.setattr(health_token, "create", lambda client, change: setattr(change, "value", NEW_VALUE))
    calls: list[list[str]] = []
    monkeypatch.setattr(apply, "configure_host", lambda host, flags: calls.append(list(flags)))
    assert api.run("--ssh", "nethost", "--deploy", "--health-token", "--yes") == 0
    assert calls == [
        ["--cf-deploy-aud=new-aud", "--cf-deploy-client-ids=made-up.access", f"--cf-api-token={NEW_VALUE}"]
    ]
    out = capsys.readouterr().out
    assert "run sudo netrecon-upgrade --cf-deploy-aud=... --cf-deploy-client-ids=... --cf-api-token=... on" in out
    assert "nethost: sudo netrecon-upgrade --cf-deploy-aud=new-aud --cf-deploy-client-ids=made-up.access " in out


def test_refusals(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch)
    api.responses[f"{TOKENS}/permission_groups"] = GROUPS[1:]
    assert api.run("--health-token", "--yes") == 1
    assert "no permission group: Account Settings Read" in capsys.readouterr().err
    api.responses[f"{TOKENS}/permission_groups"] = GROUPS
    zones = api.responses.pop("/zones?account.id=0123456789abcdef0123456789abcdef")
    with pytest.raises(CloudflareError, match=r"^no DNS zone for netrecon\.example\.com$"):
        health_token.zones({"zones": []}, [OWN])
    api.responses["/zones?account.id=0123456789abcdef0123456789abcdef"] = zones
    api.value = None
    assert api.run("--health-token", "--yes") == 1
    assert "new API token has no value" in capsys.readouterr().err
    assert not api.configured


def test_needs_own_hostname(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    apps = tmp_path / "apps.yaml"
    apps.write_text(
        "netrecon: []\napps:\n"
        "- {name: Other, hostname: other.example.com, port: 80, origin: '', emails: [a@example.com]}\n"
    )
    api = WritableAPI()
    assert cli.main(["apply", "--apps", str(apps), "--health-token", "--yes"], system(), api, send=api.send) == 1
    assert "--health-token needs netrecon's own hostname" in capsys.readouterr().err


def test_oauth_login_needs_scope(tmp_path: Path) -> None:
    def whoami(scopes: list[str]) -> dict[str, tuple[int, str] | OSError]:
        return {"cf auth whoami": (0, json.dumps({"authenticated": True, "scopes": scopes}))}

    lacking = make_system(tmp_path, whoami(["access-service-token.write"]))
    write_config(lacking, "default.json", CREDENTIALS)
    assert credentials.find_token(lacking) == "oauth-abc"
    message = (
        "cf login lacks account_api_tokens:create; run: npx -y cf@latest auth login --force (enable account API tokens)"
    )
    with pytest.raises(credentials.CredentialsError, match=f"^{message.replace('(', r'\(').replace(')', r'\)')}$"):
        credentials.find_token(lacking, scopes=[health_token.CREATE_SCOPE])
    granted = make_system(tmp_path, whoami([health_token.CREATE_SCOPE]))
    assert credentials.find_token(granted, scopes=[health_token.CREATE_SCOPE]) == "oauth-abc"
    env = make_system(tmp_path, env={"CLOUDFLARE_API_TOKEN": "env-token"})
    assert credentials.find_token(env, scopes=[health_token.CREATE_SCOPE]) == "env-token"


def test_read_host_token(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 1 if command[2] == "bad" else 0, "secret\n", "")

    monkeypatch.setattr(subprocess, "run", run)
    assert health_token.read_host_token("nethost", print) == "secret"
    assert health_token.read_host_token(None, lambda line: None) == "secret"
    assert calls == [
        ["ssh", "--", "nethost", "docker exec netrecon-web-1 sh -c 'printf %s \"$NETRECON_CF_API_TOKEN\"'"],
        ["docker", "exec", "netrecon-web-1", "sh", "-c", 'printf %s "$NETRECON_CF_API_TOKEN"'],
    ]
    assert health_token.read_host_token("bad", lambda line: None) is None
    assert capsys.readouterr().err == "netrecon-cf: bad: current API token unknown\n"

    def missing(command: list[str], **kwargs: Any) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert health_token.read_host_token(None, lambda line: None) is None
    assert capsys.readouterr().err == "netrecon-cf: netrecon: current API token unknown\n"


def test_verify_ignores_odd_results() -> None:
    def fetch(url: str, token: str) -> tuple[int, bytes]:
        return 200, json.dumps({"success": True, "result": {"status": "active"}}).encode()

    assert health_token.verify(Client(TOKEN, fetch), "acct", "secret") is None


def test_verbose_logs_steps_and_requests(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch, host_token="old-secret")
    api.verified["old-secret"] = ("old-tok", "active", True)
    assert api.run("--health-token", "--yes", "--verbose") == 0
    err = capsys.readouterr().err
    assert "netrecon-cf: finding the API token\n" in err
    assert f"netrecon-cf: GET {ACCOUNT}/tokens/verify\n" in err
    assert f"netrecon-cf: GET {ACCOUNT}/tokens/verify: 200 (" in err
    assert api.run("--health-token", "--yes") == 0
    assert capsys.readouterr().err == ""


def test_verbose_dump(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["dump", "-o", "-", "-v"], system(), WritableAPI()) == 0
    assert "netrecon-cf: GET /accounts?page=1&per_page=50: 200 (" in capsys.readouterr().err


def test_verbose_export(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "_run_export", lambda host: b"")
    assert cli.main(["check", "--ssh", "nethost", "-v"], system(), WritableAPI()) == 1
    assert capsys.readouterr().err.startswith("netrecon-cf: nethost: export_published_apps\n")


def test_commands_time_out(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    timeouts: list[float] = []

    def hang(command: list[str], **kwargs: Any) -> None:
        timeouts.append(kwargs["timeout"])
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", hang)
    assert health_token.read_host_token("nethost", lambda line: None) is None
    assert capsys.readouterr().err == "netrecon-cf: nethost: current API token unknown\n"
    with pytest.raises(published.AppError, match="^nethost: export timed out after 60s$"):
        cli._run_export("nethost")
    assert timeouts == [60, 60]


def test_permission_groups_not_a_list(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokenAPI(monkeypatch)
    api.responses[f"{TOKENS}/permission_groups"] = {"groups": GROUPS}
    assert api.run("--health-token", "--yes") == 1
    assert "permission groups: expected a list" in capsys.readouterr().err
    api.responses[f"{TOKENS}/permission_groups"] = ["junk", *GROUPS]
    assert api.run("--health-token", "--yes") == 0
