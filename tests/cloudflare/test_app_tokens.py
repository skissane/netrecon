"""Tests for published apps' service tokens (#285) in ``netrecon-cf check`` and ``apply``."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, override

import pytest

from netrecon.cloudflare import app_tokens, cli, published
from netrecon.cloudflare.api import BASE_URL, Client, CloudflareError, JSONObject
from netrecon.cloudflare.published import App, Export
from tests.cloudflare.deploy_fixture import TOKENS
from tests.cloudflare.fake_api import TOKEN
from tests.cloudflare.test_apps import OWN, WIKI, AppsAPI
from tests.cloudflare.test_cli import system

TOKEN_WIKI = App(WIKI.hostname, WIKI.port, WIKI.emails, WIKI.name, service_tokens=("backup",))
PHOTOS = App("photos.example.com", 8081, ("a@example.com",), "Photos", service_tokens=("backup", "sync"))
LATER = "2099-01-01T00:00:00Z"


class TokensAPI(AppsAPI):
    """Creates, refreshes, rotates and deletes as Cloudflare would, giving each new token its own id and secret."""

    @override
    def send(self, url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        path = url.removeprefix(BASE_URL)
        if path == TOKENS:
            self.writes.append((method, path))
            name = payload["name"]
            created = {**payload, "id": f"tok-{name}", "client_id": f"{name}.access", "client_secret": f"{name}-1"}
            self.responses[TOKENS].append({**created, "client_secret": None, "expires_at": LATER})
            return self._ok(created)
        if path.startswith(TOKENS + "/"):
            self.writes.append((method, path))
            token_id, _, action = path.removeprefix(TOKENS + "/").partition("/")
            stored = next(t for t in self.responses[TOKENS] if t["id"] == token_id)
            stored["expires_at"] = LATER
            return self._ok({**stored, "client_secret": f"{stored['name']}-2"} if action == "rotate" else stored)
        if method == "DELETE":
            self.writes.append((method, path))
            collection, _, key = path.rpartition("/")
            self.responses[collection] = [item for item in self.responses[collection] if item["id"] != key]
            return self._ok({"id": key})
        result = super().send(url, token, method, payload)
        if method == "POST" and path.endswith("/policies"):
            # Each policy needs its own id, to edit the right one.
            kind = "auth" if payload["decision"] == "non_identity" else "allow"
            payload["id"] = f"pol-{kind}-{path.split('/')[-2]}"
        return result

    @staticmethod
    def _ok(result: JSONObject) -> tuple[int, bytes]:
        return 200, json.dumps({"success": True, "result": result}).encode()

    def policies(self, host: str) -> list[dict[str, Any]]:
        app = next(app for app in self.responses[self.apps] if app.get("domain") == host)
        policies: list[dict[str, Any]] = self.responses[f"{self.apps}/{app['id']}/policies"]
        return policies

    def token(self, name: str) -> dict[str, Any]:
        found: dict[str, Any] = next(t for t in self.responses[TOKENS] if t["name"] == name)
        return found


@pytest.fixture
def secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "secrets"
    monkeypatch.setattr(app_tokens, "SECRETS_DIR", directory)
    return directory


def apps_file(tmp_path: Path, *apps: App) -> str:
    path = tmp_path / "apps.yaml"
    path.write_text(published.to_yaml(Export((), apps)))
    return str(path)


def test_create_tokens_and_policies(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, TOKEN_WIKI, PHOTOS)
    assert api.run("--apps", apps, "--dry-run") == 0
    out = capsys.readouterr().out
    assert "  wiki.example.com (Wiki): port 8082, allow a@example.com, b@example.com, service tokens backup\n" in out
    plan = out.split("plan for 3 apps in account 0123456789abcdef0123456789abcdef:\n")[1].splitlines()
    assert plan[:6] == [
        "  create service token backup",
        "  create service token sync",
        "  create Access application wiki.example.com",
        '  create Access policy "netrecon": allow a@example.com, b@example.com',
        '  create Access policy "netrecon service tokens": service auth for backup',
        "  create Access application photos.example.com",
    ]
    assert plan[-1] == f"  write new service token secrets to {secrets}"
    assert api.run("--apps", apps, "--yes") == 0
    assert api.writes[:4] == [
        ("POST", TOKENS),
        ("POST", TOKENS),
        ("POST", api.apps),
        ("POST", api.apps + "/new-wiki.example.com/policies"),
    ]
    policies = api.policies(PHOTOS.hostname)
    assert [p["precedence"] for p in policies] == [1, 2]
    assert policies[1]["decision"] == "non_identity"
    assert policies[1]["include"] == [{"service_token": {"token_id": f"tok-{n}"}} for n in ("backup", "sync")]
    assert (secrets / "sync.env").read_text() == "CF_ACCESS_CLIENT_ID=sync.access\nCF_ACCESS_CLIENT_SECRET=sync-1\n"
    assert (secrets / "backup.env").stat().st_mode & 0o777 == 0o600
    out = capsys.readouterr().out
    assert f"wrote {secrets / 'backup.env'}\n" in out
    assert "OK       Service tokens: service auth for backup, sync\n" in out
    assert out.count("All 6 checks passed") == 2

    api.writes.clear()
    assert api.run("--apps", apps, "--yes") == 0
    assert not api.writes
    assert capsys.readouterr().out.startswith("nothing to do\n")


def test_replace_and_delete_policies(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    assert api.run("--apps", apps_file(tmp_path, PHOTOS), "--yes") == 0
    api.writes.clear()
    capsys.readouterr()
    sync_only = App(PHOTOS.hostname, PHOTOS.port, PHOTOS.emails, PHOTOS.name, service_tokens=("sync",))
    assert api.run("--apps", apps_file(tmp_path, sync_only), "--yes") == 0
    assert 'replace Access policy "netrecon service tokens": service auth for sync; removes backup' in (
        capsys.readouterr().out
    )
    assert api.policies(PHOTOS.hostname)[1]["include"] == [{"service_token": {"token_id": "tok-sync"}}]
    assert api.writes == [("PUT", api.apps + "/new-photos.example.com/policies/pol-auth-new-photos.example.com")]

    # A Service Auth policy on an app that lists no tokens goes.
    api.writes.clear()
    no_tokens = App(PHOTOS.hostname, PHOTOS.port, PHOTOS.emails, PHOTOS.name)
    assert api.run("--apps", apps_file(tmp_path, no_tokens), "--dry-run") == 0
    assert 'delete Access policy "netrecon service tokens": service auth\n' in capsys.readouterr().out
    assert api.run("--apps", apps_file(tmp_path, no_tokens), "--yes") == 0
    assert api.writes == [("DELETE", api.apps + "/new-photos.example.com/policies/pol-auth-new-photos.example.com")]
    assert [p["decision"] for p in api.policies(PHOTOS.hostname)] == ["allow"]


def test_refresh_and_rotate(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, TOKEN_WIKI, PHOTOS)
    assert api.run("--apps", apps, "--yes") == 0
    api.writes.clear()
    # Shared by both apps, so refreshed once.
    soon = datetime.now(UTC) + timedelta(days=10)
    api.token("backup")["expires_at"] = soon.isoformat()
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    assert "FAILED   Service tokens: service token backup expires in 9 days" in capsys.readouterr().out
    assert api.run("--apps", apps, "--rotate-token", "sync", "--yes") == 0
    assert api.writes == [("POST", TOKENS + "/tok-backup/refresh"), ("POST", TOKENS + "/tok-sync/rotate")]
    out = capsys.readouterr().out
    assert f"refresh service token backup (expires {soon:%Y-%m-%d})\n  rotate service token sync's secret\n" in out
    assert (secrets / "sync.env").read_text().endswith("CF_ACCESS_CLIENT_SECRET=sync-2\n")
    assert out.count("All 6 checks passed") == 2


@pytest.mark.parametrize(
    ("name", "message"),
    [("other", "can't rotate service token other: no published app lists it"), ("sync", "not created yet")],
)
def test_rotate_refusals(
    tmp_path: Path, secrets: Path, name: str, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    api = TokensAPI()
    assert api.run("--apps", apps_file(tmp_path, PHOTOS), "--rotate-token", name, "--yes") == 1
    assert message in capsys.readouterr().err
    assert not api.writes


def test_check_flags_unlisted_and_duplicate_tokens(
    tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, PHOTOS)
    assert api.run("--apps", apps, "--yes") == 0
    capsys.readouterr()
    api.token("sync")["name"] = "renamed"
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    detail = "policy lets in unlisted service tokens: renamed; service tokens not in policy: sync"
    assert f"FAILED   Service tokens: {detail}\n" in capsys.readouterr().out
    api.responses[TOKENS].append({**api.token("backup"), "id": "tok-copy"})
    assert api.run("--apps", apps, "--yes") == 1
    assert "several service tokens named backup; edit by hand" in capsys.readouterr().err


def test_unexpected_policy_on_netrecon(secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    path = api.apps + "/app-1/policies"
    rule = {"service_token": {"token_id": "tok-x"}}
    api.responses[path].append({"id": "pol-3", "name": "Bots", "decision": "non_identity", "include": [rule]})
    assert cli.main(["check", *OWN], system(), api) == 1
    assert 'FAILED   Service tokens: unexpected service auth policy "Bots"\n' in capsys.readouterr().out
    assert api.run("--yes") == 0
    assert api.writes == [("DELETE", path + "/pol-3")]


def test_shared_policy_refused(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, PHOTOS)
    assert api.run("--apps", apps, "--yes") == 0
    api.writes.clear()
    api.policies(PHOTOS.hostname)[1]["reusable"] = True
    api.policies(PHOTOS.hostname)[1]["include"] = []
    assert api.run("--apps", apps, "--yes") == 1
    assert 'reusable policy "netrecon service tokens"; edit by hand' in capsys.readouterr().err
    assert not api.writes


def test_token_names_in_export() -> None:
    data = published.to_yaml(Export((), (PHOTOS,))).encode()
    assert published.parse_export(data).apps == (PHOTOS,)
    for tokens, message in (("x", "service_tokens: expected a list"), (["a b"], "bad service token name: a b")):
        entry = {**published.as_dict(Export((), (PHOTOS,)))["apps"][0], "service_tokens": tokens}
        with pytest.raises(published.AppError, match=message):
            published.parse_export(json.dumps({"netrecon": [], "apps": [entry]}).encode())
    own = {"hostname": "netrecon.example.com", "port": 8000, "emails": ["a@example.com"], "service_tokens": []}
    with pytest.raises(published.AppError, match="unknown keys: service_tokens"):
        published.parse_export(json.dumps({"netrecon": [own], "apps": []}).encode())


def test_several_policies_and_idle_cleanup(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, PHOTOS)
    assert api.run("--apps", apps, "--yes") == 0
    capsys.readouterr()
    organization = next(v for k, v in api.responses.items() if k.endswith("/access/organizations"))
    organization["service_token_inactivity"] = {"enabled": True, "action": "disable", "inactivity_threshold_days": 30}
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    detail = "inactivity cleanup disables service tokens unused for 30 days"
    assert f"FAILED   Service tokens: {detail}\n" in capsys.readouterr().out
    api.policies(PHOTOS.hostname).append({**api.policies(PHOTOS.hostname)[1], "id": "pol-other", "precedence": 3})
    api.writes.clear()
    assert api.run("--apps", apps, "--yes") == 1
    assert "several service auth policies; edit by hand" in capsys.readouterr().err
    assert not api.writes


def test_token_without_secret(secrets: Path) -> None:
    with pytest.raises(CloudflareError, match="service token backup has no client ID or secret"):
        app_tokens.save_secret("backup", {"client_id": "backup.access"})
    assert not secrets.exists()


def test_new_token_without_id() -> None:
    def send(url: str, token: str, method: str, payload: JSONObject) -> tuple[int, bytes]:
        return 200, json.dumps({"success": True, "result": {"client_id": "x", "client_secret": "y"}}).encode()

    secrets: list[tuple[str, JSONObject]] = []
    change = app_tokens.TokenChange(create=["backup"])
    with pytest.raises(CloudflareError, match="new service token backup has no id"):
        app_tokens.execute(Client(TOKEN, send=send), change, "/accounts/a", secrets)
    # Still saved, as Cloudflare never shows the secret again.
    assert [name for name, _ in secrets] == ["backup"]
