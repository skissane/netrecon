"""Tests for published apps' service token paths (#296) in ``netrecon-cf check`` and ``apply``."""

import json
from pathlib import Path

import pytest

from netrecon.cloudflare import app_auds, cli, dump, published, token_paths
from netrecon.cloudflare.api import Client
from netrecon.cloudflare.published import App, Export, TokenPath
from tests.cloudflare.deploy_fixture import TOKENS
from tests.cloudflare.fake_api import TOKEN
from tests.cloudflare.test_app_tokens import TokensAPI, apps_file
from tests.cloudflare.test_apps import OWN, SAVE_AUDS, TARGET, TUNNEL
from tests.cloudflare.test_cli import system

WORKER = App(
    "photos.example.com",
    8081,
    ("a@example.com",),
    "Photos",
    paths=(TokenPath("/api/worker", tokens=("worker",)),),
)
DOMAIN = "photos.example.com/api/worker"


def test_create_and_repeat(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, WORKER)
    assert api.run("--apps", apps, "--dry-run") == 0
    out = capsys.readouterr().out
    assert "  photos.example.com (Photos): port 8081, allow a@example.com, /api/worker for worker\n" in out
    plan = out.split("plan for 2 apps in account 0123456789abcdef0123456789abcdef:\n")[1].splitlines()
    assert plan == [
        "  create service token worker",
        "  create Access application photos.example.com",
        '  create Access policy "netrecon": allow a@example.com',
        f"  create Access application {DOMAIN}",
        '  create Access policy "netrecon service tokens": service auth for worker',
        f"  update tunnel {TUNNEL}: photos.example.com -> http://localhost:8081, Access check for team example",
        f"  update tunnel {TUNNEL}: photos.example.com: Access check for /api/worker too",
        f"  create DNS: photos.example.com CNAME {TARGET} (proxied)",
        f"  write new service token secrets to {secrets}",
    ]
    assert api.run("--apps", apps, "--yes") == 0
    assert [p["decision"] for p in api.policies(WORKER.hostname)] == ["allow"]
    (policy,) = api.policies(DOMAIN)
    assert (policy["decision"], policy["include"]) == ("non_identity", [{"service_token": {"token_id": "tok-worker"}}])
    rule = next(r for r in api.responses[api.config]["config"]["ingress"] if r.get("hostname") == WORKER.hostname)
    assert rule["originRequest"]["access"]["audTag"] == ["aud-photos.example.com", f"aud-{DOMAIN}"]
    out = capsys.readouterr().out
    assert "OK       Service token paths: service auth for /api/worker: worker\n" in out
    assert (
        f"team=https://example.cloudflareaccess.com aud=aud-photos.example.com\npath=/api/worker aud=aud-{DOMAIN}\n"
        in out
    )
    save = f"{SAVE_AUDS} Photos=aud-photos.example.com --path-aud Photos /api/worker aud-{DOMAIN}\n"
    assert save in out
    assert out.count("All 6 checks passed") == 1

    api.writes.clear()
    assert api.run("--apps", apps, "--yes") == 0
    assert not api.writes
    assert capsys.readouterr().out.startswith("nothing to do\n")


def test_move_tokens_to_a_path(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    whole = App(WORKER.hostname, WORKER.port, WORKER.emails, WORKER.name, service_tokens=("worker",))
    assert api.run("--apps", apps_file(tmp_path, whole), "--yes") == 0
    host_policies = f"{api.apps}/new-photos.example.com/policies"
    apps = apps_file(tmp_path, WORKER)
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    out = capsys.readouterr().out
    assert 'FAILED   Service tokens: unexpected service auth policy "netrecon service tokens"\n' in out
    assert f"FAILED   Service token paths: /api/worker: no Access applications cover {DOMAIN}\n" in out
    api.writes.clear()
    assert api.run("--apps", apps, "--yes") == 0
    # The path lets the token in before the hostname stops.
    assert api.writes[:3] == [
        ("POST", api.apps),
        ("POST", f"{api.apps}/new-{DOMAIN}/policies"),
        ("DELETE", f"{host_policies}/pol-auth-new-photos.example.com"),
    ]
    assert "All 6 checks passed" in capsys.readouterr().out


def test_drift(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    assert api.run("--apps", apps_file(tmp_path, WORKER), "--yes") == 0
    capsys.readouterr()
    saved = App(**{**WORKER.__dict__, "paths": (TokenPath("/api/worker", "f" * 64, ("worker",)),)})
    apps = apps_file(tmp_path, saved)
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    assert "FAILED   Service token paths: /api/worker: path AUD mismatch\n" in capsys.readouterr().out
    # apply can't change an AUD.
    assert api.run("--apps", apps, "--yes") == 1
    assert "FAILED   Service token paths" in capsys.readouterr().out
    api.policies(DOMAIN).append({"id": "pol-x", "name": "Everyone", "decision": "allow", "include": [{"everyone": {}}]})
    apps = apps_file(tmp_path, WORKER)
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    assert "FAILED   Service token paths: /api/worker: expected one policy, found 2;" in capsys.readouterr().out
    api.writes.clear()
    assert api.run("--apps", apps, "--yes") == 1
    assert "isn't service auth only; edit by hand" in capsys.readouterr().err
    assert not api.writes


def test_idle_cleanup(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    apps = apps_file(tmp_path, WORKER)
    assert api.run("--apps", apps, "--yes") == 0
    capsys.readouterr()
    organization = next(v for k, v in api.responses.items() if k.endswith("/access/organizations"))
    organization["service_token_inactivity"] = {"enabled": True, "action": "disable", "inactivity_threshold_days": 30}
    assert cli.main(["check", *OWN, "--apps", apps], system(), api) == 1
    detail = "inactivity cleanup disables service tokens unused for 30 days"
    assert f"FAILED   Service token paths: {detail}\n" in capsys.readouterr().out


def test_save_auds(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    assert api.run("--apps", apps_file(tmp_path, WORKER), "--yes") == 0
    capsys.readouterr()
    raw = dump.fetch(Client(TOKEN, fetch=api))
    paths = (TokenPath("/api/worker", tokens=("worker",)), TokenPath("/api/other", tokens=("worker",)))
    target = App(**{**WORKER.__dict__, "aud": "aud-photos.example.com", "paths": paths})
    assert app_auds.save(raw, [target], None, from_file=True) == [target]
    out = capsys.readouterr()
    assert out.out == f"on netrecon's host, run: {SAVE_AUDS} --path-aud Photos /api/worker aud-{DOMAIN}\n"
    assert out.err == "netrecon-cf: Photos: /api/other: no Access application AUD\n"


def test_replace_policy(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    assert api.run("--apps", apps_file(tmp_path, WORKER), "--yes") == 0
    two = App(**{**WORKER.__dict__, "paths": (TokenPath("/api/worker", tokens=("backup", "worker")),)})
    apps = apps_file(tmp_path, two)
    api.writes.clear()
    capsys.readouterr()
    assert api.run("--apps", apps, "--yes") == 0
    assert (
        'replace Access policy "netrecon service tokens": service auth for backup, worker\n' in capsys.readouterr().out
    )
    assert api.writes == [("POST", TOKENS), ("PUT", f"{api.apps}/new-{DOMAIN}/policies/pol-auth-worker")]
    ids = [rule["service_token"]["token_id"] for rule in api.policies(DOMAIN)[0]["include"]]
    assert ids == ["tok-backup", "tok-worker"]


def test_several_path_apps_refused(tmp_path: Path, secrets: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = TokensAPI()
    api.responses[api.apps] += [{"id": f"p{n}", "domain": f"{DOMAIN}/", "policies": []} for n in (1, 2)]
    for n in (1, 2):
        api.responses[f"{api.apps}/p{n}/policies"] = []
    assert api.run("--apps", apps_file(tmp_path, WORKER), "--yes") == 1
    assert f"multiple Access applications cover {DOMAIN}; edit by hand" in capsys.readouterr().err
    assert not api.writes


def test_find_apps() -> None:
    for entry, found in (
        (f"https://{DOMAIN}/", True),
        (f"{DOMAIN}/*", True),
        ("photos.example.com/api", False),
        (f"{DOMAIN}/more", False),
        ("[", False),
    ):
        assert bool(token_paths.find_apps({"apps": [{"domain": entry}]}, WORKER.hostname, "/api/worker/")) is found


def test_export() -> None:
    data = published.to_yaml(Export((), (WORKER,))).encode()
    assert published.parse_export(data).apps == (WORKER,)
    entry = published.as_dict(Export((), (WORKER,)))["apps"][0]
    for changes, message in (
        ({"service_token_paths": "x"}, "service_token_paths: expected a list"),
        ({"service_token_paths": ["x"]}, "service_token_paths: expected mappings"),
        ({"service_token_paths": [{"path": "/x", "other": 1}]}, "unknown keys: other"),
        ({"service_token_paths": [{"path": 1}]}, "bad path: 1"),
        ({"service_token_paths": [{"path": "/a b"}]}, "bad path: /a b"),
        ({"service_token_paths": [{"path": "/x"}, {"path": "x/"}]}, "duplicate path: /x"),
        ({"service_token_paths": [{"path": "/x", "aud": "zz", "tokens": ["a"]}]}, "bad AUD: zz"),
        ({"service_token_paths": [{"path": "/x", "tokens": []}]}, "/x: no service tokens"),
        ({"service_token_paths": [{"path": "/x", "tokens": "a"}]}, "/x: tokens: expected a list"),
    ):
        with pytest.raises(published.AppError, match=message):
            published.parse_export(json.dumps({"netrecon": [], "apps": [entry | changes]}).encode())
    own = {"hostname": "netrecon.example.com", "port": 8000, "emails": ["a@example.com"], "service_token_paths": []}
    with pytest.raises(published.AppError, match="unknown keys: service_token_paths"):
        published.parse_export(json.dumps({"netrecon": [own], "apps": []}).encode())
