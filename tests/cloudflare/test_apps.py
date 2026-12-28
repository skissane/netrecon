"""Tests for ``netrecon-cf check`` and ``apply`` with other apps (--apps) and from netrecon's host (--ssh)."""

import json
import os
from pathlib import Path
from typing import override

import pytest

from netrecon.cloudflare import cli, published
from netrecon.cloudflare.published import App, Export
from tests.cloudflare.test_apply import ARGS, DNS, WritableAPI
from tests.cloudflare.test_cli import system

OWN = ARGS[1:]
NETRECON = App("netrecon.example.com", 8000, ("owner@example.com",))
WIKI = App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki")
PHOTOS = App("photos.example.com", 8081, ("a@example.com",), "Photos", "photos-host")
TUNNEL = "home (11111111-2222-3333-4444-555555555555)"
TARGET = "11111111-2222-3333-4444-555555555555.cfargotunnel.com"
SAVE_AUDS = "docker exec netrecon-web-1 python manage.py set_published_app_aud"


class AppsAPI(WritableAPI):
    """Gives each new Access application its own id and AUD."""

    @override
    def send(self, url: str, token: str, method: str, payload: dict[str, object]) -> tuple[int, bytes]:
        status, body = super().send(url, token, method, payload)
        if url.endswith("/access/apps"):
            app_id = f"new-{payload['domain']}"
            body = body.replace(b'"new"', f'"{app_id}"'.encode()).replace(
                b"new-aud", f"aud-{payload['domain']}".encode()
            )
            payload.update(id=app_id, aud=f"aud-{payload['domain']}")
            self.responses[f"{self.apps}/{app_id}/policies"] = []
        return status, body


@pytest.fixture
def apps_file(tmp_path: Path) -> Path:
    path = tmp_path / "apps.yaml"
    path.write_text(published.to_yaml(Export((), (WIKI, PHOTOS))))
    return path


def test_apply_all_in_one_run(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    before = [dict(rule) for rule in api.responses[api.config]["config"]["ingress"]]
    # The wildcard rule's Access check is copied to new rules, so each needs its own new AUD.
    api.responses[api.config]["config"]["ingress"].insert(
        1,
        {
            "hostname": "*.example.com",
            "service": "http://localhost:80",
            "originRequest": {"access": {"required": True}},
        },
    )
    assert api.run("--apps", str(apps_file), "--dry-run") == 0
    assert not api.writes
    assert (
        capsys.readouterr().out
        == f"""\
apps:
  netrecon.example.com: port 8000, allow owner@example.com
  wiki.example.com (Wiki): port 8082, allow a@example.com, b@example.com
  photos.example.com (Photos): photos-host:8081, allow a@example.com
plan for 3 apps in account 0123456789abcdef0123456789abcdef:
  create Access application wiki.example.com
  create Access policy "netrecon": allow a@example.com, b@example.com
  create Access application photos.example.com
  create Access policy "netrecon": allow a@example.com
  update tunnel {TUNNEL}: wiki.example.com -> http://localhost:8082, Access check for team example
  update tunnel {TUNNEL}: photos.example.com -> http://photos-host:8081, Access check for team example
  create DNS: wiki.example.com CNAME {TARGET} (proxied)
  create DNS: photos.example.com CNAME {TARGET} (proxied)
"""
    )
    assert api.run("--apps", str(apps_file), "--yes") == 0
    save = f"on netrecon's host, run: {SAVE_AUDS} Wiki=aud-wiki.example.com Photos=aud-photos.example.com\n"
    assert api.writes == [
        ("POST", api.apps),
        ("POST", api.apps + "/new-wiki.example.com/policies"),
        ("POST", api.apps),
        ("POST", api.apps + "/new-photos.example.com/policies"),
        ("PUT", api.config),
        ("POST", DNS),
        ("POST", DNS),
    ]
    assert [app["name"] for app in api.responses[api.apps][-2:]] == ["Wiki", "Photos"]
    rules = api.responses[api.config]["config"]["ingress"]
    assert [rule.get("hostname") for rule in rules] == [
        "netrecon.example.com",
        "wiki.example.com",
        "photos.example.com",
        "*.example.com",
        None,
    ]
    assert [rules[0], rules[-1]] == before
    auds = [rule["originRequest"]["access"]["audTag"] for rule in rules[1:3]]
    assert auds == [["aud-wiki.example.com"], ["aud-photos.example.com"]]
    out = capsys.readouterr().out
    assert out.count("All 5 checks passed") == 3
    # install.py's flags are only for netrecon's application.
    assert out.count("install.py") == 1
    assert save in out

    api.writes.clear()
    assert api.run("--apps", str(apps_file)) == 0
    assert not api.writes
    assert capsys.readouterr().out.startswith(f"nothing to do\n{save}netrecon.example.com:\nOK ")


def test_one_bad_app_stops_all(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    for value in ("192.0.2.1", "192.0.2.2"):
        api.responses[DNS].append({"id": value, "name": PHOTOS.hostname, "type": "A", "content": value})
    assert api.run("--apps", str(apps_file), "--yes") == 1
    assert not api.writes
    message = "photos.example.com: conflicting DNS records for photos.example.com; edit by hand"
    assert capsys.readouterr().err == f"netrecon-cf: {message}\n"


def test_origin_is_checked(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    assert api.run("--origin", "web", "--yes") == 0
    assert api.writes == [("PUT", api.config)]
    assert api.responses[api.config]["config"]["ingress"][0]["service"] == "http://web:8000"
    assert api.run("--origin", "elsewhere", "--dry-run") == 0
    assert "-> http://elsewhere:8000" in capsys.readouterr().out


def add_spare_tunnel(api: AppsAPI) -> None:
    tunnels = api.responses["/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel?is_deleted=false"]
    tunnels.append({"id": "t2", "name": "spare", "remote_config": True})
    api.responses[api.config.replace(tunnels[0]["id"], "t2")] = {"config": None}


def test_new_routes_default_to_netrecons_tunnel(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    add_spare_tunnel(api)
    assert api.run("--apps", str(apps_file), "--dry-run") == 0
    out = capsys.readouterr().out
    assert f"update tunnel {TUNNEL}: wiki.example.com" in out
    assert "spare" not in out


def test_tunnel_flag_is_only_for_new_routes(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    add_spare_tunnel(api)
    api.responses[DNS][1]["proxied"] = False
    assert api.run("--apps", str(apps_file), "--tunnel", "spare", "--dry-run") == 0
    out = capsys.readouterr().out
    assert f"update DNS: netrecon.example.com CNAME {TARGET}" in out
    assert "update tunnel spare (t2): wiki.example.com" in out
    assert "create DNS: wiki.example.com CNAME t2.cfargotunnel.com" in out


def test_check(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    assert cli.main(["check", *OWN, "--apps", str(apps_file)], system(), api) == 1
    out = capsys.readouterr().out
    assert "netrecon.example.com:\nOK " in out
    assert "All 5 checks passed\nwiki.example.com:\nFAILED   Access app: no Access application covers" in out


def test_bad_apps_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    path = tmp_path / "apps.yaml"
    path.write_text(published.to_yaml(Export((), (WIKI, WIKI))))
    assert api.run("--apps", str(path), "--yes") == 1
    assert capsys.readouterr().err == f"netrecon-cf: {path}: duplicate hostname: wiki.example.com\n"
    assert not api.requests


def test_missing_apps_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert AppsAPI().run("--apps", str(tmp_path / "nope")) == 1
    assert capsys.readouterr().err == f"netrecon-cf: {tmp_path / 'nope'}: No such file or directory\n"


class FakeCommand:
    """A command on ``PATH`` that records its arguments, and prints and returns what it's told."""

    def __init__(self, directory: Path, name: str) -> None:
        self.args = directory / "args"
        # Every call's arguments, one per line, each call ending with a blank line.
        self.log = directory / "log"
        self.output = directory / "output"
        self.status = directory / "status"
        self.reply(b"")
        script = directory / name
        script.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$@\" >'{self.args}'\n"
            f"printf '%s\\n' \"$@\" '' >>'{self.log}'\n"
            f"cat '{self.output}'\nexit $(cat '{self.status}')\n"
        )
        script.chmod(0o755)

    def reply(self, output: bytes, status: int = 0) -> None:
        self.output.write_bytes(output)
        self.status.write_text(str(status))


@pytest.fixture
def ssh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeCommand:
    directory = tmp_path / "bin"
    directory.mkdir()
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    return FakeCommand(directory, "ssh")


@pytest.fixture
def docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeCommand:
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    return FakeCommand(tmp_path, "docker")


def test_ssh_needs_no_other_flags(
    ssh: FakeCommand, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = AppsAPI()
    ssh.reply(published.to_yaml(Export((NETRECON,), (WIKI,))).encode())
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["apply", "--ssh", "host"], system(), api, send=api.send) == 0
    assert ssh.log.read_text().split("\n\n")[:2] == [
        "\n".join(["--", "host", " ".join(cli.EXPORT_COMMAND)]),
        "\n".join(["--", "host", f"{SAVE_AUDS} Wiki=aud-wiki.example.com"]),
    ]
    out = capsys.readouterr().out
    assert "  netrecon.example.com: port 8000, allow owner@example.com\n" in out
    assert "  save AUD of Wiki on host\n" in out
    # Wiki's saved AUD adds a check.
    assert out.count("All 5 checks passed") == out.count("All 6 checks passed") == 1
    assert out.count("install.py") == 1
    assert cli.main(["check", "--ssh", "host"], system(), api) == 0


def test_runs_on_the_host_itself(docker: FakeCommand, capsys: pytest.CaptureFixture[str]) -> None:
    docker.reply(published.to_yaml(Export((NETRECON,), ())).encode())
    assert cli.main(["check"], system(), AppsAPI()) == 0
    assert docker.args.read_text().splitlines() == list(cli.EXPORT_COMMAND[1:])
    capsys.readouterr()
    docker.reply(b"", 1)
    assert cli.main(["check"], system(), AppsAPI()) == 1
    hint = "use --ssh HOST if netrecon runs elsewhere"
    assert capsys.readouterr().err == f"netrecon-cf: netrecon: export failed (exit 1); {hint}\n"


def test_no_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["check"], system(), AppsAPI()) == 1
    hint = "use --ssh HOST if netrecon runs elsewhere"
    assert capsys.readouterr().err == f"netrecon-cf: docker: command not found; {hint}\n"


def test_flags_override_the_exported_entry(ssh: FakeCommand, capsys: pytest.CaptureFixture[str]) -> None:
    # As when netrecon has the wrong settings.
    wrong = App("netrecon.example.com", 1, ("wrong@example.com",))
    ssh.reply(published.to_yaml(Export((wrong,), ())).encode())
    assert cli.main(["check", *OWN, "--ssh", "host"], system(), AppsAPI()) == 0
    assert "allows only owner@example.com" in capsys.readouterr().out


def test_plan_names_removed_emails(ssh: FakeCommand, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    ssh.reply(published.to_yaml(Export((App(NETRECON.hostname, 8000, ("new@example.com",)),), ())).encode())
    assert cli.main(["apply", "--ssh", "host", "--dry-run"], system(), api, send=api.send) == 0
    assert 'policy "Owner": allow new@example.com; removes owner@example.com\n' in capsys.readouterr().out


@pytest.mark.parametrize(
    ("output", "status", "message"),
    [
        (b"", 255, "export failed (exit 255)"),
        (b"", 0, "not an export_published_apps list"),
        (b"netrecon: []\napps: []\n", 0, "no public hostnames or published apps"),
    ],
)
def test_ssh_errors(
    ssh: FakeCommand, output: bytes, status: int, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    ssh.reply(output, status)
    api = AppsAPI()
    assert cli.main(["apply", "--ssh", "host", "--yes"], system(), api, send=api.send) == 1
    assert capsys.readouterr().err == f"netrecon-cf: host: {message}\n"
    assert not api.requests


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--ssh", "host", "--email", "owner@example.com"],
        ["check", "--ssh", "host", "--port", "8000"],
        ["apply", "--ssh", "host", "--origin", "web"],
        ["check", "--ssh", "host", "--apps", "file"],
        ["check", "--hostname", "netrecon.example.com"],
    ],
)
def test_bad_flags(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.parse_args(argv)
    assert exc_info.value.code == 2


def test_published_routes_get_the_access_check(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    path = tmp_path / "apps.yaml"
    path.write_text(published.to_yaml(Export((), (WIKI,))))
    assert api.run("--apps", str(path), "--yes") == 0
    out = capsys.readouterr().out
    assert f"update tunnel {TUNNEL}: wiki.example.com -> http://localhost:8082, Access check for team example\n" in out
    rule = api.responses[api.config]["config"]["ingress"][1]
    assert rule["originRequest"]["access"] == {
        "required": True,
        "teamName": "example",
        "audTag": ["aud-wiki.example.com"],
    }
    # What the app checks Cloudflare's JWT against.
    assert "wiki.example.com:\n" in out
    assert "team=https://example.cloudflareaccess.com aud=aud-wiki.example.com\nAll 5 checks passed\n" in out

    # apply can't change an AUD, so a wrong one only fails the check.
    wrong = App(WIKI.hostname, WIKI.port, WIKI.emails, WIKI.name, aud="0123456789abcdef")
    path.write_text(published.to_yaml(Export((), (wrong,))))
    api.writes.clear()
    assert api.run("--apps", str(path), "--yes") == 1
    captured = capsys.readouterr()
    assert "FAILED   Access AUD: aud-wiki.example.com, expected 0123456789abcdef\n" in captured.out
    assert not captured.err
    assert not api.writes


def test_bad_aud_in_export() -> None:
    entry = {**published.as_dict(Export((), (WIKI,)))["apps"][0], "aud": "not hex"}
    with pytest.raises(published.AppError, match="app 1: bad AUD: not hex"):
        published.parse_export(json.dumps({"netrecon": [], "apps": [entry]}).encode())


class NoAudAPI(AppsAPI):
    """Creates Access applications without an AUD."""

    @override
    def send(self, url: str, token: str, method: str, payload: dict[str, object]) -> tuple[int, bytes]:
        status, body = super().send(url, token, method, payload)
        if url.endswith("/access/apps"):
            payload.pop("aud")
        return status, body


def test_no_aud_to_save(ssh: FakeCommand, capsys: pytest.CaptureFixture[str]) -> None:
    api = NoAudAPI()
    ssh.reply(published.to_yaml(Export((NETRECON,), (WIKI,))).encode())
    assert cli.main(["apply", "--ssh", "host", "--yes"], system(), api, send=api.send) == 1
    assert ssh.log.read_text() == "\n".join(["--", "host", " ".join(cli.EXPORT_COMMAND), "", ""])
    assert "netrecon-cf: Wiki: no Access application AUD\n" in capsys.readouterr().err
