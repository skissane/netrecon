"""Tests for ``netrecon-cf check`` and ``apply`` with other apps (--apps) and netrecon's own file."""

import io
from pathlib import Path
from types import SimpleNamespace
from typing import override

import pytest

from netrecon.cloudflare import cli, published
from netrecon.cloudflare.published import App
from tests.cloudflare.test_apply import ARGS, DNS, WritableAPI
from tests.cloudflare.test_cli import system

OWN = ARGS[1:]
WIKI = App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki")
PHOTOS = App("photos.example.com", 8081, ("a@example.com",), "Photos", "photos-host")
TUNNEL = "home (11111111-2222-3333-4444-555555555555)"
TARGET = "11111111-2222-3333-4444-555555555555.cfargotunnel.com"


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
    path.write_text(published.to_yaml([WIKI, PHOTOS]))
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

    api.writes.clear()
    assert api.run("--apps", str(apps_file)) == 0
    assert not api.writes
    assert capsys.readouterr().out.startswith("nothing to do\nnetrecon.example.com:\nOK ")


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


def test_tunnel_flag_is_only_for_new_routes(apps_file: Path, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    tunnels = api.responses["/accounts/0123456789abcdef0123456789abcdef/cfd_tunnel?is_deleted=false"]
    tunnels.append({"id": "t2", "name": "spare", "remote_config": True})
    api.responses[api.config.replace(tunnels[0]["id"], "t2")] = {"config": None}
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


@pytest.mark.parametrize(
    ("apps", "message"),
    [
        ([App("netrecon.example.com", 1, ("a@example.com",), "x")], "netrecon.example.com is netrecon's own hostname"),
        ([WIKI, WIKI], "duplicate hostname: wiki.example.com"),
    ],
)
def test_bad_apps_file(tmp_path: Path, apps: list[App], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    api = AppsAPI()
    path = tmp_path / "apps.yaml"
    path.write_text(published.to_yaml(apps))
    assert api.run("--apps", str(path), "--yes") == 1
    assert capsys.readouterr().err == f"netrecon-cf: {path}: {message}\n"
    assert not api.requests


def test_missing_apps_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert AppsAPI().run("--apps", str(tmp_path / "nope")) == 1
    assert capsys.readouterr().err == f"netrecon-cf: {tmp_path / 'nope'}: No such file or directory\n"


def set_stdin(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(data)))


@pytest.mark.parametrize(("answer", "status"), [("y\n", 0), ("n\n", 1), ("", 1)])
def test_apps_on_stdin_asks_the_terminal(
    answer: str, status: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = AppsAPI()
    prompt = "apply? [y/N] "
    # A file stands in for the terminal: the prompt overwrites its start, and the answer follows.
    tty = tmp_path / "tty"
    tty.write_text("." * len(prompt) + answer)
    monkeypatch.setattr(cli, "TTY", str(tty))
    set_stdin(monkeypatch, published.to_yaml([WIKI]).encode())
    assert api.run("--apps", "-") == status
    assert tty.read_text() == prompt + answer
    assert bool(api.writes) == (status == 0)
    assert ("cancelled" in capsys.readouterr().out) == (status == 1)


def test_apps_on_stdin_without_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = AppsAPI()
    monkeypatch.setattr(cli, "TTY", str(tmp_path / "none"))
    set_stdin(monkeypatch, published.to_yaml([WIKI]).encode())
    assert api.run("--apps", "-") == 1
    assert not api.writes
    assert capsys.readouterr().err == "netrecon-cf: no terminal to confirm on; use --yes\n"


def test_empty_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # As when the ssh or docker command before the pipe fails.
    set_stdin(monkeypatch, b"")
    assert AppsAPI().run("--apps", "-", "--yes") == 1
    assert capsys.readouterr().err == "netrecon-cf: stdin: expected an apps list\n"


def test_own_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    own_file = tmp_path / "netrecon.yaml"
    assert cli.main(["check"], system(), AppsAPI(), own_file=own_file) == 1
    assert capsys.readouterr().err == f"netrecon-cf: no --hostname and no {own_file}\n"
    own_file.write_text("hostname: netrecon.example.com\nport: 8000\nemails:\n- owner@example.com\n")
    assert cli.main(["check"], system(), AppsAPI(), own_file=own_file) == 0
    own_file.write_text("hostname: netrecon.example.com\n")
    assert cli.main(["check"], system(), AppsAPI(), own_file=own_file) == 1
    assert capsys.readouterr().err == f"netrecon-cf: {own_file}: emails: expected a list\n"
    assert cli.OWN_FILE == cli.DEFAULT_OUTPUT.parent / "netrecon.yaml"


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--email", "owner@example.com"],
        ["check", "--port", "8000"],
        ["apply", "--origin", "web"],
        ["check", "--hostname", "netrecon.example.com"],
    ],
)
def test_partial_own_flags(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.parse_args(argv)
    assert exc_info.value.code == 2
