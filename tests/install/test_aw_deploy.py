"""Tests for install/aw_deploy.py, which uses only the standard library, so these don't use Django either.

Stand-ins for docker, ssh and sudo come first on PATH, so the shell commands it sends really run."""

import json
from pathlib import Path

import pytest

from install import aw_deploy

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICGMbpdi/PTzGh1h65psOZrbkbeG79r2ovIOffPZDOT1 netrecon"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@desktop"
CONFIG = {"key": KEY, "sources": ["192.0.2.250/32", "2001:db8:0:1::7"]}

DOCKER = """\
#!/bin/sh
cd "$FAKES" || exit 1
if [ "$1" = ps ]; then cat containers; exit; fi
for command; do :; done
if [ "$command" = activitywatch_target ]; then cat >> requests; echo >> requests; fi
if [ -e "$command.error" ]; then cat "$command.error" >&2; exit 1; fi
cat "$command"
"""
# Runs the command here, as the desktop's login shell would, after some startup file noise.
SSH = """\
#!/bin/sh
echo "$@" | head -n 1 >> "$FAKES/ssh_args"
echo "Welcome to desktop"
for command; do :; done
exec sh -c "$command"
"""
SUDO = """\
#!/bin/sh
echo "$2" > "$FAKES/script"
cmp -s "$2" "$SETUP" && touch "$FAKES/copied"
shift 2
for arg; do echo "$arg"; done > "$FAKES/setup_args"
printf '[sudo] password for admin: '
cat "$FAKES/setup_output"
exit "$(cat "$FAKES/setup_status")"
"""


@pytest.fixture
def fakes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "fakes"
    programs = tmp_path / "bin"
    host_keys = tmp_path / "ssh"
    for path in (directory, programs, host_keys):
        path.mkdir()
    for name, text in {"docker": DOCKER, "ssh": SSH, "sudo": SUDO}.items():
        (programs / name).write_text(text)
        (programs / name).chmod(0o755)
    (host_keys / "ssh_host_ed25519_key.pub").write_text(HOST_KEY + "\n")
    (directory / "containers").write_text("netrecon-web-1\n")
    (directory / "ai_usage_config").write_text(json.dumps(CONFIG))
    (directory / "activitywatch_target").write_text('{"device": "desktop", "port": 5602, "exists": false}')
    (directory / "setup_output").write_text("\r\nsshd: present\r\napi key: secret-key\r\n")
    (directory / "setup_status").write_text("0")
    monkeypatch.setenv("PATH", f"{programs}:/usr/bin:/bin")
    monkeypatch.setenv("FAKES", str(directory))
    monkeypatch.setenv("SETUP", str(aw_deploy.SOURCE))
    monkeypatch.setattr(aw_deploy, "HOST_KEYS_SCRIPT", aw_deploy.HOST_KEYS_SCRIPT.replace("/etc/ssh", str(host_keys)))
    return directory


def run(*extra: str) -> int:
    return aw_deploy.main(["admin@desktop", "--user", "alice", *extra])


def requests(fakes: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in (fakes / "requests").read_text().splitlines()]


def test_deploy(fakes: Path, capfd: pytest.CaptureFixture[str]) -> None:
    assert run() == 0
    assert (fakes / "setup_args").read_text().splitlines() == [
        *("--user", "alice", "--port", "5602", "--ssh-user", "netrecon-aw", "--key", KEY),
        *("--from", "192.0.2.250/32,2001:db8:0:1::7"),
    ]
    assert (fakes / "copied").exists()
    assert not Path((fakes / "script").read_text().strip()).parent.exists()
    lookup = {"host_keys": [HOST_KEY], "os_user": "alice", "port": None, "ssh_user": "netrecon-aw"}
    assert requests(fakes) == [lookup, {**lookup, "port": 5602, "api_key": "secret-key"}]
    for line in (fakes / "ssh_args").read_text().splitlines():
        assert "PreferredAuthentications=publickey" in line
    out = capfd.readouterr().out
    assert "[sudo] password for admin: " in out
    assert "device: desktop, port 5602\n" in out
    assert "ActivityWatch target: added\n" in out


def test_check(fakes: Path, capfd: pytest.CaptureFixture[str]) -> None:
    assert run("--check") == 1
    assert "no ActivityWatch target for alice on desktop" in capfd.readouterr().err
    (fakes / "activitywatch_target").write_text('{"device": "desktop", "port": 5601, "exists": true}')
    assert run("--check") == 0
    args = (fakes / "setup_args").read_text().splitlines()
    assert args[-1] == "--check"
    assert "--from" not in args
    assert all("api_key" not in request for request in requests(fakes))


def test_setup_fails(fakes: Path, capfd: pytest.CaptureFixture[str]) -> None:
    (fakes / "setup_status").write_text("3")
    assert run() == 1
    assert "aw_setup.py failed on admin@desktop (exit status 3)" in capfd.readouterr().err
    assert not Path((fakes / "script").read_text().strip()).parent.exists()
    assert len(requests(fakes)) == 1


@pytest.mark.parametrize(
    ("name", "content", "error"),
    [
        ("containers", "", "no running netrecon web container"),
        ("ai_usage_config", "x", "ai_usage_config: bad output"),
        ("ai_usage_config", json.dumps({"key": KEY, "sources": []}), "netrecon has no collector addresses"),
        ("activitywatch_target", "{}", "activitywatch_target: bad output"),
        ("activitywatch_target.error", "Trace\nCommandError: no device with this host key\n", "docker: no device"),
        ("setup_output", "sshd: present\n", "aw_setup.py printed no API key"),
    ],
)
def test_errors(fakes: Path, capfd: pytest.CaptureFixture[str], name: str, content: str, error: str) -> None:
    (fakes / name).write_text(content)
    assert run() == 1
    assert f"aw_deploy.py: error: {error}" in capfd.readouterr().err


def test_ssh_errors(
    fakes: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(aw_deploy, "UPLOAD_SCRIPT", "true")
    assert run() == 1
    assert "could not copy aw_setup.py" in capfd.readouterr().err
    monkeypatch.setattr(aw_deploy, "HOST_KEYS_SCRIPT", "true")
    assert run() == 1
    assert "no SSH host keys" in capfd.readouterr().err
    (tmp_path / "bin/ssh").write_text("#!/bin/sh\nexit 255\n")
    assert run() == 1
    assert "admin@desktop: ssh exited with status 255" in capfd.readouterr().err
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert run() == 1
    assert "docker: command not found" in capfd.readouterr().err


def test_system_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    system = aw_deploy.System()
    with pytest.raises(aw_deploy.DeployError, match="sleep: timed out"):
        system.run(["sleep", "10"], timeout=0.05)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(aw_deploy.DeployError, match="docker: command not found"):
        system.run(["docker", "ps"])
    with pytest.raises(aw_deploy.DeployError, match="ssh: command not found"):
        system.ssh("desktop", "true")


def test_interrupted(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(*_args: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(aw_deploy, "deploy", interrupt)
    assert run() == 130


def test_bad_port(capfd: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        run("--port", "80")
    assert "--port: must be 1024-65535" in capfd.readouterr().err
