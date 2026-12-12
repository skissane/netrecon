"""Tests for install/ai_usage_setup.py, which uses only the standard library, so these don't use Django either."""

import json
import pwd
from collections.abc import Sequence
from pathlib import Path
from typing import override

import pytest

from install import ai_usage_setup as setup

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICGMbpdi/PTzGh1h65psOZrbkbeG79r2ovIOffPZDOT1 netrecon"
SOURCES = "192.0.2.250/32,2001:db8:0:1::7"
SSHD_T = """\
pubkeyauthentication yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
"""
FOUND = "/home/alice/.local/bin/claude\n/opt/agy/bin/agy\n/home/alice/.local/bin/uvx\n"
COMMAND = f"{setup.SCRIPT} --path /home/alice/.local/bin:/opt/agy/bin"
PROBE_OK = json.dumps(
    {
        "tool": "claude",
        "commands": [{"cmd": ["claude", "--version"], "returncode": 0, "stdout": "2.1.300 (Claude Code)\n"}],
        "credentials": {"refreshed": False},
        "error": None,
    }
)


def passwd(name: str, home: str) -> pwd.struct_passwd:
    return pwd.struct_passwd((name, "x", 1000, 1000, name, home, "/bin/bash"))


class FakeSystem(setup.System):
    def __init__(self, root: Path) -> None:
        self.root = root
        self.commands: list[list[str]] = []
        self.users = {"alice": passwd("alice", "/home/alice")}
        self.found = FOUND
        self.sshd_t = SSHD_T
        self.networks = {"netrecon_default": '[{"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"}]'}
        self.probes: dict[str, str] = {"claude": PROBE_OK, "agy": PROBE_OK.replace("claude", "agy")}
        self.said: list[str] = []
        self.is_admin = True
        self.writes: list[Path] = []

    @override
    def run(self, args: Sequence[str], *, timeout: float = 120) -> str:
        args = list(args)
        self.commands.append(args)
        match args:
            case ["docker", "network", "inspect", name, *_]:
                if name not in self.networks:
                    raise setup.SetupError(f"no such network: {name}")
                return self.networks[name]
            case ["sshd", "-T", *_]:
                return self.sshd_t
            case _:
                raise AssertionError(f"unexpected command {args}")

    @override
    def output(self, args: Sequence[str], *, timeout: float = 120) -> str:
        args = list(args)
        self.commands.append(args)
        match args:
            case ["sudo", "-u", _, "-i", "sh", "-c", script]:
                assert script == "command -v claude; command -v agy; command -v uvx"
                return self.found
            case ["sudo", "-u", _, "-H", *_command, tool]:
                return self.probes[tool]
            case _:
                raise AssertionError(f"unexpected command {args}")

    @override
    def is_root(self) -> bool:
        return self.is_admin

    @override
    def user(self, name: str) -> pwd.struct_passwd | None:
        return self.users.get(name)

    @override
    def write_as_user(self, user: pwd.struct_passwd, path: Path, text: str) -> None:
        self.writes.append(path)
        setup.write_private(path, text)

    @override
    def say(self, text: str) -> None:
        self.said.append(text)


@pytest.fixture
def paths(tmp_path: Path) -> setup.Paths:
    source = tmp_path / "src" / "ai_usage.py"
    source.parent.mkdir()
    source.write_text("#!/usr/bin/env python3\nprint('probe')\n")
    return setup.Paths(root=tmp_path / "root", source=source)


@pytest.fixture
def system(tmp_path: Path) -> FakeSystem:
    return FakeSystem(tmp_path / "root")


def keys_file(paths: setup.Paths) -> Path:
    return paths.authorized_keys("/home/alice")


# --- Pure helpers ---------------------------------------------------------------


def test_parse_public_key() -> None:
    assert setup.parse_public_key(f"  {KEY}  ") == KEY
    with pytest.raises(setup.SetupError, match="not an OpenSSH public key"):
        setup.parse_public_key("ssh-dss AAAA")
    with pytest.raises(setup.SetupError, match="bad base64"):
        setup.parse_public_key("ssh-ed25519 AAAAC")


def test_parse_sources() -> None:
    assert setup.parse_sources(SOURCES) == ["192.0.2.250", "2001:db8:0:1::7"]
    assert setup.parse_sources("198.51.100.0/24, ") == ["198.51.100.0/24"]
    assert setup.parse_sources("") == []
    with pytest.raises(setup.SetupError, match="bad address 'nope'"):
        setup.parse_sources("nope")


def test_parse_docker_subnets() -> None:
    text = '[{"Subnet": "172.18.0.0/16"}, {"Subnet": "fd00:db8::/64"}, {"Gateway": "x"}, {"Subnet": "bad"}]'
    assert setup.parse_docker_subnets(text) == ["172.18.0.0/16"]
    assert setup.parse_docker_subnets("null") == []
    with pytest.raises(setup.SetupError, match="bad output"):
        setup.parse_docker_subnets("<no value>")


def test_parse_found() -> None:
    assert setup.parse_found("/usr/bin/agy\nclaude not found\n/x/y/other\n/a/uvx\n") == {"agy": "/usr/bin", "uvx": "/a"}


def test_usable_tools() -> None:
    assert setup.usable_tools({"claude": "/a", "agy": "/b", "uvx": "/a"}) == ["claude", "agy"]
    assert setup.usable_tools({"claude": "/a", "agy": "/b"}) == ["agy"]
    assert setup.usable_tools({}) == []


def test_forced_command() -> None:
    assert setup.forced_command(["/a/bin", "/b", "/a/bin"]) == f"{setup.SCRIPT} --path /a/bin:/b"
    assert setup.forced_command([]) == setup.SCRIPT
    for bad in ('/a"b', "/a b", "/a:b", "relative"):
        with pytest.raises(setup.SetupError, match="unsupported characters"):
            setup.forced_command([bad])


def test_authorized_keys_line_round_trip() -> None:
    line = setup.authorized_keys_line(KEY, COMMAND, ["192.0.2.250", "172.18.0.0/16"])
    assert line == f'restrict,command="{COMMAND}",from="192.0.2.250,172.18.0.0/16" {KEY}'
    assert setup.parse_line(f"ssh-ed25519 AAAA other\n{line}\n") == setup.Line(
        KEY, COMMAND, ["192.0.2.250", "172.18.0.0/16"]
    )
    assert setup.parse_line("ssh-ed25519 AAAA other\n") is None
    assert setup.parse_line(f"# {line}\n") is None


def test_find_tools_runs_one_command_v_per_name(tmp_path: Path) -> None:
    # dash's command -v looks only at its first operand.
    system = FakeSystem(tmp_path)
    assert setup.find_tools(system, "alice") == {
        "claude": "/home/alice/.local/bin",
        "agy": "/opt/agy/bin",
        "uvx": "/home/alice/.local/bin",
    }


def test_replace_line() -> None:
    old = setup.authorized_keys_line(KEY, setup.SCRIPT, ["192.0.2.1"])
    new = setup.authorized_keys_line(KEY, COMMAND, ["192.0.2.250"])
    assert setup.replace_line(f"ssh-ed25519 AAAA mine\n{old}\n", new) == f"ssh-ed25519 AAAA mine\n{new}\n"
    assert setup.replace_line("", new) == f"{new}\n"


def test_sshd_problems() -> None:
    assert setup.sshd_problems(SSHD_T, "alice") == []
    text = "pubkeyauthentication no\nauthorizedkeysfile /etc/keys/%u\nallowusers bob\ndenyusers alice\n"
    assert setup.sshd_problems(text, "alice") == [
        "pubkeyauthentication not yes",
        "authorizedkeysfile lacks .ssh/authorized_keys",
        "alice not in allowusers",
        "alice in denyusers",
    ]


def test_probe_summary() -> None:
    assert setup.probe_summary(PROBE_OK) == (True, "2.1.300 (Claude Code)")
    refreshed = json.loads(PROBE_OK)
    refreshed["credentials"] = {"refreshed": True, "refresh_token_rotated": True, "written_back": True}
    assert setup.probe_summary(json.dumps(refreshed)) == (
        True,
        "2.1.300 (Claude Code); token refreshed, refresh token rotated, written back",
    )
    assert setup.probe_summary('{"error": "busy"}') == (False, "busy")
    assert setup.probe_summary("") == (False, "bad output")
    assert setup.probe_summary("[]") == (False, "bad output")


# --- Setting up -----------------------------------------------------------------


def test_setup(system: FakeSystem, paths: setup.Paths) -> None:
    keys = keys_file(paths)
    keys.parent.mkdir(parents=True)
    keys.write_text("ssh-ed25519 AAAA alice-laptop\n")
    assert setup.main(["--user", "alice", "--key", KEY, "--from", SOURCES], system, paths) == 0
    assert paths.script.read_bytes() == paths.source.read_bytes()
    assert paths.script.stat().st_mode & 0o777 == 0o755
    line = setup.authorized_keys_line(KEY, COMMAND, ["192.0.2.250", "2001:db8:0:1::7"])
    assert keys.read_text() == f"ssh-ed25519 AAAA alice-laptop\n{line}\n"
    assert keys.stat().st_mode & 0o777 == 0o600
    assert system.said == [
        f"{setup.SCRIPT}: installed",
        f"{keys}: updated",
        "tools: claude agy",
    ]
    # Again: nothing changes.
    system.said.clear()
    assert setup.main(["--user", "alice", "--key", KEY, "--from", SOURCES], system, paths) == 0
    assert system.said == [f"{setup.SCRIPT}: unchanged", f"{keys}: unchanged", "tools: claude agy"]
    assert system.writes == [keys]


def test_setup_with_docker_network(system: FakeSystem, paths: setup.Paths) -> None:
    args = ["--user", "alice", "--key", KEY, "--from", "192.0.2.250", "--docker-network", "netrecon_default"]
    assert setup.main(args, system, paths) == 0
    assert 'from="192.0.2.250,172.18.0.0/16"' in keys_file(paths).read_text()


def test_setup_without_uvx_skips_claude(system: FakeSystem, paths: setup.Paths) -> None:
    system.found = "/home/alice/.local/bin/claude\n/opt/agy/bin/agy\n"
    assert setup.main(["--user", "alice", "--key", KEY, "--from", SOURCES], system, paths) == 0
    assert "claude: uvx not found; skipped" in system.said
    assert "tools: agy" in system.said
    assert f'command="{setup.SCRIPT} --path /opt/agy/bin"' in keys_file(paths).read_text()


@pytest.mark.parametrize(
    ("args", "change", "message"),
    [
        (["--from", SOURCES], lambda s: setattr(s, "is_admin", False), "must be run as root"),
        (["--from", SOURCES], lambda s: setattr(s, "users", {}), "user alice: not found"),
        ([], lambda s: None, "no addresses: give --from or --docker-network"),
        (["--docker-network", "nope"], lambda s: None, "no such network: nope"),
        (["--from", SOURCES], lambda s: setattr(s, "found", ""), "no claude or agy"),
    ],
)
def test_setup_errors(
    system: FakeSystem,
    paths: setup.Paths,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    change: object,
    message: str,
) -> None:
    assert callable(change)
    change(system)
    assert setup.main(["--user", "alice", "--key", KEY, *args], system, paths) == 1
    assert message in capsys.readouterr().err
    assert not paths.script.exists()


def test_key_required_unless_checking(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        setup.parse_args(["--user", "alice"])
    assert "--key is required" in capsys.readouterr().err
    assert setup.parse_args(["--user", "alice", "--check"]).check


# --- Checking --------------------------------------------------------------------


def test_check(system: FakeSystem, paths: setup.Paths) -> None:
    assert setup.main(["--user", "alice", "--key", KEY, "--from", SOURCES], system, paths) == 0
    system.said.clear()
    assert setup.main(["--user", "alice", "--key", KEY, "--check"], system, paths) == 0
    assert system.said == [
        f"OK       script: {setup.SCRIPT}",
        "OK       authorized_keys: from 192.0.2.250,2001:db8:0:1::7",
        "OK       sshd: key login allowed",
        "OK       claude: 2.1.300 (Claude Code)",
        "OK       agy: 2.1.300 (Claude Code)",
        "All 5 checks passed",
    ]
    assert ["sudo", "-u", "alice", "-H", *COMMAND.split(), "claude"] in system.commands
    assert ["sshd", "-T", "-C", "user=alice,host=netrecon,addr=192.0.2.250"] in system.commands


def test_check_failures(system: FakeSystem, paths: setup.Paths, capsys: pytest.CaptureFixture[str]) -> None:
    system.sshd_t = "pubkeyauthentication no\nauthorizedkeysfile .ssh/authorized_keys\n"
    system.probes["claude"] = '{"error": "uvx: not found"}'
    other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    assert setup.main(["--user", "alice", "--key", KEY, "--check"], system, paths) == 1
    assert system.said[:3] == [
        f"FAILED   script: {setup.SCRIPT} not found",
        "FAILED   authorized_keys: no netrecon line",
        "FAILED   sshd: pubkeyauthentication not yes",
    ]
    assert "FAILED   claude: uvx: not found" in system.said
    assert "4 of 5 checks failed" in capsys.readouterr().err

    assert setup.main(["--user", "alice", "--key", KEY, "--from", SOURCES], system, paths) == 0
    paths.source.write_text("newer\n")
    system.said.clear()
    assert setup.main(["--user", "alice", "--key", other, "--check"], system, paths) == 1
    assert system.said[:2] == ["FAILED   script: out of date", "FAILED   authorized_keys: different key"]
