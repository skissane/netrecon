"""Tests for install/ai_usage_setup.py, which uses only the standard library, so these don't use Django either."""

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import override

import pytest

from install import ai_usage_setup as setup

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICGMbpdi/PTzGh1h65psOZrbkbeG79r2ovIOffPZDOT1 netrecon"
OTHER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
SOURCES = "192.0.2.250/32,2001:db8:0:1::7"
PROBE_OK = json.dumps(
    {
        "tool": "claude",
        "commands": [{"cmd": ["claude", "--version"], "returncode": 0, "stdout": "2.1.300 (Claude Code)\n"}],
        "credentials": {"refreshed": False},
        "error": None,
    }
)


class FakeSystem(setup.System):
    def __init__(self, home: Path) -> None:
        self.commands: list[list[str]] = []
        self.tools = {
            "claude": f"{home}/.local/bin/claude",
            "agy": "/opt/agy/bin/agy",
            "uvx": f"{home}/.local/bin/uvx",
        }
        self.networks = {"netrecon_default": '[{"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"}]'}
        self.probes: dict[str, str] = {"claude": PROBE_OK, "agy": PROBE_OK.replace("claude", "agy")}
        self.said: list[str] = []
        self.root = False

    @override
    def run(self, args: Sequence[str], *, timeout: float = 120) -> str:
        args = list(args)
        self.commands.append(args)
        match args:
            case ["docker", "network", "inspect", name, *_]:
                if name not in self.networks:
                    raise setup.SetupError(f"no such network: {name}")
                return self.networks[name]
            case _:
                raise AssertionError(f"unexpected command {args}")

    @override
    def output(self, args: Sequence[str], *, timeout: float = 120) -> str:
        args = list(args)
        self.commands.append(args)
        return self.probes[args[-1]]

    @override
    def is_root(self) -> bool:
        return self.root

    @override
    def which(self, name: str) -> str | None:
        return self.tools.get(name)

    @override
    def say(self, text: str) -> None:
        self.said.append(text)


@pytest.fixture
def paths(tmp_path: Path) -> setup.Paths:
    source = tmp_path / "src" / "ai_usage.py"
    source.parent.mkdir()
    source.write_text("#!/usr/bin/env python3\nprint('probe')\n")
    return setup.Paths(home=tmp_path / "home", source=source)


@pytest.fixture
def system(paths: setup.Paths) -> FakeSystem:
    return FakeSystem(paths.home)


def command(paths: setup.Paths, *dirs: str) -> str:
    return f"{paths.script} --path {':'.join(dirs)}"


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


def test_find_tools(paths: setup.Paths, system: FakeSystem) -> None:
    assert setup.find_tools(system) == {
        "claude": f"{paths.home}/.local/bin",
        "agy": "/opt/agy/bin",
        "uvx": f"{paths.home}/.local/bin",
    }


def test_usable_tools() -> None:
    assert setup.usable_tools({"claude": "/a", "agy": "/b", "uvx": "/a"}) == ["claude", "agy"]
    assert setup.usable_tools({"claude": "/a", "agy": "/b"}) == ["agy"]
    assert setup.usable_tools({}) == []


def test_forced_command() -> None:
    script = Path("/home/alice/.local/bin/netrecon-ai-usage")
    assert setup.forced_command(script, ["/a/bin", "/b", "/a/bin"]) == f"{script} --path /a/bin:/b"
    assert setup.forced_command(script, []) == str(script)
    for bad in ('/a"b', "/a b", "/a:b", "relative"):
        with pytest.raises(setup.SetupError, match="unsupported characters"):
            setup.forced_command(script, [bad])
    with pytest.raises(setup.SetupError, match="unsupported characters"):
        setup.forced_command(Path("/home/a b/netrecon-ai-usage"), [])


def test_authorized_keys_line_round_trip() -> None:
    cmd = "/home/alice/.local/bin/netrecon-ai-usage --path /opt/agy/bin"
    line = setup.authorized_keys_line(KEY, cmd, ["192.0.2.250", "172.18.0.0/16"])
    assert line == f'restrict,command="{cmd}",from="192.0.2.250,172.18.0.0/16" {KEY}'
    assert setup.parse_line(f"ssh-ed25519 AAAA other\n{line}\n") == setup.Line(
        KEY, cmd, ["192.0.2.250", "172.18.0.0/16"]
    )
    assert setup.parse_line("ssh-ed25519 AAAA other\n") is None
    assert setup.parse_line(f"# {line}\n") is None
    # An earlier install's line, wherever its script was.
    old = setup.authorized_keys_line(KEY, "/usr/local/bin/netrecon-ai-usage", ["192.0.2.1"])
    assert setup.parse_line(old) is not None
    assert setup.parse_line(setup.authorized_keys_line(KEY, "/x/netrecon-ai-usage-other", ["192.0.2.1"])) is None


def test_replace_line() -> None:
    old = setup.authorized_keys_line(KEY, "/usr/local/bin/netrecon-ai-usage", ["192.0.2.1"])
    new = setup.authorized_keys_line(KEY, "/home/alice/.local/bin/netrecon-ai-usage", ["192.0.2.250"])
    assert setup.replace_line(f"ssh-ed25519 AAAA mine\n{old}\n", new) == f"ssh-ed25519 AAAA mine\n{new}\n"
    assert setup.replace_line("", new) == f"{new}\n"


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
    keys = paths.authorized_keys
    keys.parent.mkdir(parents=True)
    keys.write_text("ssh-ed25519 AAAA alice-laptop\n")
    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    assert paths.script == paths.home / ".local/bin/netrecon-ai-usage"
    assert paths.script.read_bytes() == paths.source.read_bytes()
    assert paths.script.stat().st_mode & 0o777 == 0o755
    line = setup.authorized_keys_line(
        KEY, command(paths, f"{paths.home}/.local/bin", "/opt/agy/bin"), ["192.0.2.250", "2001:db8:0:1::7"]
    )
    assert keys.read_text() == f"ssh-ed25519 AAAA alice-laptop\n{line}\n"
    assert keys.stat().st_mode & 0o777 == 0o600
    assert system.said == [f"{paths.script}: installed", f"{keys}: updated", "tools: claude agy"]
    # Again: nothing changes.
    system.said.clear()
    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    assert system.said == [f"{paths.script}: unchanged", f"{keys}: unchanged", "tools: claude agy"]


def test_setup_creates_ssh_dir_private(system: FakeSystem, paths: setup.Paths) -> None:
    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    assert paths.authorized_keys.parent.stat().st_mode & 0o777 == 0o700


def test_setup_with_docker_network(system: FakeSystem, paths: setup.Paths) -> None:
    args = ["--key", KEY, "--from", "192.0.2.250", "--docker-network", "netrecon_default"]
    assert setup.main(args, system, paths) == 0
    assert 'from="192.0.2.250,172.18.0.0/16"' in paths.authorized_keys.read_text()


def test_setup_without_uvx_skips_claude(system: FakeSystem, paths: setup.Paths) -> None:
    del system.tools["uvx"]
    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    assert "claude: uvx not found; skipped" in system.said
    assert "tools: agy" in system.said
    assert f'command="{command(paths, "/opt/agy/bin")}"' in paths.authorized_keys.read_text()


def _as_root(system: FakeSystem) -> None:
    system.root = True


def _no_tools(system: FakeSystem) -> None:
    system.tools = {}


@pytest.mark.parametrize(
    ("args", "change", "message"),
    [
        (["--from", SOURCES], _as_root, "run as the user signed in to the tools, not root"),
        ([], None, "no addresses: give --from or --docker-network"),
        (["--docker-network", "nope"], None, "no such network: nope"),
        (["--from", SOURCES], _no_tools, "no claude, codex or agy on PATH"),
    ],
)
def test_setup_errors(
    system: FakeSystem,
    paths: setup.Paths,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    change: Callable[[FakeSystem], None] | None,
    message: str,
) -> None:
    if change is not None:
        change(system)
    assert setup.main(["--key", KEY, *args], system, paths) == 1
    assert message in capsys.readouterr().err
    assert not paths.script.exists()


def test_key_required_unless_checking(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        setup.parse_args([])
    assert "--key is required" in capsys.readouterr().err
    assert setup.parse_args(["--check"]).check


# --- Checking --------------------------------------------------------------------


def test_check(system: FakeSystem, paths: setup.Paths) -> None:
    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    system.said.clear()
    assert setup.main(["--key", KEY, "--check"], system, paths) == 0
    assert system.said == [
        f"OK       script: {paths.script}",
        "OK       authorized_keys: from 192.0.2.250,2001:db8:0:1::7",
        "OK       claude: 2.1.300 (Claude Code)",
        "OK       agy: 2.1.300 (Claude Code)",
        "All 4 checks passed",
    ]
    cmd = command(paths, f"{paths.home}/.local/bin", "/opt/agy/bin").split()
    assert [*cmd, "claude"] in system.commands


def test_check_failures(system: FakeSystem, paths: setup.Paths, capsys: pytest.CaptureFixture[str]) -> None:
    system.probes["claude"] = '{"error": "uvx: not found"}'
    assert setup.main(["--key", KEY, "--check"], system, paths) == 1
    assert system.said == [
        f"FAILED   script: {paths.script} not found",
        "FAILED   authorized_keys: no netrecon line",
        "FAILED   claude: uvx: not found",
        "OK       agy: 2.1.300 (Claude Code)",
    ]
    assert "3 of 4 checks failed" in capsys.readouterr().err

    assert setup.main(["--key", KEY, "--from", SOURCES], system, paths) == 0
    paths.source.write_text("newer\n")
    system.said.clear()
    assert setup.main(["--key", OTHER_KEY, "--check"], system, paths) == 1
    assert system.said[:2] == ["FAILED   script: out of date", "FAILED   authorized_keys: different key"]
