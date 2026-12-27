"""Tests for install/aw_setup.py, which uses only the standard library, so these don't use Django either."""

import hashlib
import json
import os
import pwd
import socket
import tomllib
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import override

import pytest

from install import aw_setup

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICGMbpdi/PTzGh1h65psOZrbkbeG79r2ovIOffPZDOT1 netrecon"
SOURCES = "192.0.2.250/32,2001:db8:0:1::7"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
DEB = b"fake awatcher package"
EXTENSION = {
    "extension.js": b"// fake extension\n",
    "metadata.json": b'{"uuid": "focused-window-dbus@flexagoon.com"}\n',
}
SSHD_T = """\
pubkeyauthentication yes
allowtcpforwarding yes
disableforwarding no
permitopen any
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
"""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(autouse=True)
def pins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aw_setup, "AWATCHER_SHA256", sha(DEB))
    monkeypatch.setattr(
        aw_setup,
        "EXTENSION_PINS",
        (aw_setup.ExtensionPin(range(45, 52), "0" * 40, {name: sha(data) for name, data in EXTENSION.items()}),),
    )


def passwd(name: str, home: Path, shell: str = "/bin/bash") -> pwd.struct_passwd:
    return pwd.struct_passwd((name, "x", 1000, 1000, name, str(home), shell))


class FakeSystem(aw_setup.System):
    def __init__(self, tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.commands: list[list[str]] = []
        self.users = {"alice": passwd("alice", tmp_path / "home/alice"), "bob": passwd("bob", tmp_path / "home/bob")}
        self.installed = ""
        self.downloads: dict[str, bytes] = {aw_setup.AWATCHER_URL: DEB} | {
            f"{aw_setup.EXTENSION_REPO}/{'0' * 40}/{name}": data for name, data in EXTENSION.items()
        }
        self.shell_version = "GNOME Shell 46.0\n"
        self.sshd_t = SSHD_T
        self.active: set[str] = {"ssh.socket"}
        self.user_manager = True
        self.http: dict[str, tuple[int, bytes]] = {}
        self.said: list[str] = []
        self.root = True
        self.dconf: dict[str, str] = {}
        self.logged_in = True
        self.display = "2"
        self.session = "Active=yes\nLockedHint=no\n"
        self.extension_state = "ACTIVE"

    @override
    def run(self, args: Sequence[str], *, timeout: float = 600) -> str:
        args = list(args)
        self.commands.append(args)
        match args:
            case ["dpkg-query", *_]:
                if not self.installed:
                    raise aw_setup.SetupError("dpkg-query: no packages found matching awatcher")
                return self.installed
            case ["dpkg", "--print-architecture"]:
                return "amd64\n"
            case ["apt-get", "install", "-y", deb] if deb.endswith(".deb"):
                assert Path(deb).read_bytes() == DEB
                self.installed = aw_setup.AWATCHER_VERSION
                return ""
            case ["useradd", *_, name]:
                self.users[name] = passwd(name, self.tmp_path / f"var/lib/{name}", aw_setup.NOLOGIN)
                return ""
            case ["gnome-shell", "--version"]:
                return self.shell_version
            case ["sshd", "-T", *_]:
                return self.sshd_t
            case [*_, "dconf", "read", key]:
                return self.dconf.get(key, "")
            case [*_, "dconf", "write", key, value]:
                self.dconf[key] = value
                return ""
            case ["loginctl", "show-user", _, "--property=Display"]:
                if not self.logged_in:
                    raise aw_setup.SetupError("User alice is not logged in or lingering.")
                return f"Display={self.display}\n"
            case ["loginctl", "show-session", session, *_]:
                assert session == self.display
                return self.session
            case [*_, "gnome-extensions", "info", aw_setup.EXTENSION_UUID]:
                if not self.extension_state:
                    raise aw_setup.SetupError("gnome-extensions: command not found")
                return f"{aw_setup.EXTENSION_UUID}\n  Name: Focused Window D-Bus\n  State: {self.extension_state}\n"
            case _:
                return ""

    @override
    def succeeds(self, args: Sequence[str]) -> bool:
        args = list(args)
        self.commands.append(args)
        match args:
            case ["sshd", "-V"]:
                return True
            case ["systemctl", "is-active", "--quiet", unit]:
                return unit in self.active
            case ["systemctl", "--user", *_]:
                return self.user_manager
            case _:
                return False

    def commands_with(self, word: str) -> list[list[str]]:
        return [command for command in self.commands if word in command]

    @override
    def is_root(self) -> bool:
        return self.root

    @override
    def chown_root(self, path: Path) -> None:
        pass

    @override
    def owner(self, path: Path) -> int:
        return 0

    @override
    def user(self, name: str) -> pwd.struct_passwd | None:
        return self.users.get(name)

    @override
    def download(self, url: str) -> bytes:
        return self.downloads[url]

    @override
    def http_get(self, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        key = f"{url} {headers.get('Authorization', '')}".strip()
        if key not in self.http:
            raise aw_setup.SetupError("Connection refused")
        return self.http[key]

    @override
    def as_user(self, user: pwd.struct_passwd, fn: Callable[[], str]) -> str:
        return fn()

    @override
    def hostname(self) -> str:
        return "desktop"

    @override
    def now(self) -> datetime:
        return NOW

    @override
    def say(self, text: str) -> None:
        self.said.append(text)


@pytest.fixture
def system(tmp_path: Path) -> FakeSystem:
    return FakeSystem(tmp_path)


@pytest.fixture
def paths(tmp_path: Path) -> aw_setup.Paths:
    return aw_setup.Paths(root=tmp_path / "root")


def run_setup(system: FakeSystem, paths: aw_setup.Paths, *extra: str) -> int:
    argv = ["--user", "alice", "--key", KEY, "--from", SOURCES, *extra]
    return aw_setup.main(argv, system, paths)


# --- Pure helpers ---------------------------------------------------------------


def test_parse_public_key() -> None:
    assert aw_setup.parse_public_key(f"  {KEY}\n") == KEY
    assert aw_setup.parse_public_key(KEY.removesuffix(" netrecon")) == KEY.removesuffix(" netrecon")
    with pytest.raises(aw_setup.SetupError, match="not an OpenSSH public key"):
        aw_setup.parse_public_key("ssh-ed25519")
    with pytest.raises(aw_setup.SetupError, match="not an OpenSSH public key"):
        aw_setup.parse_public_key('ssh-ed25519 AAAA" x')
    with pytest.raises(aw_setup.SetupError, match="bad base64"):
        aw_setup.parse_public_key("ssh-ed25519 AAAAA")


def test_parse_sources() -> None:
    assert aw_setup.parse_sources("192.0.2.250/32, 2001:db8::7,192.0.2.0/28") == [
        "192.0.2.250",
        "2001:db8::7",
        "192.0.2.0/28",
    ]
    with pytest.raises(aw_setup.SetupError, match="bad address 'x'"):
        aw_setup.parse_sources("x")
    with pytest.raises(aw_setup.SetupError, match="no addresses"):
        aw_setup.parse_sources(" , ")


def test_authorized_keys_round_trip() -> None:
    line = aw_setup.authorized_keys_line(KEY, [5602, 5601, 5601], ["192.0.2.250", "2001:db8::7"])
    assert line == (
        'restrict,port-forwarding,permitopen="127.0.0.1:5601",permitopen="127.0.0.1:5602",'
        f'from="192.0.2.250,2001:db8::7" {KEY}'
    )
    assert aw_setup.parse_authorized_keys(f"# comment\n{line}\n") == (KEY, [5601, 5602], ["192.0.2.250", "2001:db8::7"])
    assert aw_setup.parse_authorized_keys("ssh-ed25519 AAAA other\n") == (None, [], [])


def test_read_api_key() -> None:
    assert aw_setup.read_api_key(aw_setup.aw_server_config(5601, "abc")) == "abc"
    assert aw_setup.read_api_key("port = 5600\n") is None
    assert aw_setup.read_api_key('[auth]\napi_key = "  "\n') is None
    assert aw_setup.read_api_key("not toml [") is None


def test_shell_major_and_pins() -> None:
    assert aw_setup.shell_major("GNOME Shell 46.0\n") == 46
    with pytest.raises(aw_setup.SetupError, match="unexpected output"):
        aw_setup.shell_major("bash: gnome-shell")
    with pytest.raises(aw_setup.SetupError, match="GNOME Shell 44: no pinned"):
        aw_setup.extension_pin(44)


def test_real_extension_pins_cover_ubuntu_releases() -> None:
    pins = aw_setup.EXTENSION_PINS
    assert pins
    for major in (46, 48, 49, 50):
        assert major in aw_setup.extension_pin(major).shell_versions


def test_sshd_problems() -> None:
    assert aw_setup.sshd_problems(SSHD_T, "netrecon-aw", 5601) == []
    bad = (
        "pubkeyauthentication no\nallowtcpforwarding remote\ndisableforwarding yes\n"
        "permitopen 127.0.0.1:80\nauthorizedkeysfile /etc/keys/%u\nallowusers simon\ndenyusers netrecon-aw\n"
    )
    assert aw_setup.sshd_problems(bad, "netrecon-aw", 5601) == [
        "pubkeyauthentication not yes",
        "allowtcpforwarding remote",
        "disableforwarding yes",
        "permitopen 127.0.0.1:80",
        "authorizedkeysfile lacks .ssh/authorized_keys",
        "netrecon-aw not in allowusers",
        "netrecon-aw in denyusers",
    ]
    assert aw_setup.sshd_problems(SSHD_T.replace("any", "127.0.0.1:5601"), "netrecon-aw", 5601) == []


def test_parse_args() -> None:
    with pytest.raises(SystemExit):
        aw_setup.parse_args(["--user", "alice", "--port", "80"])
    with pytest.raises(SystemExit):
        aw_setup.parse_args(["--user", "alice", "--ssh-user", "Bad User"])
    args = aw_setup.parse_args(["--user", "alice"])
    assert (args.port, args.ssh_user, args.check) == (5601, "netrecon-aw", False)


# --- Setting up -----------------------------------------------------------------


def test_setup(system: FakeSystem, paths: aw_setup.Paths, tmp_path: Path) -> None:
    assert run_setup(system, paths) == 0
    said = system.said
    assert said[:6] == [
        "sshd: present",
        "user netrecon-aw: created",
        "authorized_keys: updated",
        f"awatcher: {aw_setup.AWATCHER_VERSION} installed",
        "extension: installed (GNOME Shell 46)",
        "alice: extension enabled now",
    ]
    assert said[6] == "alice: awatcher on 127.0.0.1:5601, started"
    api_key = said[7].removeprefix("api key: ")
    assert len(api_key) >= 32

    authorized = paths.ssh_home("netrecon-aw") / ".ssh/authorized_keys"
    assert authorized.read_text() == (
        f"{aw_setup.MANAGED}\n"
        f'restrict,port-forwarding,permitopen="127.0.0.1:5601",from="192.0.2.250,2001:db8:0:1::7" {KEY}\n'
    )
    assert authorized.stat().st_mode & 0o777 == 0o644
    assert ["usermod", "--password", "*", "netrecon-aw"] in system.commands
    for name, data in EXTENSION.items():
        assert (paths.extension_dir / name).read_bytes() == data
    assert system.dconf == {aw_setup.ENABLED_KEY: "['focused-window-dbus@flexagoon.com']"}
    # Not logged in: dconf runs on a private session bus.
    assert system.commands_with("dconf")[0][:3] == ["dbus-run-session", "--", "dconf"]
    assert "--port %i" in paths.unit.read_text()

    home = tmp_path / "home/alice"
    config = aw_setup.aw_config_path(home)
    assert config.read_text() == aw_setup.aw_server_config(5601, api_key)
    link = aw_setup.user_unit_link(home, 5601)
    assert link.name == "netrecon-awatcher@5601.service"
    assert os.readlink(link) == str(paths.unit)
    assert ["systemctl", "--user", "--machine=alice@", "restart", "netrecon-awatcher@5601.service"] in system.commands

    # Again: nothing changes, and the API key stays.
    system.said.clear()
    system.commands.clear()
    assert run_setup(system, paths) == 0
    assert system.said[1:6] == [
        "user netrecon-aw: present",
        "authorized_keys: unchanged",
        f"awatcher: {aw_setup.AWATCHER_VERSION} present",
        "extension: present (GNOME Shell 46)",
        "alice: extension enabled",
    ]
    assert system.said[7] == f"api key: {api_key}"
    assert not any("write" in command for command in system.commands_with("dconf"))


def test_setup_second_user_adds_a_port(system: FakeSystem, paths: aw_setup.Paths) -> None:
    assert run_setup(system, paths) == 0
    system.user_manager = False
    argv = ["--user", "bob", "--port", "5602", "--key", KEY, "--from", SOURCES]
    assert aw_setup.main(argv, system, paths) == 0
    text = (paths.ssh_home("netrecon-aw") / ".ssh/authorized_keys").read_text()
    assert 'permitopen="127.0.0.1:5601",permitopen="127.0.0.1:5602"' in text
    assert "bob: awatcher on 127.0.0.1:5602, starts at next login" in system.said


def test_enable_extension_keeps_the_users_own(system: FakeSystem, paths: aw_setup.Paths) -> None:
    uuid = aw_setup.EXTENSION_UUID
    system.dconf = {
        aw_setup.ENABLED_KEY: "['mine@example.com']",
        aw_setup.DISABLED_KEY: f"['{uuid}', 'old@example.com']",
    }
    bus = paths.session_bus(1000)
    assert aw_setup.extension_state(system, bus) == "disabled"
    assert aw_setup.enable_extension(system, bus) == "enabled now"
    assert system.dconf == {
        aw_setup.ENABLED_KEY: f"['mine@example.com', '{uuid}']",
        aw_setup.DISABLED_KEY: "['old@example.com']",
    }
    assert aw_setup.extension_state(system, bus) == "enabled"
    system.dconf = {aw_setup.ENABLED_KEY: "@as []"}
    assert aw_setup.extension_state(system, bus) == "not enabled"


def test_dconf_command_uses_a_running_session(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    assert aw_setup.dconf_command(bus, "read", "/k") == ["dbus-run-session", "--", "dconf", "read", "/k"]
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(bus))
        assert aw_setup.dconf_command(bus, "read", "/k") == [
            "env",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
            "dconf",
            "read",
            "/k",
        ]


def test_setup_errors(
    system: FakeSystem, paths: aw_setup.Paths, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    system.root = False
    assert run_setup(system, paths) == 1
    assert capsys.readouterr().err == "aw_setup.py: error: must be run as root (sudo)\n"
    system.root = True
    assert aw_setup.main(["--user", "alice"], system, paths) == 1
    assert "--key and --from are required" in capsys.readouterr().err
    assert aw_setup.main(["--user", "carol", "--key", KEY, "--from", SOURCES], system, paths) == 1
    assert "user carol: not found" in capsys.readouterr().err

    system.downloads[aw_setup.AWATCHER_URL] = b"tampered"
    assert run_setup(system, paths) == 1
    assert "sha256 mismatch" in capsys.readouterr().err

    system.downloads[aw_setup.AWATCHER_URL] = DEB
    system.shell_version = "GNOME Shell 44.2\n"
    assert run_setup(system, paths) == 1
    assert "GNOME Shell 44: no pinned" in capsys.readouterr().err

    monkeypatch.setattr(system, "run", lambda args, timeout=600: "arm64\n" if args[0] == "dpkg" else "")
    with pytest.raises(aw_setup.SetupError, match="no pinned release for arm64"):
        aw_setup.ensure_awatcher(system)


def test_awatcher_pin_matches_pins_file() -> None:
    source = Path(aw_setup.__file__)
    pins = tomllib.loads((source.parent / "awatcher-pins.toml").read_text())
    [(name, digest)] = pins["releases"][pins["current"]].items()
    assert aw_setup.AWATCHER_URL == f"https://github.com/{pins['repo']}/releases/download/{pins['current']}/{name}"
    # Read from the source, as the `pins` fixture replaces AWATCHER_SHA256.
    assert f'AWATCHER_SHA256 = "{digest.removeprefix("sha256:")}"' in source.read_text()


def test_deb_version() -> None:
    url = "https://github.com/2e3s/awatcher/releases/download/v1.2.3/"
    assert aw_setup.deb_version(f"{url}awatcher_1.2.3-1_amd64.deb") == "1.2.3-1"
    assert aw_setup.deb_version(f"{url}awatcher_1.2.3%2Bgit-1_amd64.deb") == "1.2.3+git-1"
    with pytest.raises(ValueError, match="no version in the file name"):
        aw_setup.deb_version(f"{url}awatcher.deb")


def test_ensure_sshd_installs(system: FakeSystem, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(system, "succeeds", lambda args: False)
    assert aw_setup.ensure_sshd(system) == "installed"
    assert system.commands[-1] == ["apt-get", "install", "-y", "openssh-server"]


def test_extension_rejects_tampered_download(system: FakeSystem, paths: aw_setup.Paths) -> None:
    system.downloads[f"{aw_setup.EXTENSION_REPO}/{'0' * 40}/extension.js"] = b"evil"
    with pytest.raises(aw_setup.SetupError, match="extension.js: sha256 mismatch"):
        aw_setup.ensure_extension(system, paths)


def test_write_root_file(tmp_path: Path) -> None:
    path = tmp_path / "a/b"
    assert aw_setup.write_root_file(path, "x")
    assert not aw_setup.write_root_file(path, "x")
    path.chmod(0o600)
    assert aw_setup.write_root_file(path, "x")
    assert path.stat().st_mode & 0o777 == 0o644


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to change user")
def test_as_user_runs_as_the_user(tmp_path: Path) -> None:
    nobody = pwd.getpwnam("nobody")
    system = aw_setup.System()
    assert system.as_user(nobody, lambda: str(os.getuid())) == str(nobody.pw_uid)
    with pytest.raises(aw_setup.SetupError, match="as nobody: .*Permission denied"):
        system.as_user(nobody, lambda: str((tmp_path / "x").write_text("no")))


# --- Checking -------------------------------------------------------------------


def serve(system: FakeSystem, api_key: str, events: list[dict[str, object]]) -> None:
    base = "http://127.0.0.1:5601/api/0"
    bearer = f"Bearer {api_key}"
    system.http = {
        f"{base}/info": (200, b"{}"),
        f"{base}/buckets/": (401, b""),
        f"{base}/buckets/ {bearer}": (200, json.dumps({"aw-watcher-window_desktop": {}}).encode()),
        f"{base}/buckets/aw-watcher-window_desktop/events?limit=1 {bearer}": (200, json.dumps(events).encode()),
    }


def titled(title: str) -> list[dict[str, object]]:
    return [{"id": 1, "timestamp": "2026-01-01T11:59:00+00:00", "duration": 30.0, "data": {"app": "x", "title": title}}]


def test_check_passes_after_setup(system: FakeSystem, paths: aw_setup.Paths) -> None:
    assert run_setup(system, paths) == 0
    api_key = system.said[-1].removeprefix("api key: ")
    serve(system, api_key, titled("Example"))
    system.said.clear()
    assert aw_setup.main(["--user", "alice", "--key", KEY, "--check"], system, paths) == 0
    assert system.said == [
        "OK       SSH user: netrecon-aw",
        "OK       authorized_keys: ports 5601; from 192.0.2.250,2001:db8:0:1::7",
        "OK       sshd: forwarding allowed",
        "OK       sshd service: active",
        f"OK       awatcher: {aw_setup.AWATCHER_VERSION}",
        "OK       extension: focused-window-dbus@flexagoon.com (GNOME Shell 46)",
        "OK       aw-server config: port 5601, api_key set",
        "OK       unit: enabled",
        "OK       extension for user: enabled",
        "OK       session: alice: active",
        "OK       extension running: active",
        "OK       server: listening, api key enforced",
        "OK       window watcher: last event 30s ago",
        "All 13 checks passed",
    ]
    assert ["sshd", "-T", "-C", "user=netrecon-aw,host=netrecon,addr=192.0.2.250"] in system.commands


def test_check_failures(system: FakeSystem, paths: aw_setup.Paths, capsys: pytest.CaptureFixture[str]) -> None:
    assert aw_setup.main(["--user", "alice", "--check"], system, paths) == 1
    assert system.said[:2] == [
        "FAILED   SSH user: netrecon-aw not found",
        "FAILED   awatcher: not installed, expected 0.4.0-1",
    ]
    assert "FAILED   server: not listening (Connection refused); alice logged in?" in system.said
    assert "checks failed" in capsys.readouterr().err

    assert run_setup(system, paths) == 0
    api_key = system.said[-1].removeprefix("api key: ")
    serve(system, api_key, titled("  "))
    system.sshd_t = SSHD_T.replace("allowtcpforwarding yes", "allowtcpforwarding no")
    system.active = set()
    system.dconf[aw_setup.DISABLED_KEY] = f"['{aw_setup.EXTENSION_UUID}']"
    system.extension_state = "ERROR"
    (paths.extension_dir / "extension.js").write_text("changed")
    system.said.clear()
    other_key = KEY.replace("ICGM", "ICGN")
    assert aw_setup.main(["--user", "alice", "--key", other_key, "--check"], system, paths) == 1
    failed = [line for line in system.said if line.startswith("FAILED")]
    assert failed == [
        "FAILED   authorized_keys: different key",
        "FAILED   sshd: allowtcpforwarding no",
        "FAILED   sshd service: not active",
        "FAILED   extension: extension.js differs",
        "FAILED   extension for user: disabled",
        "FAILED   extension running: error",
    ]
    assert "PENDING  window watcher: last event 30s ago has no title; no window focused?" in system.said


def test_check_extension_running_unknown(system: FakeSystem, paths: aw_setup.Paths) -> None:
    user = system.users["alice"]
    system.extension_state = ""
    assert aw_setup.check_session(system, paths, user)[-1] == aw_setup.CheckResult(
        "extension running", aw_setup.FAILED, "gnome-extensions: command not found"
    )
    system.extension_state = "OUT_OF_DATE"
    assert aw_setup.check_session(system, paths, user)[-1].detail == "out_of_date"


@pytest.mark.parametrize(
    ("logged_in", "display", "session", "state"),
    [
        (False, "2", "", "not logged in"),
        (True, "", "", "no graphical session"),
        (True, "2", "Active=no\nLockedHint=no\n", "session in background"),
        (True, "2", "Active=yes\nLockedHint=yes\n", "screen locked"),
    ],
)
def test_check_pending_away_from_desktop(
    system: FakeSystem,
    paths: aw_setup.Paths,
    capsys: pytest.CaptureFixture[str],
    *,
    logged_in: bool,
    display: str,
    session: str,
    state: str,
) -> None:
    assert run_setup(system, paths) == 0
    api_key = system.said[-1].removeprefix("api key: ")
    serve(system, api_key, titled(""))
    system.logged_in, system.display, system.session = logged_in, display, session
    system.said.clear()
    assert aw_setup.main(["--user", "alice", "--key", KEY, "--check"], system, paths) == 1
    assert [line for line in system.said if not line.startswith("OK")] == [
        f"PENDING  session: alice: {state}; check again while they're using it",
    ]
    assert system.said[-1] == "OK       server: listening, api key enforced"
    assert "1 of 11 checks pending" in capsys.readouterr().err


def test_check_server_problems(system: FakeSystem, paths: aw_setup.Paths, monkeypatch: pytest.MonkeyPatch) -> None:
    assert run_setup(system, paths) == 0
    api_key = system.said[-1].removeprefix("api key: ")
    base = "http://127.0.0.1:5601/api/0"
    user = system.users["alice"]

    serve(system, api_key, [])
    system.http[f"{base}/buckets/"] = (200, b"{}")
    assert aw_setup.check_watcher(system, paths, user, 5601)[-1].detail == "api key not enforced (HTTP 200, 200)"

    serve(system, api_key, [])
    assert aw_setup.check_watcher(system, paths, user, 5601)[-1].detail == "no events"

    serve(system, api_key, titled("Example"))
    with monkeypatch.context() as patch:
        patch.setattr(system, "now", lambda: NOW + timedelta(hours=1))
        assert aw_setup.check_watcher(system, paths, user, 5601)[-1].detail == "last event 3630s ago"

    serve(system, api_key, [])
    system.http[f"{base}/buckets/ Bearer {api_key}"] = (200, b"{}")
    assert aw_setup.check_watcher(system, paths, user, 5601)[-1].detail == "no aw-watcher-window_desktop bucket"

    system.http[f"{base}/info"] = (500, b"")
    assert aw_setup.check_watcher(system, paths, user, 5601)[-1].detail == "/api/0/info: HTTP 500"

    results = aw_setup.check_watcher(system, paths, user, 5602)
    assert results[0].detail == "no api_key or port 5602"
    assert results[1].detail == "not enabled"


def test_check_bad_authorized_keys_and_gnome_shell(system: FakeSystem, paths: aw_setup.Paths) -> None:
    assert aw_setup.authorized_keys_problems("", 1000, 5601, None) == [
        "no netrecon line",
        "port 5601 not permitted",
        "not owned by root",
    ]
    system.shell_version = "GNOME Shell 3.38\n"
    result = aw_setup.check_extension(system, paths)
    assert (result.name, result.status) == ("extension", aw_setup.FAILED)


def test_requests_to_a_closed_port() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/"
        with pytest.raises(aw_setup.SetupError, match="refused"):
            aw_setup.System().download(url)
        with pytest.raises(aw_setup.SetupError, match="refused"):
            aw_setup.System().http_get(url, {})
