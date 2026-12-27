#!/usr/bin/env python3
"""Set a Linux desktop up for netrecon's ActivityWatch source (``sources/activitywatch.py``).

Run it on the desktop as ``sudo python3 aw_setup.py --user USER --key KEY --from ADDRS``,
with the key and addresses from netrecon's Settings page; run it again for each
OS user, with a port of its own. It:

- creates a forward-only SSH user whose ``authorized_keys`` allows netrecon's
  key, from the collector's addresses, to open 127.0.0.1:<port> and nothing
  else (``restrict,port-forwarding,permitopen,from``); sshd_config is untouched;
- installs a pinned awatcher release (aw-server-rust and the window and AFK
  watchers in one binary; the stock watchers don't work on GNOME Wayland),
  checked against its sha256;
- installs the "Focused Window D-Bus" GNOME Shell extension system-wide,
  pinned by commit and sha256, and adds it to the user's own enabled
  extensions (GNOME Shell loads it at the next login); nothing is locked;
  netrecon's Health page notices if window titles stop coming through;
- writes aw-server-rust's config for the user (port and a random
  ``[auth] api_key``, which awatcher reads too), enables a systemd user unit
  that runs awatcher on that port, and prints the API key for netrecon.

It's idempotent, and ``--check`` checks all of that instead.
GNOME turns user extensions off on the lock screen, so ``--check`` reports the
window watcher as pending unless the user is at the desktop and it's unlocked.
It uses only the standard library and must keep working on Python 3.12.
"""

import argparse
import base64
import binascii
import dataclasses
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shlex
import socket
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Sequence
from datetime import UTC, datetime
from pathlib import Path

MANAGED = "# Managed by netrecon aw_setup.py."
SSH_USER = "netrecon-aw"
DEFAULT_PORT = 5601
NOLOGIN = "/usr/sbin/nologin"

# `repoutils github-releases bump` rewrites the URL and digest (see awatcher-pins.toml): keep each one string literal.
AWATCHER_URL = "https://github.com/2e3s/awatcher/releases/download/v0.4.0/awatcher_0.4.0-1_amd64.deb"
AWATCHER_SHA256 = "6c746f19cb10da55d6da0511acecbea8c5dd53cfc860ae54e9246957ec7d7fe8"
AWATCHER_BINARY = "/usr/bin/awatcher"

EXTENSION_UUID = "focused-window-dbus@flexagoon.com"
EXTENSION_REPO = "https://raw.githubusercontent.com/flexagoon/focused-window-dbus"


@dataclasses.dataclass(frozen=True)
class ExtensionPin:
    shell_versions: range
    commit: str
    files: dict[str, str]


EXTENSION_PINS = (
    ExtensionPin(
        range(45, 49),
        "d2080edb7be8fbecf7fb581decab43c5b5d4e936",
        {
            "extension.js": "20e302139c3e6356f647e15a47048917f02cd946adb4235b68dc8e494af8a28b",
            "metadata.json": "70b79d01a966098b91e76f218f2919191a1c55d932e717a3e3b81b8088e25b3f",
        },
    ),
    ExtensionPin(
        range(49, 52),
        "c70038ebd2a669ae36d578abcb8b332224a88dcf",
        {
            "extension.js": "de7ab71d0c22a3c43b8acefda75cab44b55b6db5585fc858ce04025149a02ee7",
            "metadata.json": "1552abe743a17d164571370b20d820406cfeb044e2833b3e1d0ca2f8d3071101",
        },
    ),
)

UNIT_NAME = "netrecon-awatcher@.service"
UNIT = f"""{MANAGED}
[Unit]
Description=awatcher (ActivityWatch) on 127.0.0.1:%i
After=graphical-session.target
PartOf=graphical-session.target

[Service]
# Give GNOME Shell time to load the Focused Window D-Bus extension.
ExecStartPre=/bin/sleep 5
ExecStart={AWATCHER_BINARY} --no-tray --port %i
Restart=always
RestartSec=5

[Install]
WantedBy=graphical-session.target
"""

ENABLED_KEY = "/org/gnome/shell/enabled-extensions"
DISABLED_KEY = "/org/gnome/shell/disabled-extensions"

MAX_DOWNLOAD = 64 * 1024 * 1024
KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) ([A-Za-z0-9+/]+={0,2})(?: (\S+))?$")


class SetupError(Exception):
    pass


def deb_version(url: str) -> str:
    """The package version in the name of the amd64 .deb that url downloads."""
    name = urllib.parse.unquote(url.rpartition("/")[2])
    match = re.fullmatch(r"[^_]+_([^_]+)_amd64\.deb", name)
    if match is None:
        raise ValueError(f"{url}: no version in the file name")
    return match[1]


AWATCHER_VERSION = deb_version(AWATCHER_URL)


@dataclasses.dataclass(frozen=True)
class Paths:
    """Where things go on the desktop; tests point them somewhere else."""

    root: Path = Path("/")

    def at(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def ssh_home(self, ssh_user: str) -> Path:
        return self.at(f"/var/lib/{ssh_user}")

    @property
    def unit(self) -> Path:
        return self.at(f"/etc/systemd/user/{UNIT_NAME}")

    def session_bus(self, uid: int) -> Path:
        return self.at(f"/run/user/{uid}/bus")

    @property
    def extension_dir(self) -> Path:
        return self.at(f"/usr/share/gnome-shell/extensions/{EXTENSION_UUID}")


# --- Pure helpers ---------------------------------------------------------------


def parse_public_key(text: str) -> str:
    """``type base64 [comment]``, normalised to single spaces."""
    match = KEY_RE.match(" ".join(text.split()))
    if match is None:
        raise SetupError("--key: not an OpenSSH public key")
    try:
        base64.b64decode(match.group(2), validate=True)
    except binascii.Error:
        raise SetupError("--key: bad base64") from None
    return " ".join(part for part in match.groups() if part)


def parse_sources(text: str) -> list[str]:
    """``--from``: comma-separated addresses or CIDR networks."""
    result = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise SetupError(f"--from: bad address {item!r}") from None
        result.append(str(network.network_address) if network.num_addresses == 1 else str(network))
    if not result:
        raise SetupError("--from: no addresses")
    return result


def authorized_keys_line(key: str, ports: Sequence[int], sources: Sequence[str]) -> str:
    options = ["restrict", "port-forwarding"]
    options += [f'permitopen="127.0.0.1:{port}"' for port in sorted(set(ports))]
    options.append(f'from="{",".join(sources)}"')
    return f"{','.join(options)} {key}"


def parse_authorized_keys(text: str) -> tuple[str | None, list[int], list[str]]:
    """The key, permitted ports and ``from`` sources of the line this script wrote, if any."""
    for line in text.splitlines():
        if not line.startswith("restrict,"):
            continue
        options, _, key = line.partition(" ")
        ports = [int(port) for port in re.findall(r'permitopen="127\.0\.0\.1:(\d+)"', options)]
        sources = re.search(r'from="([^"]*)"', options)
        return key, ports, sources.group(1).split(",") if sources else []
    return None, [], []


def aw_server_config(port: int, api_key: str) -> str:
    return f'{MANAGED}\naddress = "127.0.0.1"\nport = {port}\n\n[auth]\napi_key = "{api_key}"\n'


def read_api_key(text: str) -> str | None:
    try:
        config = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    auth = config.get("auth")
    key = auth.get("api_key") if isinstance(auth, dict) else None
    return key if isinstance(key, str) and key.strip() else None


def shell_major(text: str) -> int:
    """``GNOME Shell 46.0`` -> 46."""
    match = re.search(r"GNOME Shell (\d+)", text)
    if match is None:
        raise SetupError(f"gnome-shell --version: unexpected output {text.strip()!r}")
    return int(match.group(1))


def extension_pin(major: int) -> ExtensionPin:
    for pin in EXTENSION_PINS:
        if major in pin.shell_versions:
            return pin
    raise SetupError(f"GNOME Shell {major}: no pinned Focused Window D-Bus release")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sshd_problems(text: str, ssh_user: str, port: int) -> list[str]:
    """What in ``sshd -T`` output would stop the forward."""
    values: dict[str, list[str]] = {}
    for line in text.splitlines():
        name, _, value = line.strip().partition(" ")
        values.setdefault(name.lower(), []).append(value)

    def first(name: str) -> str:
        return values.get(name, [""])[0]

    problems = []
    if first("pubkeyauthentication") != "yes":
        problems.append("pubkeyauthentication not yes")
    if first("allowtcpforwarding") not in ("yes", "local", "all"):
        problems.append(f"allowtcpforwarding {first('allowtcpforwarding') or 'unset'}")
    if first("disableforwarding") == "yes":
        problems.append("disableforwarding yes")
    permitopen = " ".join(values.get("permitopen", ["any"])).split()
    if "any" not in permitopen and f"127.0.0.1:{port}" not in permitopen:
        problems.append(f"permitopen {' '.join(permitopen)}")
    if not any(".ssh/authorized_keys" in value for value in values.get("authorizedkeysfile", [])):
        problems.append("authorizedkeysfile lacks .ssh/authorized_keys")
    allow = " ".join(values.get("allowusers", [])).split()
    if allow and ssh_user not in allow:
        problems.append(f"{ssh_user} not in allowusers")
    if ssh_user in " ".join(values.get("denyusers", [])).split():
        problems.append(f"{ssh_user} in denyusers")
    return problems


# --- The system -------------------------------------------------------------------


class System:
    """Everything aw_setup.py reads from or does to the desktop, so tests can replace it."""

    def run(self, args: Sequence[str], *, timeout: float = 600) -> str:
        try:
            result = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            raise SetupError(f"{args[0]}: command not found") from None
        except subprocess.TimeoutExpired:
            raise SetupError(f"`{shlex.join(args)}` took too long") from None
        if result.returncode != 0:
            detail = (result.stderr or "").strip() or f"exit status {result.returncode}"
            raise SetupError(f"`{shlex.join(args)}` failed: {detail}")
        return result.stdout or ""

    def succeeds(self, args: Sequence[str]) -> bool:
        try:
            return subprocess.run(list(args), capture_output=True, timeout=60).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def chown_root(self, path: Path) -> None:
        os.chown(path, 0, 0)

    def owner(self, path: Path) -> int:
        return path.stat().st_uid

    def user(self, name: str) -> pwd.struct_passwd | None:
        try:
            return pwd.getpwnam(name)
        except KeyError:
            return None

    def download(self, url: str) -> bytes:
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                data: bytes = response.read(MAX_DOWNLOAD + 1)
        except OSError as error:
            raise SetupError(f"{url}: {error}") from None
        if len(data) > MAX_DOWNLOAD:
            raise SetupError(f"{url}: too large")
        return data

    def http_get(self, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, response.read(MAX_DOWNLOAD)
        except urllib.error.HTTPError as error:
            return error.code, b""
        except OSError as error:
            raise SetupError(str(getattr(error, "reason", error))) from None

    def as_user(self, user: pwd.struct_passwd, fn: Callable[[], str]) -> str:
        """Run ``fn`` in a child process with the user's uid, gid and groups, so files
        in their home are written as them and their symlinks can't redirect a root write."""
        read_end, write_end = os.pipe()
        pid = os.fork()
        if pid == 0:  # pragma: no cover - exercised on a real desktop only
            os.close(read_end)
            code = 0
            try:
                os.setgroups(os.getgrouplist(user.pw_name, user.pw_gid))
                os.setgid(user.pw_gid)
                os.setuid(user.pw_uid)
                os.environ["HOME"] = user.pw_dir
                os.umask(0o077)
                message = "ok\n" + fn()
            except BaseException as error:
                message = f"error\n{error}"
                code = 1
            os.write(write_end, message.encode())
            os._exit(code)
        os.close(write_end)
        with os.fdopen(read_end, "rb") as pipe:
            output = pipe.read().decode()
        os.waitpid(pid, 0)
        status, _, detail = output.partition("\n")
        if status != "ok":
            raise SetupError(f"as {user.pw_name}: {detail or 'failed'}")
        return detail

    def hostname(self) -> str:
        return socket.gethostname()

    def now(self) -> datetime:
        return datetime.now(UTC)

    def say(self, text: str) -> None:
        print(text, flush=True)


def write_root_file(path: Path, text: str, mode: int = 0o644) -> bool:
    """Write ``path`` atomically if its content differs; True if it changed."""
    data = text.encode()
    try:
        if path.read_bytes() == data and (path.stat().st_mode & 0o777) == mode:
            return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.close(fd)
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise
    return True


# --- Setting up -----------------------------------------------------------------


def ensure_sshd(system: System) -> str:
    if system.succeeds(["sshd", "-V"]) or system.succeeds(["test", "-x", "/usr/sbin/sshd"]):
        return "present"
    system.run(["apt-get", "install", "-y", "openssh-server"])
    return "installed"


def ensure_ssh_user(system: System, paths: Paths, ssh_user: str) -> str:
    home = paths.ssh_home(ssh_user)
    status = "present"
    if system.user(ssh_user) is None:
        system.run(
            [
                "useradd",
                "--system",
                "--home-dir",
                str(home),
                "--no-create-home",
                "--shell",
                NOLOGIN,
                "--comment",
                "netrecon ActivityWatch forwarding",
                ssh_user,
            ]
        )
        status = "created"
    # "*", not "!": sshd refuses accounts it thinks are locked even for key logins without PAM.
    system.run(["usermod", "--password", "*", ssh_user])
    # Root-owned, so the forward-only user can't change its own authorized_keys.
    for directory in (home, home / ".ssh"):
        directory.mkdir(parents=True, exist_ok=True)
        system.chown_root(directory)
        directory.chmod(0o755)
    return status


def ensure_authorized_keys(paths: Paths, ssh_user: str, key: str, port: int, sources: Sequence[str]) -> str:
    path = paths.ssh_home(ssh_user) / ".ssh" / "authorized_keys"
    try:
        existing = path.read_text()
    except FileNotFoundError:
        existing = ""
    _key, ports, _sources = parse_authorized_keys(existing)
    line = authorized_keys_line(key, [*ports, port], sources)
    changed = write_root_file(path, f"{MANAGED}\n{line}\n")
    return "updated" if changed else "unchanged"


def ensure_awatcher(system: System) -> str:
    try:
        version = system.run(["dpkg-query", "--show", "--showformat=${Version}", "awatcher"]).strip()
    except SetupError:
        version = ""
    if version == AWATCHER_VERSION:
        return f"{AWATCHER_VERSION} present"
    architecture = system.run(["dpkg", "--print-architecture"]).strip()
    if architecture != "amd64":
        raise SetupError(f"awatcher: no pinned release for {architecture}")
    data = system.download(AWATCHER_URL)
    if sha256(data) != AWATCHER_SHA256:
        raise SetupError(f"{AWATCHER_URL}: sha256 mismatch")
    with tempfile.TemporaryDirectory() as directory:
        deb = Path(directory, Path(AWATCHER_URL).name)
        deb.write_bytes(data)
        deb.chmod(0o644)
        Path(directory).chmod(0o755)
        system.run(["apt-get", "install", "-y", str(deb)])
    return f"{AWATCHER_VERSION} installed"


def ensure_extension(system: System, paths: Paths) -> str:
    major = shell_major(system.run(["gnome-shell", "--version"]))
    pin = extension_pin(major)
    changed = False
    for name, digest in pin.files.items():
        target = paths.extension_dir / name
        try:
            if sha256(target.read_bytes()) == digest:
                continue
        except FileNotFoundError:
            pass
        url = f"{EXTENSION_REPO}/{pin.commit}/{name}"
        data = system.download(url)
        if sha256(data) != digest:
            raise SetupError(f"{url}: sha256 mismatch")
        write_root_file(target, data.decode())
        changed = True
    return f"{'installed' if changed else 'present'} (GNOME Shell {major})"


def parse_string_list(text: str) -> list[str]:
    """``dconf read`` output for an ``as`` key: ``['a', 'b']``, ``@as []`` or nothing."""
    return re.findall(r"'([^'\\]*)'", text)


def format_string_list(items: Sequence[str]) -> str:
    return "[" + ", ".join(f"'{item}'" for item in items) + "]"


def dconf_command(bus: Path, *args: str) -> list[str]:
    """``dconf`` on the user's session bus if they're logged in (so a running session sees the change
    and won't later write over it), else on a private one."""
    if bus.is_socket():
        return ["env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}", "dconf", *args]
    return ["dbus-run-session", "--", "dconf", *args]


def enable_extension(system: System, bus: Path) -> str:
    """As the user: add the extension to their enabled list and take it off their disabled list."""
    enabled = parse_string_list(system.run(dconf_command(bus, "read", ENABLED_KEY)))
    disabled = parse_string_list(system.run(dconf_command(bus, "read", DISABLED_KEY)))
    if EXTENSION_UUID in enabled and EXTENSION_UUID not in disabled:
        return "enabled"
    if EXTENSION_UUID not in enabled:
        system.run(dconf_command(bus, "write", ENABLED_KEY, format_string_list([*enabled, EXTENSION_UUID])))
    if EXTENSION_UUID in disabled:
        remaining = [item for item in disabled if item != EXTENSION_UUID]
        system.run(dconf_command(bus, "write", DISABLED_KEY, format_string_list(remaining)))
    return "enabled now"


def extension_state(system: System, bus: Path) -> str:
    """As the user: whether the extension is in their enabled list and not their disabled list."""
    enabled = parse_string_list(system.run(dconf_command(bus, "read", ENABLED_KEY)))
    disabled = parse_string_list(system.run(dconf_command(bus, "read", DISABLED_KEY)))
    if EXTENSION_UUID in disabled:
        return "disabled"
    return "enabled" if EXTENSION_UUID in enabled else "not enabled"


def user_unit_link(home: Path, port: int) -> Path:
    return home / ".config/systemd/user/graphical-session.target.wants" / UNIT_NAME.replace("@", f"@{port}")


def aw_config_path(home: Path) -> Path:
    return home / ".config/activitywatch/aw-server-rust/config.toml"


def setup_user_files(home: Path, port: int, unit: Path) -> str:
    """As the user: aw-server-rust's config (keeping any API key it has) and the unit's
    enabling link. Returns the API key."""
    config = aw_config_path(home)
    try:
        api_key = read_api_key(config.read_text())
    except FileNotFoundError:
        api_key = None
    api_key = api_key or secrets.token_urlsafe(32)
    config.parent.mkdir(parents=True, exist_ok=True)
    text = aw_server_config(port, api_key)
    try:
        current = config.read_text()
    except FileNotFoundError:
        current = None
    if current != text:
        fd, temp = tempfile.mkstemp(dir=config.parent, prefix=".config.toml.")
        os.write(fd, text.encode())
        os.close(fd)
        os.replace(temp, config)
    link = user_unit_link(home, port)
    link.parent.mkdir(parents=True, exist_ok=True)
    if not link.is_symlink() or os.readlink(link) != str(unit):
        link.unlink(missing_ok=True)
        link.symlink_to(unit)
    return api_key


def start_unit(system: System, user: str, port: int) -> str:
    unit = UNIT_NAME.replace("@", f"@{port}")
    manager = ["systemctl", "--user", f"--machine={user}@"]
    if not system.succeeds([*manager, "daemon-reload"]):
        return "starts at next login"
    if system.succeeds([*manager, "restart", unit]):
        return "started"
    return f"start failed; see journalctl --user -u {unit}"


def setup(args: argparse.Namespace, system: System, paths: Paths) -> None:
    if not system.is_root():
        raise SetupError("must be run as root (sudo)")
    if args.key is None or args.sources is None:
        raise SetupError("--key and --from are required")
    key = parse_public_key(args.key)
    sources = parse_sources(args.sources)
    user = system.user(args.user)
    if user is None:
        raise SetupError(f"user {args.user}: not found")
    say = system.say
    say(f"sshd: {ensure_sshd(system)}")
    say(f"user {args.ssh_user}: {ensure_ssh_user(system, paths, args.ssh_user)}")
    say(f"authorized_keys: {ensure_authorized_keys(paths, args.ssh_user, key, args.port, sources)}")
    say(f"awatcher: {ensure_awatcher(system)}")
    say(f"extension: {ensure_extension(system, paths)}")
    bus = paths.session_bus(user.pw_uid)
    say(f"{args.user}: extension {system.as_user(user, lambda: enable_extension(system, bus))}")
    write_root_file(paths.unit, UNIT)
    unit = paths.unit
    api_key = system.as_user(user, lambda: setup_user_files(Path(user.pw_dir), args.port, unit))
    say(f"{args.user}: awatcher on 127.0.0.1:{args.port}, {start_unit(system, args.user, args.port)}")
    say(f"api key: {api_key}")


# --- Checking -------------------------------------------------------------------


OK, PENDING, FAILED = "ok", "pending", "failed"
# How old the window watcher's last event can be while the user is at the desktop: awatcher sends one
# every second, which aw-server merges into the current event.
MAX_EVENT_AGE = 60
WINDOW_WATCHER = "window watcher"


@dataclasses.dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str


def authorized_keys_problems(text: str, owner: int, port: int, key: str | None) -> list[str]:
    found_key, ports, _sources = parse_authorized_keys(text)
    problems = []
    if found_key is None:
        problems.append("no netrecon line")
    if key is not None and found_key != key:
        problems.append("different key")
    if port not in ports:
        problems.append(f"port {port} not permitted")
    if owner != 0:
        problems.append("not owned by root")
    return problems


def check_ssh_user(system: System, paths: Paths, ssh_user: str, port: int, key: str | None) -> list[CheckResult]:
    results = []
    entry = system.user(ssh_user)
    if entry is None:
        return [CheckResult("SSH user", FAILED, f"{ssh_user} not found")]
    if entry.pw_shell != NOLOGIN:
        results.append(CheckResult("SSH user", FAILED, f"{ssh_user}: shell {entry.pw_shell}"))
    else:
        results.append(CheckResult("SSH user", OK, ssh_user))
    path = paths.ssh_home(ssh_user) / ".ssh" / "authorized_keys"
    try:
        text = path.read_text()
        owner = system.owner(path)
    except FileNotFoundError:
        return [*results, CheckResult("authorized_keys", FAILED, f"{path} not found")]
    _key, ports, sources = parse_authorized_keys(text)
    problems = authorized_keys_problems(text, owner, port, key)
    allowed = f"ports {','.join(map(str, ports))}; from {','.join(sources)}"
    results.append(CheckResult("authorized_keys", FAILED if problems else OK, "; ".join(problems) or allowed))
    try:
        addr = sources[0].split("/")[0] if sources else "127.0.0.1"
        output = system.run(["sshd", "-T", "-C", f"user={ssh_user},host=netrecon,addr={addr}"])
    except SetupError as error:
        results.append(CheckResult("sshd", FAILED, str(error)))
    else:
        problems = sshd_problems(output, ssh_user, port)
        results.append(CheckResult("sshd", FAILED if problems else OK, "; ".join(problems) or "forwarding allowed"))
    active = system.succeeds(["systemctl", "is-active", "--quiet", "ssh.socket"]) or system.succeeds(
        ["systemctl", "is-active", "--quiet", "ssh.service"]
    )
    results.append(CheckResult("sshd service", OK if active else FAILED, "active" if active else "not active"))
    return results


def check_awatcher(system: System) -> CheckResult:
    try:
        version = system.run(["dpkg-query", "--show", "--showformat=${Version}", "awatcher"]).strip()
    except SetupError:
        version = ""
    if version == AWATCHER_VERSION:
        return CheckResult("awatcher", OK, version)
    return CheckResult("awatcher", FAILED, f"{version or 'not installed'}, expected {AWATCHER_VERSION}")


def check_extension(system: System, paths: Paths) -> CheckResult:
    try:
        major = shell_major(system.run(["gnome-shell", "--version"]))
        pin = extension_pin(major)
    except SetupError as error:
        return CheckResult("extension", FAILED, str(error))
    bad = []
    for name, digest in pin.files.items():
        try:
            if sha256((paths.extension_dir / name).read_bytes()) != digest:
                bad.append(f"{name} differs")
        except FileNotFoundError:
            bad.append(f"{name} missing")
    detail = "; ".join(bad) or f"{EXTENSION_UUID} (GNOME Shell {major})"
    return CheckResult("extension", FAILED if bad else OK, detail)


def check_packages(system: System, paths: Paths) -> list[CheckResult]:
    return [check_awatcher(system), check_extension(system, paths)]


def read_user_state(home: Path, port: int, unit: Path) -> str:
    """As the user: the API key (or "") and whether the unit is enabled, as JSON."""
    try:
        api_key = read_api_key(aw_config_path(home).read_text()) or ""
        port_ok = f"port = {port}\n" in aw_config_path(home).read_text()
    except FileNotFoundError:
        api_key, port_ok = "", False
    link = user_unit_link(home, port)
    enabled = link.is_symlink() and os.readlink(link) == str(unit)
    return json.dumps({"api_key": api_key, "port_ok": port_ok, "enabled": enabled})


def check_window_watcher(system: System, base: str, api_key: str, buckets: Collection[str]) -> CheckResult:
    """Check that aw-server's latest window event is recent and has a title."""
    bucket = f"aw-watcher-window_{system.hostname()}"
    if bucket not in buckets:
        return CheckResult(WINDOW_WATCHER, FAILED, f"no {bucket} bucket")
    status, body = system.http_get(f"{base}/buckets/{bucket}/events?limit=1", {"Authorization": f"Bearer {api_key}"})
    events = json.loads(body or b"[]") if status == 200 else []
    if not events:
        return CheckResult(WINDOW_WATCHER, FAILED, "no events")
    event = events[0]
    started = datetime.fromisoformat(event["timestamp"])
    age = int((system.now() - started).total_seconds() - float(event.get("duration", 0)))
    if age > MAX_EVENT_AGE:
        return CheckResult(WINDOW_WATCHER, FAILED, f"last event {age}s ago")
    if not str(event.get("data", {}).get("title", "")).strip():
        return CheckResult(WINDOW_WATCHER, PENDING, f"last event {age}s ago has no title; no window focused?")
    return CheckResult(WINDOW_WATCHER, OK, f"last event {age}s ago")


def parse_properties(text: str) -> dict[str, str]:
    """``loginctl show-*`` output: ``Name=value`` lines."""
    pairs = (line.partition("=") for line in text.splitlines())
    return {name: value for name, equals, value in pairs if equals}


def session_state(system: System, name: str) -> str:
    """Whether the user's graphical session is in front and unlocked: "active", or what it is instead."""
    try:
        session = parse_properties(system.run(["loginctl", "show-user", name, "--property=Display"])).get("Display")
    except SetupError:
        return "not logged in"
    if not session:
        return "no graphical session"
    shown = system.run(["loginctl", "show-session", session, "--property=Active", "--property=LockedHint"])
    properties = parse_properties(shown)
    if properties.get("Active") != "yes":
        return "session in background"
    if properties.get("LockedHint") == "yes":
        return "screen locked"
    return "active"


def extension_running_state(system: System, bus: Path) -> str:
    """As the user: the extension's state in their running GNOME Shell, such as ACTIVE or ERROR."""
    output = system.run(
        ["env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}", "gnome-extensions", "info", EXTENSION_UUID]
    )
    match = re.search(r"^\s*State:\s*(\S+)", output, re.MULTILINE)
    return match[1] if match else "unknown"


def check_session(system: System, paths: Paths, user: pwd.struct_passwd) -> list[CheckResult]:
    """The user's graphical session, and the extension in it. GNOME turns user extensions off while
    the screen is locked, so the window watcher can only be checked while the user is at the desktop."""
    state = session_state(system, user.pw_name)
    if state != "active":
        return [CheckResult("session", PENDING, f"{user.pw_name}: {state}; check again while they're using it")]
    results = [CheckResult("session", OK, f"{user.pw_name}: active")]
    try:
        bus = paths.session_bus(user.pw_uid)
        running = system.as_user(user, lambda: extension_running_state(system, bus))
    except SetupError as error:
        results.append(CheckResult("extension running", FAILED, str(error)))
    else:
        # GNOME Shell 45 calls a running extension ENABLED, and later versions ACTIVE.
        ok = running in ("ACTIVE", "ENABLED")
        results.append(CheckResult("extension running", OK if ok else FAILED, running.lower()))
    return results


def check_watcher(system: System, paths: Paths, user: pwd.struct_passwd, port: int) -> list[CheckResult]:
    unit = paths.unit
    state = json.loads(system.as_user(user, lambda: read_user_state(Path(user.pw_dir), port, unit)))
    results = []
    if not state["api_key"] or not state["port_ok"]:
        results.append(CheckResult("aw-server config", FAILED, f"no api_key or port {port}"))
    else:
        results.append(CheckResult("aw-server config", OK, f"port {port}, api_key set"))
    results.append(
        CheckResult("unit", OK if state["enabled"] else FAILED, "enabled" if state["enabled"] else "not enabled")
    )
    try:
        bus = paths.session_bus(user.pw_uid)
        extension = system.as_user(user, lambda: extension_state(system, bus))
    except SetupError as error:
        results.append(CheckResult("extension for user", FAILED, str(error)))
    else:
        results.append(CheckResult("extension for user", OK if extension == "enabled" else FAILED, extension))
    session = check_session(system, paths, user)
    results += session
    base = f"http://127.0.0.1:{port}/api/0"
    try:
        status, _body = system.http_get(f"{base}/info", {})
    except SetupError as error:
        results.append(CheckResult("server", FAILED, f"not listening ({error}); {user.pw_name} logged in?"))
        return results
    if status != 200:
        results.append(CheckResult("server", FAILED, f"/api/0/info: HTTP {status}"))
        return results
    anonymous, _ = system.http_get(f"{base}/buckets/", {})
    authorized, body = system.http_get(f"{base}/buckets/", {"Authorization": f"Bearer {state['api_key']}"})
    if anonymous not in (401, 403) or authorized != 200:
        results.append(CheckResult("server", FAILED, f"api key not enforced (HTTP {anonymous}, {authorized})"))
        return results
    results.append(CheckResult("server", OK, "listening, api key enforced"))
    if session[0].status == OK:
        results.append(check_window_watcher(system, base, state["api_key"], json.loads(body or b"{}")))
    return results


def check(args: argparse.Namespace, system: System, paths: Paths) -> None:
    if not system.is_root():
        raise SetupError("must be run as root (sudo)")
    user = system.user(args.user)
    if user is None:
        raise SetupError(f"user {args.user}: not found")
    key = parse_public_key(args.key) if args.key is not None else None
    results = check_ssh_user(system, paths, args.ssh_user, args.port, key)
    results += check_packages(system, paths)
    results += check_watcher(system, paths, user, args.port)
    for result in results:
        system.say(f"{result.status.upper():8} {result.name}: {result.detail}")
    failed = [result for result in results if result.status == FAILED]
    if failed:
        raise SetupError(f"{len(failed)} of {len(results)} checks failed")
    pending = [result for result in results if result.status == PENDING]
    if pending:
        raise SetupError(f"{len(pending)} of {len(results)} checks pending")
    system.say(f"All {len(results)} checks passed")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="aw_setup.py", description="Set a desktop up for netrecon's ActivityWatch source."
    )
    parser.add_argument("--user", required=True, help="the OS user whose activity to record")
    parser.add_argument("--key", help="netrecon's SSH public key (Settings page)")
    parser.add_argument(
        "--from", dest="sources", metavar="ADDRS", help="the collector's addresses, comma-separated (Settings page)"
    )
    parser.add_argument(
        "--port", type=int, default=DEFAULT_PORT, help=f"awatcher's port, one per user (default {DEFAULT_PORT})"
    )
    parser.add_argument("--ssh-user", default=SSH_USER, help=f"the forward-only SSH user (default {SSH_USER})")
    parser.add_argument("--check", action="store_true", help="check the setup instead of changing anything")
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("--port: must be 1024-65535")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", args.ssh_user):
        parser.error("--ssh-user: not a valid user name")
    return args


def main(argv: Sequence[str] | None = None, system: System | None = None, paths: Paths | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    system = system or System()
    paths = paths or Paths()
    try:
        if args.check:
            check(args, system, paths)
        else:
            setup(args, system, paths)
    except SetupError as error:
        print(f"aw_setup.py: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
