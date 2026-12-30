#!/usr/bin/env python3
"""Set a machine up for netrecon's ``ai_usage`` source (``sources/ai_usage.py``).

Run it, not as root, as the user who is signed in to Claude Code, Codex or Antigravity:

- on netrecon's own host, from its release:
  ``python3 /opt/netrecon/current/install/ai_usage_setup.py`` (reads the key,
  collector addresses and default bridge network from the running web container;
  needs the ``docker`` group);
- on other machines, from a checkout of netrecon:
  ``python3 install/ai_usage_setup.py --key KEY --from ADDRS``,
  with the key and addresses from netrecon's Settings page.

It:

- installs ``ai_usage.py`` (beside this script) as ``~/.local/bin/netrecon-ai-usage``;
- finds ``claude``, ``agy``, ``codex`` and ``uvx`` on the user's ``PATH``, and records their
  directories in the forced command, since sshd's ``PATH`` lacks them;
- adds one line to ``~/.ssh/authorized_keys`` that lets netrecon's key, from the
  collector's addresses, run that script and nothing else
  (``restrict,command,from``), replacing any earlier netrecon line.

It's idempotent, and ``--check`` checks all of that instead, running the script
once for each tool found. It uses only the standard library and must keep
working on Python 3.12.
"""

import argparse
import base64
import binascii
import dataclasses
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

SCRIPT_NAME = "netrecon-ai-usage"
SOURCE_FILE = "ai_usage.py"
TOOLS = ("claude", "agy", "codex")
HELPERS = ("uvx",)
KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) ([A-Za-z0-9+/]+={0,2})(?: (\S+))?$")
SAFE_DIR = re.compile(r"^/[A-Za-z0-9._/+-]*$")
OURS = re.compile(r'command="[^"]*/' + SCRIPT_NAME + r'[ "]')
CHECK_TIMEOUT = 300
COMPOSE_PROJECT_FILTER = "label=com.docker.compose.project=netrecon"
COMPOSE_WEB_FILTER = "label=com.docker.compose.service=web"


class SetupError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class Paths:
    """Where things go on the machine; tests point them somewhere else."""

    home: Path = dataclasses.field(default_factory=Path.home)
    source: Path = Path(__file__).resolve().with_name(SOURCE_FILE)

    @property
    def script(self) -> Path:
        return self.home / ".local" / "bin" / SCRIPT_NAME

    @property
    def authorized_keys(self) -> Path:
        return self.home / ".ssh" / "authorized_keys"


# --- Pure helpers ---------------------------------------------------------------


def parse_public_key(text: str, label: str = "--key") -> str:
    """``type base64 [comment]``, normalised to single spaces."""
    match = KEY_RE.match(" ".join(text.split()))
    if match is None:
        raise SetupError(f"{label}: not an OpenSSH public key")
    try:
        base64.b64decode(match.group(2), validate=True)
    except binascii.Error:
        raise SetupError(f"{label}: bad base64") from None
    return " ".join(part for part in match.groups() if part)


def parse_sources(text: str, label: str = "--from") -> list[str]:
    """Comma-separated addresses or CIDR networks."""
    result = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise SetupError(f"{label}: bad address {item!r}") from None
        result.append(str(network.network_address) if network.num_addresses == 1 else str(network))
    return result


def parse_docker_subnets(text: str) -> list[str]:
    """IPv4 subnets from ``docker network inspect --format '{{json .IPAM.Config}}'``."""
    try:
        config = json.loads(text)
    except ValueError:
        raise SetupError("docker network inspect: bad output") from None
    result = []
    for entry in config if isinstance(config, list) else []:
        subnet = entry.get("Subnet") if isinstance(entry, dict) else None
        if not isinstance(subnet, str):
            continue
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if network.version == 4:
            result.append(str(network))
    return result


def parse_ai_usage_config(text: str) -> tuple[str, list[str]]:
    """SSH public key and collector addresses from ``manage.py ai_usage_config``."""
    try:
        data = json.loads(text)
    except ValueError:
        raise SetupError("ai_usage_config: bad output") from None
    if not isinstance(data, dict):
        raise SetupError("ai_usage_config: bad output")
    raw_key = data.get("key")
    raw_sources = data.get("sources")
    if (
        not isinstance(raw_key, str)
        or not isinstance(raw_sources, list)
        or not all(isinstance(item, str) for item in raw_sources)
    ):
        raise SetupError("ai_usage_config: bad output")
    label = "ai_usage_config"
    return parse_public_key(raw_key, label), parse_sources(",".join(raw_sources), label)


def parse_container_networks(text: str) -> list[str]:
    """Network names from ``docker inspect --format '{{json .NetworkSettings.Networks}}'``."""
    try:
        data = json.loads(text)
    except ValueError:
        raise SetupError("docker inspect: bad output") from None
    if not isinstance(data, dict):
        raise SetupError("docker inspect: bad output")
    return [name for name in data if isinstance(name, str) and name]


def select_bridge_network(text: str) -> str | None:
    """Pick the Compose default bridge network from newline-delimited ``docker network inspect`` JSON."""
    bridges: list[tuple[bool, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            raise SetupError("docker network inspect: bad output") from None
        if not isinstance(entry, dict):
            raise SetupError("docker network inspect: bad output")
        if entry.get("Driver") != "bridge":
            continue
        name = entry.get("Name")
        if not isinstance(name, str) or not name:
            continue
        labels = entry.get("Labels")
        is_default = isinstance(labels, dict) and labels.get("com.docker.compose.network") == "default"
        bridges.append((is_default, name))
    for is_default, name in bridges:
        if is_default:
            return name
    return bridges[0][1] if bridges else None


def forced_command(script: Path, dirs: Sequence[str]) -> str:
    unique = list(dict.fromkeys(dirs))
    for item in [str(script), *unique]:
        if not SAFE_DIR.match(item):
            raise SetupError(f"{item}: unsupported characters in path")
    return f"{script} --path {':'.join(unique)}" if unique else str(script)


def authorized_keys_line(key: str, command: str, sources: Sequence[str]) -> str:
    return f'restrict,command="{command}",from="{",".join(sources)}" {key}'


def is_ours(line: str) -> bool:
    return not line.lstrip().startswith("#") and OURS.search(line) is not None


@dataclasses.dataclass(frozen=True)
class Line:
    key: str
    command: str
    sources: list[str]


def parse_line(text: str) -> Line | None:
    """The line this script wrote, if any."""
    for line in text.splitlines():
        if not is_ours(line):
            continue
        command = re.search(r'command="([^"]*)"', line)
        sources = re.search(r'from="([^"]*)"', line)
        key = line.rsplit('" ', 1)[-1].strip()
        return Line(key, command.group(1) if command else "", sources.group(1).split(",") if sources else [])
    return None


def replace_line(text: str, line: str) -> str:
    kept = [existing for existing in text.splitlines() if not is_ours(existing)]
    return "\n".join([*kept, line]) + "\n"


def probe_summary(text: str) -> tuple[bool, str]:
    """Whether a run of the script worked, and a terse detail."""
    try:
        result = json.loads(text)
    except ValueError:
        return False, "bad output"
    if not isinstance(result, dict):
        return False, "bad output"
    if result.get("error"):
        return False, str(result["error"])
    commands = result.get("commands") or []
    version = commands[0].get("stdout", "").strip() if commands and isinstance(commands[0], dict) else ""
    detail = version.splitlines()[0] if version else "ok"
    credentials = result.get("credentials")
    if isinstance(credentials, dict) and credentials.get("refreshed"):
        rotated = "rotated" if credentials.get("refresh_token_rotated") else "not rotated"
        written = "written back" if credentials.get("written_back") else "not written back"
        detail += f"; token refreshed, refresh token {rotated}, {written}"
    return True, detail


# --- The system -------------------------------------------------------------------


class System:
    """Everything ai_usage_setup.py reads from or does to the machine, so tests can replace it."""

    def run(self, args: Sequence[str], *, timeout: float = 120) -> str:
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

    def output(self, args: Sequence[str], *, timeout: float = 120) -> str:
        """Standard output even if the command fails (the script exits 1 with JSON when a tool fails)."""
        try:
            result = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            raise SetupError(f"{args[0]}: command not found") from None
        except subprocess.TimeoutExpired:
            raise SetupError(f"`{shlex.join(args)}` took too long") from None
        return result.stdout or ""

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def say(self, text: str) -> None:
        print(text, flush=True)


def write_file(path: Path, data: bytes, mode: int, dir_mode: int = 0o755) -> bool:
    """Write ``path`` atomically if its content or mode differs; True if it changed."""
    try:
        if path.read_bytes() == data and (path.stat().st_mode & 0o777) == mode:
            return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(mode=dir_mode, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise
    return True


# --- Setting up -----------------------------------------------------------------


def find_tools(system: System) -> dict[str, str]:
    """The directory each tool is in on this ``PATH``."""
    found = {}
    for name in (*TOOLS, *HELPERS):
        path = system.which(name)
        if path is not None:
            # Not resolved: ~/.local/bin/claude links into a versioned directory that updates replace.
            found[name] = str(Path(os.path.abspath(path)).parent)
    return found


def usable_tools(found: dict[str, str]) -> list[str]:
    """Tools the script can run: ``claude`` needs ``uvx`` for mitmproxy."""
    return [tool for tool in TOOLS if tool in found and (tool != "claude" or "uvx" in found)]


def find_web_container(system: System) -> str | None:
    """Name of the running netrecon ``web`` container, or None if Docker or the container isn't here."""
    if system.which("docker") is None:
        return None
    output = system.run(
        [
            "docker",
            "ps",
            "--filter",
            COMPOSE_PROJECT_FILTER,
            "--filter",
            COMPOSE_WEB_FILTER,
            "--format",
            "{{.Names}}",
        ]
    )
    for line in output.splitlines():
        name = line.strip()
        if name:
            return name
    return None


def fetch_container_config(system: System, container: str) -> tuple[str, list[str]]:
    """Read netrecon's SSH public key and collector addresses from the running web container."""
    output = system.run(["docker", "exec", container, "python", "manage.py", "ai_usage_config"])
    return parse_ai_usage_config(output)


def detect_docker_network(system: System, container: str) -> str:
    """The default bridge network the netrecon container is attached to."""
    output = system.run(["docker", "inspect", container, "--format", "{{json .NetworkSettings.Networks}}"])
    names = parse_container_networks(output)
    if not names:
        raise SetupError(f"{container}: no Docker network")
    if len(names) == 1:
        return names[0]
    info = system.run(["docker", "network", "inspect", *names, "--format", "{{json .}}"])
    bridge = select_bridge_network(info)
    if bridge is None:
        raise SetupError(f"{container}: no bridge Docker network")
    return bridge


def docker_network_subnets(system: System, network: str) -> list[str]:
    output = system.run(["docker", "network", "inspect", network, "--format", "{{json .IPAM.Config}}"])
    subnets = parse_docker_subnets(output)
    if not subnets:
        raise SetupError(f"{network}: no IPv4 subnet")
    return subnets


def resolve_setup_config(system: System, args: argparse.Namespace) -> tuple[str, list[str]]:
    """Resolve ``(public_key, sources)`` from CLI flags and, when needed, the local netrecon container."""
    if args.key is not None and (args.sources is not None or args.docker_network is not None):
        key = parse_public_key(args.key)
        sources = parse_sources(args.sources or "")
        if args.docker_network:
            sources += docker_network_subnets(system, args.docker_network)
        if not sources:
            raise SetupError("no addresses: give --from or --docker-network")
        return key, list(dict.fromkeys(sources))

    container = find_web_container(system)
    if container is None:
        if args.key is None:
            raise SetupError("no netrecon container; give --key and --from")
        raise SetupError("no addresses: give --from or --docker-network")

    container_key, container_sources = fetch_container_config(system, container)
    key = parse_public_key(args.key) if args.key is not None else container_key
    sources = parse_sources(args.sources) if args.sources is not None else list(container_sources)
    if args.docker_network:
        sources += docker_network_subnets(system, args.docker_network)
    elif args.sources is None:
        sources += docker_network_subnets(system, detect_docker_network(system, container))
    if not sources:
        raise SetupError("no addresses: give --from or --docker-network")
    return key, list(dict.fromkeys(sources))


def resolve_check_config(system: System, args: argparse.Namespace) -> tuple[str | None, list[str] | None]:
    """Expected ``(public_key, sources)`` for ``--check``: as for setup, but None for what neither the flags
    nor a local netrecon container give (Docker may be stopped or unreachable on other machines)."""
    key = parse_public_key(args.key) if args.key is not None else None
    flag_sources = parse_sources(args.sources) if args.sources is not None else None
    extra = docker_network_subnets(system, args.docker_network) if args.docker_network else []
    container = None
    if key is None or (flag_sources is None and not extra):
        try:
            container = find_web_container(system)
        except SetupError:
            container = None
    if container is None:
        if flag_sources is None and not extra:
            return key, None
        return key, list(dict.fromkeys([*(flag_sources or []), *extra]))
    container_key, container_sources = fetch_container_config(system, container)
    sources = flag_sources if flag_sources is not None else list(container_sources)
    if not extra and flag_sources is None:
        extra = docker_network_subnets(system, detect_docker_network(system, container))
    return key or container_key, list(dict.fromkeys([*sources, *extra]))


def setup(args: argparse.Namespace, system: System, paths: Paths) -> None:
    if system.is_root():
        raise SetupError("run as the user signed in to the tools, not root")
    key, sources = resolve_setup_config(system, args)
    found = find_tools(system)
    tools = usable_tools(found)
    if "claude" in found and "claude" not in tools:
        system.say("claude: uvx not found; skipped")
    if not tools:
        raise SetupError("no claude, codex or agy on PATH")
    try:
        source = paths.source.read_bytes()
    except OSError as error:
        raise SetupError(f"{paths.source}: {error.strerror or error}") from None
    changed = write_file(paths.script, source, 0o755)
    system.say(f"{paths.script}: {'installed' if changed else 'unchanged'}")
    dirs = [found[name] for name in (*tools, *HELPERS) if name in found]
    line = authorized_keys_line(key, forced_command(paths.script, dirs), sources)
    path = paths.authorized_keys
    try:
        existing = path.read_text()
    except FileNotFoundError:
        existing = ""
    changed = write_file(path, replace_line(existing, line).encode(), 0o600, dir_mode=0o700)
    system.say(f"{path}: {'updated' if changed else 'unchanged'}")
    system.say(f"tools: {' '.join(tools)}")


OK, FAILED = "ok", "failed"


@dataclasses.dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str


def check_script(paths: Paths) -> CheckResult:
    try:
        up_to_date = paths.script.read_bytes() == paths.source.read_bytes()
    except FileNotFoundError:
        return CheckResult("script", FAILED, f"{paths.script} not found")
    return CheckResult("script", OK, str(paths.script)) if up_to_date else CheckResult("script", FAILED, "out of date")


def check_authorized_key(line: Line | None, key: str | None, sources: Sequence[str] | None) -> CheckResult:
    """Check netrecon's ``authorized_keys`` line against the key and addresses expected, where known."""
    if line is None:
        return CheckResult("authorized_keys", FAILED, "no netrecon line")
    if key is not None and line.key != key:
        return CheckResult("authorized_keys", FAILED, "different key")
    missing = [addr for addr in sources or () if addr not in line.sources]
    if missing:
        return CheckResult("authorized_keys", FAILED, f"missing {','.join(missing)}")
    return CheckResult("authorized_keys", OK, f"from {','.join(line.sources)}")


def check(args: argparse.Namespace, system: System, paths: Paths) -> None:
    key, expected_sources = resolve_check_config(system, args)
    try:
        line = parse_line(paths.authorized_keys.read_text())
    except FileNotFoundError:
        line = None
    results = [check_script(paths), check_authorized_key(line, key, expected_sources)]
    command = shlex.split(line.command) if line and line.command else [str(paths.script)]
    tools = usable_tools(find_tools(system))
    if not tools:
        results.append(CheckResult("tools", FAILED, "no claude, codex or agy on PATH"))
    for tool in tools:
        worked, detail = probe_summary(system.output([*command, tool], timeout=CHECK_TIMEOUT))
        results.append(CheckResult(tool, OK if worked else FAILED, detail))
    for result in results:
        system.say(f"{result.status.upper():8} {result.name}: {result.detail}")
    bad = [result for result in results if result.status != OK]
    if bad:
        raise SetupError(f"{len(bad)} of {len(results)} checks failed")
    system.say(f"All {len(results)} checks passed")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ai_usage_setup.py", description="Set a machine up for netrecon's AI usage source."
    )
    parser.add_argument("--key", help="netrecon's SSH public key (default: from the local netrecon container)")
    parser.add_argument(
        "--from",
        dest="sources",
        metavar="ADDRS",
        help="the collector's addresses, comma-separated (default: from the local netrecon container)",
    )
    parser.add_argument(
        "--docker-network",
        metavar="NAME",
        help="also allow this Docker network's subnet (default: the local netrecon container's bridge network)",
    )
    parser.add_argument("--check", action="store_true", help="check the setup instead of changing anything")
    return parser.parse_args(argv)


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
        print(f"ai_usage_setup.py: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
