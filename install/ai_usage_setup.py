#!/usr/bin/env python3
"""Set a machine up for netrecon's ``ai_usage`` source (``sources/ai_usage.py``).

Run it, not as root, as the user who is signed in to Claude Code, Codex or Antigravity,
from a checkout of netrecon: ``python3 install/ai_usage_setup.py --key KEY --from ADDRS``,
with the key and addresses from netrecon's Settings page (on netrecon's own host,
add ``--docker-network netrecon_default``: the collector reaches the host over that
bridge, and inspecting it needs the ``docker`` group). It:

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
    """Comma-separated addresses or CIDR networks."""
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


def sources_for(system: System, args: argparse.Namespace) -> list[str]:
    sources = parse_sources(args.sources or "")
    if args.docker_network:
        output = system.run(["docker", "network", "inspect", args.docker_network, "--format", "{{json .IPAM.Config}}"])
        subnets = parse_docker_subnets(output)
        if not subnets:
            raise SetupError(f"{args.docker_network}: no IPv4 subnet")
        sources += subnets
    if not sources:
        raise SetupError("no addresses: give --from or --docker-network")
    return list(dict.fromkeys(sources))


def setup(args: argparse.Namespace, system: System, paths: Paths) -> None:
    if system.is_root():
        raise SetupError("run as the user signed in to the tools, not root")
    key = parse_public_key(args.key)
    sources = sources_for(system, args)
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


def check(args: argparse.Namespace, system: System, paths: Paths) -> None:
    key = parse_public_key(args.key) if args.key is not None else None
    results = []
    try:
        installed_ok = paths.script.read_bytes() == paths.source.read_bytes()
    except FileNotFoundError:
        results.append(CheckResult("script", FAILED, f"{paths.script} not found"))
    else:
        detail = str(paths.script) if installed_ok else "out of date"
        results.append(CheckResult("script", OK if installed_ok else FAILED, detail))
    try:
        line = parse_line(paths.authorized_keys.read_text())
    except FileNotFoundError:
        line = None
    if line is None:
        results.append(CheckResult("authorized_keys", FAILED, "no netrecon line"))
    elif key is not None and line.key != key:
        results.append(CheckResult("authorized_keys", FAILED, "different key"))
    else:
        results.append(CheckResult("authorized_keys", OK, f"from {','.join(line.sources)}"))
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
    parser.add_argument("--key", help="netrecon's SSH public key (Settings page)")
    parser.add_argument(
        "--from", dest="sources", metavar="ADDRS", help="the collector's addresses, comma-separated (Settings page)"
    )
    parser.add_argument(
        "--docker-network", metavar="NAME", help="also allow this Docker network's subnet (netrecon's own host)"
    )
    parser.add_argument("--check", action="store_true", help="check the setup instead of changing anything")
    args = parser.parse_args(argv)
    if not args.check and args.key is None:
        parser.error("--key is required")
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
        print(f"ai_usage_setup.py: error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
