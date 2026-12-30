#!/usr/bin/env python3
"""Set a desktop up for netrecon's ActivityWatch source from netrecon's own host, over SSH.

Run it on netrecon's host, from its release, as a user who is in the ``docker``
group and whose SSH key logs in to the desktop as a user with sudo:
``python3 /opt/netrecon/current/install/aw_deploy.py ADMIN@DESKTOP --user USER``. It:

- reads netrecon's public key and the collector's addresses from the running
  web container;
- reads the desktop's SSH host keys and finds the device they belong to in
  netrecon, having the SSH source run now if it hasn't seen them yet;
- copies ``aw_setup.py`` (beside this script) to a temporary directory there and
  runs it with sudo, whose password prompt appears here;
- saves the ActivityWatch target in netrecon with the API key that prints.

SSH uses public key authentication only, so sudo's is the only password asked for.
It's idempotent, and ``--check`` runs ``aw_setup.py --check`` there instead.
It uses only the standard library and must keep working on Python 3.12.
"""

import argparse
import dataclasses
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

SOURCE = Path(__file__).resolve().with_name("aw_setup.py")
SSH = ("ssh", "-o", "PreferredAuthentications=publickey", "-o", "ConnectTimeout=15")
DEFAULT_SSH_USER = "netrecon-aw"
WEB_FILTERS = ("label=com.docker.compose.project=netrecon", "label=com.docker.compose.service=web")

# Prefixes mark our output among anything the desktop's shell startup files print.
HOST_KEY_PREFIX = "netrecon-host-key "
DIR_PREFIX = "netrecon-dir "
HOST_KEYS_SCRIPT = f"""\
for file in /etc/ssh/ssh_host_*_key.pub; do
  [ -r "$file" ] && sed 's/^/{HOST_KEY_PREFIX}/' "$file"
done
true"""
UPLOAD_SCRIPT = f"""\
set -e
dir=$(mktemp -d /tmp/netrecon-aw.XXXXXXXX)
cat > "$dir/aw_setup.py"
echo "{DIR_PREFIX}$dir\""""
# Removes the directory however it ends, and keeps aw_setup.py's exit status.
RUN_SCRIPT = """\
trap 'rm -rf "$0"' EXIT
trap 'exit 130' HUP INT TERM
sudo python3 "$0/aw_setup.py" "$@\""""

DIR_RE = re.compile(r"/tmp/netrecon-aw\.[A-Za-z0-9]+")
API_KEY_RE = re.compile(r"^api key: (\S+)\s*$", re.MULTILINE)


class DeployError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class Target:
    """What netrecon's ``activitywatch_target`` command answers."""

    device: str
    port: int
    exists: bool


# --- Pure helpers ---------------------------------------------------------------


def marked_lines(text: str, prefix: str) -> list[str]:
    return [line.removeprefix(prefix).strip() for line in text.splitlines() if line.startswith(prefix)]


def remote_command(script: str, *args: str) -> str:
    """One string for the login shell, which may not be a POSIX one; ``args`` are the script's $0, $1, ..."""
    return shlex.join(["sh", "-c", script, *args])


def parse_config(text: str) -> tuple[str, list[str]]:
    """The public key and collector addresses from ``manage.py ai_usage_config``."""
    try:
        data = json.loads(text)
        return str(data["key"]), [str(item) for item in data["sources"]]
    except (ValueError, KeyError, TypeError):
        raise DeployError("ai_usage_config: bad output") from None


def parse_target(text: str) -> Target:
    try:
        data = json.loads(text)
        return Target(str(data["device"]), int(data["port"]), bool(data["exists"]))
    except (ValueError, KeyError, TypeError):
        raise DeployError("activitywatch_target: bad output") from None


def error_detail(stderr: str) -> str:
    """The last line a failed command printed, without Django's prefix."""
    lines = stderr.strip().splitlines()
    return lines[-1].removeprefix("CommandError: ") if lines else ""


# --- The system -------------------------------------------------------------------


class System:
    """Everything aw_deploy.py reads from or does to the machine, so tests can replace it."""

    def run(self, args: Sequence[str], *, stdin: str = "", timeout: float = 300) -> str:
        """Run a command and return its output."""
        try:
            result = subprocess.run(list(args), input=stdin, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            raise DeployError(f"{args[0]}: command not found") from None
        except subprocess.TimeoutExpired:
            raise DeployError(f"{args[0]}: timed out") from None
        if result.returncode != 0:
            raise DeployError(f"{args[0]}: {error_detail(result.stderr) or f'exit status {result.returncode}'}")
        return result.stdout

    def ssh(self, host: str, command: str, *, stdin: str = "") -> str:
        """Run a command on the desktop and return its output; ssh's own prompts and errors show here."""
        try:
            result = subprocess.run([*SSH, "--", host, command], input=stdin, stdout=subprocess.PIPE, text=True)
        except FileNotFoundError:
            raise DeployError("ssh: command not found") from None
        if result.returncode != 0:
            raise DeployError(f"{host}: ssh exited with status {result.returncode}")
        return result.stdout

    def ssh_terminal(self, host: str, command: str) -> tuple[int, str]:
        """Run a command on the desktop with a terminal, showing its output as it arrives (sudo's
        prompt has no newline) and returning it too, with the exit status."""
        output = bytearray()
        with subprocess.Popen([*SSH, "-t", "--", host, command], stdout=subprocess.PIPE) as process:
            assert process.stdout is not None
            while chunk := os.read(process.stdout.fileno(), 4096):
                output += chunk
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
        return process.returncode, output.decode(errors="replace").replace("\r\n", "\n")

    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def say(self, text: str) -> None:
        print(text, flush=True)


# --- Steps ------------------------------------------------------------------------


def find_web_container(system: System) -> str:
    if system.which("docker") is None:
        raise DeployError("docker: command not found; run this on netrecon's host")
    filters = [arg for value in WEB_FILTERS for arg in ("--filter", value)]
    names = system.run(["docker", "ps", *filters, "--format", "{{.Names}}"]).split()
    if not names:
        raise DeployError("no running netrecon web container")
    return names[0]


def manage(system: System, container: str, command: str, request: Mapping[str, object] | None = None) -> str:
    args = ["docker", "exec", "-i", container, "python", "manage.py", command]
    return system.run(args, stdin="" if request is None else json.dumps(request))


def upload(system: System, host: str) -> str:
    """Copy ``aw_setup.py`` to a new temporary directory on the desktop; returns the directory."""
    dirs = marked_lines(system.ssh(host, remote_command(UPLOAD_SCRIPT), stdin=SOURCE.read_text()), DIR_PREFIX)
    if len(dirs) != 1 or not DIR_RE.fullmatch(dirs[0]):
        raise DeployError(f"{host}: could not copy aw_setup.py")
    return dirs[0]


def deploy(args: argparse.Namespace, system: System) -> None:
    container = find_web_container(system)
    key, sources = parse_config(manage(system, container, "ai_usage_config"))
    if not sources:
        raise DeployError("netrecon has no collector addresses")
    host_keys = marked_lines(system.ssh(args.host, remote_command(HOST_KEYS_SCRIPT)), HOST_KEY_PREFIX)
    if not host_keys:
        raise DeployError(f"{args.host}: no SSH host keys in /etc/ssh")

    request = {"host_keys": host_keys, "os_user": args.user, "port": args.port, "ssh_user": args.ssh_user}
    system.say("finding the device by its host key (up to 2 minutes)")
    target = parse_target(manage(system, container, "activitywatch_target", request))
    system.say(f"device: {target.device}, port {target.port}")
    if args.check and not target.exists:
        raise DeployError(f"no ActivityWatch target for {args.user} on {target.device}")

    setup_args = ["--user", args.user, "--port", str(target.port), "--ssh-user", args.ssh_user, "--key", key]
    setup_args += ["--check"] if args.check else ["--from", ",".join(sources)]
    directory = upload(system, args.host)
    status, output = system.ssh_terminal(args.host, remote_command(RUN_SCRIPT, directory, *setup_args))
    if status != 0:
        raise DeployError(f"aw_setup.py failed on {args.host} (exit status {status})")
    if args.check:
        return

    match = API_KEY_RE.search(output)
    if match is None:
        raise DeployError("aw_setup.py printed no API key")
    request |= {"port": target.port, "api_key": match.group(1)}
    saved = parse_target(manage(system, container, "activitywatch_target", request))
    system.say(f"ActivityWatch target: {'updated' if saved.exists else 'added'}")
    system.say(f"{args.user} must log out and in again; then run this with --check")


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="aw_deploy.py", description="Set a desktop up for netrecon's ActivityWatch source over SSH."
    )
    parser.add_argument("host", metavar="[ADMIN@]HOST", help="the desktop, as a user with sudo")
    parser.add_argument("--user", required=True, help="the OS user whose activity to record")
    parser.add_argument("--port", type=int, help="awatcher's port (default: the target's, or the first free from 5601)")
    parser.add_argument(
        "--ssh-user", default=DEFAULT_SSH_USER, help=f"the forward-only SSH user (default {DEFAULT_SSH_USER})"
    )
    parser.add_argument("--check", action="store_true", help="check the setup instead of changing anything")
    args = parser.parse_args(argv)
    if args.port is not None and not 1024 <= args.port <= 65535:
        parser.error("--port: must be 1024-65535")
    return args


def main(argv: Sequence[str] | None = None, system: System | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        deploy(args, system or System())
    except DeployError as error:
        print(f"aw_deploy.py: error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
