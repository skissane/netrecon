#!/usr/bin/env python3
"""Report an AI coding CLI's usage limits, version and login, for netrecon's ``ai_usage`` source.

``ai_usage_setup.py`` installs this as ``~/.local/bin/netrecon-ai-usage`` and
makes it the forced command of netrecon's key in the user's ``authorized_keys``,
so the collector can run it and nothing else. The tool comes from the SSH
command line (``SSH_ORIGINAL_COMMAND``) or the first argument, and must be one of:

- ``codex``: ``codex --version`` and the local ``codex app-server`` JSON-RPC interface.
- ``agy``: ``agy --version`` and ``agy --output-format json -p /usage``.
- ``claude``: ``claude --version``, ``claude auth status`` and ``claude -p /usage``
  through a local ``mitmdump``, which keeps the bodies of the official client's own
  ``/api/oauth/usage`` and ``/api/oauth/profile`` responses (``/usage``'s text
  rounds to whole percents). Claude Code runs with a temporary config directory
  holding a copy of ``.credentials.json``. If Claude Code refreshes its token in
  that copy, the copy is written back, unless the real file has changed since.
  The token itself is never printed.

It prints one JSON document and leaves all parsing to netrecon, so a change in a
CLI's output needs a netrecon upgrade, not a reinstall here. It exits 1 if the
usage command failed. It uses only the standard library and must keep working
on Python 3.12.
"""

import argparse
import contextlib
import dataclasses
import fcntl
import json
import os
import select
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

TOOLS = ("agy", "claude", "codex")
MITMPROXY = "mitmproxy==12.3.1"
COMMAND_TIMEOUT = 90.0
CODEX_TIMEOUT = 10.0
PROXY_START_TIMEOUT = 120.0
MAX_STDOUT = 256 * 1024
MAX_STDERR = 2000

# The responses whose bodies are kept; every other request is dropped.
API_HOST = "api.anthropic.com"
KEPT_PATHS = {"/api/oauth/usage": "usage", "/api/oauth/profile": "profile"}

ADDON = """\
import json
import os

from mitmproxy import http

OUT = os.environ["NETRECON_TRAFFIC_FILE"]
HOST = os.environ["NETRECON_API_HOST"]
KEPT = json.loads(os.environ["NETRECON_KEPT_PATHS"])


def response(flow: http.HTTPFlow) -> None:
    if flow.request.pretty_host != HOST or flow.response is None:
        return
    name = KEPT.get(flow.request.path.split("?", 1)[0])
    if name is None:
        return
    entry = {"name": name, "status": flow.response.status_code, "body": flow.response.get_text(strict=False)}
    with open(OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\\n")
"""


class ProbeError(Exception):
    pass


def state_dir(home: Path) -> Path:
    return home / ".local" / "state" / "netrecon-ai-usage"


def pick_tool(argv_tool: str | None, ssh_command: str | None) -> str:
    """The tool named on the command line, else by ``SSH_ORIGINAL_COMMAND``."""
    if argv_tool is not None:
        words = [argv_tool]
    elif ssh_command is not None:
        try:
            words = shlex.split(ssh_command)
        except ValueError:
            words = []
    else:
        words = []
    if len(words) != 1 or words[0] not in TOOLS:
        raise ProbeError(f"usage: netrecon-ai-usage {{{','.join(TOOLS)}}}")
    return words[0]


def search_path(extra: Sequence[str], home: Path, current: str) -> str:
    """``PATH`` with ``extra`` and ``~/.local/bin`` first (sshd's default ``PATH`` has neither)."""
    dirs = [*extra, str(home / ".local" / "bin"), *current.split(os.pathsep)]
    seen: list[str] = []
    for item in dirs:
        if item and item not in seen:
            seen.append(item)
    return os.pathsep.join(seen)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit]


def run_command(cmd: Sequence[str], env: dict[str, str], cwd: Path, timeout: float = COMMAND_TIMEOUT) -> dict[str, Any]:
    """Run ``cmd``, returning its exit status and (cut) output; a missing tool or timeout is returncode null."""
    entry: dict[str, Any] = {"cmd": list(cmd), "returncode": None, "stdout": "", "stderr": ""}
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        entry["stderr"] = f"{cmd[0]}: not found"
        return entry
    except subprocess.TimeoutExpired:
        entry["stderr"] = f"timed out after {timeout:g}s"
        return entry
    entry["returncode"] = proc.returncode
    entry["stdout"] = _cut(proc.stdout, MAX_STDOUT)
    entry["stderr"] = _cut(proc.stderr, MAX_STDERR)
    return entry


@contextlib.contextmanager
def locked(path: Path) -> Iterator[None]:
    """One probe at a time per user."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ProbeError("busy") from None
        yield


# --- agy ---------------------------------------------------------------------------


def probe_agy(env: dict[str, str], cwd: Path) -> dict[str, Any]:
    commands = [
        run_command(["agy", "--version"], env, cwd),
        run_command(["agy", "--output-format", "json", "-p", "/usage"], env, cwd),
    ]
    usage = commands[-1]
    error = None if usage["returncode"] == 0 else _failure(usage)
    return {"tool": "agy", "commands": commands, "error": error}


def _failure(entry: dict[str, Any]) -> str:
    name = " ".join(entry["cmd"][:3])
    if entry["returncode"] is None:
        return f"{name}: {entry['stderr']}"
    return f"{name}: exit {entry['returncode']}"


# --- codex ---------------------------------------------------------------------------


def _codex_result(reply: Mapping[str, Any], method: str) -> dict[str, Any]:
    """The result in a reply to ``method``. Raises ``ProbeError`` with the code and message if it's an error."""
    result = reply.get("result")
    if "error" not in reply and isinstance(result, dict):
        return result
    error = reply.get("error")
    details = []
    if isinstance(error, dict):
        if isinstance(error.get("code"), int):
            details.append(str(error["code"])[:12])
        if isinstance(error.get("message"), str):
            details.append(" ".join(error["message"].split())[:150])
    suffix = f" ({', '.join(details)})" if details else ""
    raise ProbeError(f"{method} failed{suffix}")


def codex_request(
    proc: subprocess.Popen[bytes], pending: bytearray, request_id: int, method: str, params: dict[str, Any]
) -> dict[str, Any]:
    assert proc.stdin
    assert proc.stdout
    message = {"id": request_id, "method": method, "params": params}
    proc.stdin.write(json.dumps(message).encode() + b"\n")
    proc.stdin.flush()
    deadline = time.monotonic() + CODEX_TIMEOUT
    while True:
        # A response can share a read with the start of the next notification.
        end = pending.find(b"\n")
        if (end if end >= 0 else len(pending)) > MAX_STDOUT:
            raise ProbeError(f"oversized response to {method}")
        if end >= 0:
            line = pending[:end]
            del pending[: end + 1]
            reply = json.loads(line) if line.strip() else None
            if isinstance(reply, dict) and reply.get("id") == request_id:
                return _codex_result(reply, method)
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
            raise ProbeError(f"timeout waiting for {method}")
        chunk = os.read(proc.stdout.fileno(), 16384)
        if not chunk:
            raise ProbeError(f"closed during {method}")
        pending.extend(chunk)


def probe_codex(env: dict[str, str], cwd: Path) -> dict[str, Any]:
    version = run_command(["codex", "--version"], env, cwd, timeout=CODEX_TIMEOUT)
    responses: dict[str, Any] = {}
    report = {"tool": "codex", "commands": [version], "responses": responses, "error": None}
    try:
        with subprocess.Popen(
            ["codex", "app-server"],
            cwd=cwd,
            env=env,
            start_new_session=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as proc:
            try:
                pending = bytearray()
                codex_request(proc, pending, 1, "initialize", {"clientInfo": {"name": "netrecon", "version": "1"}})
                assert proc.stdin
                proc.stdin.write(b'{"method":"initialized","params":{}}\n')
                responses["limits"] = codex_request(proc, pending, 2, "account/rateLimits/read", {})
                # Older servers may lack usage statistics. Keep a successful limits sample.
                for index, (key, method) in enumerate(
                    (("account", "account/read"), ("usage", "account/usage/read")), 3
                ):
                    with contextlib.suppress(ProbeError, OSError, ValueError):
                        responses[key] = codex_request(proc, pending, index, method, {})
            finally:
                _stop_group(proc)
    except (ProbeError, OSError, ValueError) as exc:
        report["error"] = f"codex app-server: {exc}"
    return report


# --- claude --------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Proxy:
    port: int
    ca_cert: Path
    traffic: Path


ProxyStarter = Callable[[Path, Path, dict[str, str]], contextlib.AbstractContextManager[Proxy]]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def _log_tail(log: Path, limit: int = 300) -> str:
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    except OSError:
        return ""
    return lines[-1][-limit:] if lines else ""


def _wait_for_port(port: int, proc: subprocess.Popen[bytes], deadline: float, log: Path) -> None:
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = _log_tail(log)
            raise ProbeError(f"mitmdump exited {proc.returncode}" + (f": {tail}" if tail else ""))
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.2)
    raise ProbeError("mitmdump did not start")


def _stop_group(proc: subprocess.Popen[bytes]) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, sig)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            continue
        break


@contextlib.contextmanager
def mitmdump(confdir: Path, work: Path, env: dict[str, str]) -> Iterator[Proxy]:
    """A ``mitmdump`` on 127.0.0.1 that writes the kept responses to a file.

    Its CA lives in ``confdir`` (mitmproxy creates it on first start) and is
    trusted only by the Claude Code process it runs for."""
    confdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    addon = work / "addon.py"
    addon.write_text(ADDON, encoding="utf-8")
    traffic = work / "traffic.jsonl"
    port = _free_port()
    proxy_env = {
        **env,
        "NETRECON_TRAFFIC_FILE": str(traffic),
        "NETRECON_API_HOST": API_HOST,
        "NETRECON_KEPT_PATHS": json.dumps(KEPT_PATHS),
    }
    cmd = [
        "uvx",
        "--quiet",
        "--from",
        MITMPROXY,
        "mitmdump",
        "--quiet",
        "--listen-host",
        "127.0.0.1",
        "--listen-port",
        str(port),
        "--set",
        f"confdir={confdir}",
        "--scripts",
        str(addon),
    ]
    log = work / "mitmdump.log"
    with log.open("wb") as log_file:
        try:
            # Its own process group, so stopping uvx stops mitmdump too.
            proc = subprocess.Popen(
                cmd,
                cwd=work,
                env=proxy_env,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except FileNotFoundError:
            raise ProbeError("uvx: not found") from None
    try:
        _wait_for_port(port, proc, time.monotonic() + PROXY_START_TIMEOUT, log)
        ca_cert = confdir / "mitmproxy-ca-cert.pem"
        if not ca_cert.is_file():
            raise ProbeError(f"{ca_cert}: not found")
        yield Proxy(port=port, ca_cert=ca_cert, traffic=traffic)
    finally:
        _stop_group(proc)


def read_traffic(path: Path) -> dict[str, Any]:
    """The last kept response of each kind: its body as JSON (or text), with a non-200 status kept too."""
    result: dict[str, Any] = dict.fromkeys(KEPT_PATHS.values())
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return result
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("name") not in result:
            continue
        body = entry.get("body")
        try:
            body = json.loads(body) if isinstance(body, str) else body
        except ValueError:
            pass
        if entry.get("status") == 200:
            result[entry["name"]] = body
        else:
            result[entry["name"]] = {"http_status": entry.get("status"), "body": body}
    return result


def _oauth(data: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(data)
    except ValueError:
        return {}
    oauth = parsed.get("claudeAiOauth") if isinstance(parsed, dict) else None
    return oauth if isinstance(oauth, dict) else {}


def _write_atomic(path: Path, data: bytes) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


def write_back(real: Path, original: bytes, copy: Path) -> dict[str, bool]:
    """Put a token refresh made in ``copy`` back into ``real``, unless ``real`` changed meanwhile.

    Says whether the token was refreshed, whether the refresh token changed with
    it (rotation), and whether the copy was written back."""
    try:
        updated = copy.read_bytes()
    except FileNotFoundError:
        updated = original
    before, after = _oauth(original), _oauth(updated)
    refreshed = updated != original
    status = {
        "refreshed": refreshed,
        "refresh_token_rotated": refreshed and before.get("refreshToken") != after.get("refreshToken"),
        "written_back": False,
    }
    if not refreshed or not after.get("accessToken"):
        return status
    try:
        current = real.read_bytes()
    except OSError:
        # Logged out meanwhile: don't bring the login back.
        return status
    if current != original:
        # The real Claude Code refreshed it too; its copy wins.
        return status
    _write_atomic(real, updated)
    status["written_back"] = True
    return status


def probe_claude(env: dict[str, str], home: Path, work: Path, start_proxy: ProxyStarter = mitmdump) -> dict[str, Any]:
    real = Path(env.get("CLAUDE_CONFIG_DIR") or home / ".claude") / ".credentials.json"
    try:
        original = real.read_bytes()
    except OSError as read_error:
        raise ProbeError(f"{real}: {read_error.strerror or read_error}") from None
    config = work / "claude"
    config.mkdir(mode=0o700)
    copy = config / ".credentials.json"
    copy.write_bytes(original)
    copy.chmod(0o600)
    (config / ".claude.json").write_text(
        json.dumps({"hasCompletedOnboarding": True, "projects": {str(config): {"hasTrustDialogAccepted": True}}}),
        encoding="utf-8",
    )
    commands: list[dict[str, Any]] = []
    traffic: dict[str, Any] = {}
    credentials: dict[str, bool] | None = None
    error: str | None = None
    try:
        with start_proxy(state_dir(home) / "mitmproxy", work, env) as proxy:
            claude_env = {
                **env,
                "CLAUDE_CONFIG_DIR": str(config),
                "TZ": "UTC",
                "HTTP_PROXY": f"http://127.0.0.1:{proxy.port}",
                "HTTPS_PROXY": f"http://127.0.0.1:{proxy.port}",
                "NO_PROXY": "",
                "NODE_EXTRA_CA_CERTS": str(proxy.ca_cert),
            }
            for cmd in (["claude", "--version"], ["claude", "auth", "status"], ["claude", "-p", "/usage"]):
                commands.append(run_command(cmd, claude_env, config))
            traffic = read_traffic(proxy.traffic)
    except ProbeError as failure:
        error = str(failure)
    finally:
        credentials = write_back(real, original, copy)
    if error is None:
        usage = commands[-1]
        if usage["returncode"] != 0:
            error = _failure(usage)
        elif not isinstance(traffic.get("usage"), dict):
            error = "no usage response"
        elif "http_status" in traffic["usage"]:
            error = f"usage HTTP {traffic['usage']['http_status']}"
    return {"tool": "claude", "commands": commands, "responses": traffic, "credentials": credentials, "error": error}


# --- Main ------------------------------------------------------------------------------


def probe(tool: str, extra_path: Sequence[str], home: Path | None = None) -> dict[str, Any]:
    home = home or Path.home()
    env = {**os.environ, "PATH": search_path(extra_path, home, os.environ.get("PATH", "/usr/bin:/bin"))}
    env.pop("SSH_ORIGINAL_COMMAND", None)
    with locked(state_dir(home) / "lock"), tempfile.TemporaryDirectory(prefix="netrecon-ai-usage.") as temp:
        work = Path(temp)
        if tool == "codex":
            return probe_codex(env, work)
        if tool == "agy":
            return probe_agy(env, work)
        return probe_claude(env, home, work)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="netrecon-ai-usage", description="Report an AI CLI's usage for netrecon.")
    parser.add_argument("--path", default="", help="directories to search for the tools first, colon-separated")
    parser.add_argument("tool", nargs="?", help=f"one of {', '.join(TOOLS)} (default: from SSH_ORIGINAL_COMMAND)")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        tool = pick_tool(args.tool, os.environ.get("SSH_ORIGINAL_COMMAND"))
        result = probe(tool, [item for item in args.path.split(":") if item])
    except ProbeError as error:
        print(json.dumps({"error": str(error)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result.get("error") is None else 1


if __name__ == "__main__":
    sys.exit(main())
