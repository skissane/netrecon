"""Tests for install/ai_usage.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import json
import os
import stat
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from install import ai_usage

CREDENTIALS = {"claudeAiOauth": {"accessToken": "access-1", "refreshToken": "refresh-1", "expiresAt": 1}}
USAGE = {"five_hour": {"utilization": 8.0, "utilization_precise": 7.3, "resets_at": "2026-01-01T16:59:59+00:00"}}


def creds(access: str, refresh: str) -> bytes:
    return json.dumps({"claudeAiOauth": {"accessToken": access, "refreshToken": refresh, "expiresAt": 2}}).encode()


def fake_tool(bin_dir: Path, name: str, script: str) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    path = bin_dir / name
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)


def env_with(bin_dir: Path) -> dict[str, str]:
    return {"PATH": f"{bin_dir}:/usr/bin:/bin"}


# --- Pure helpers ---------------------------------------------------------------


def test_pick_tool() -> None:
    assert ai_usage.pick_tool("agy", None) == "agy"
    assert ai_usage.pick_tool(None, "claude") == "claude"
    assert ai_usage.pick_tool(None, " 'claude' ") == "claude"
    for bad in ("", "claude --evil", "sh", "'unterminated", "claude; id"):
        with pytest.raises(ai_usage.ProbeError, match="^usage: netrecon-ai-usage"):
            ai_usage.pick_tool(None, bad)
    with pytest.raises(ai_usage.ProbeError):
        ai_usage.pick_tool(None, None)
    with pytest.raises(ai_usage.ProbeError):
        ai_usage.pick_tool("bash", None)


def test_search_path(tmp_path: Path) -> None:
    assert ai_usage.search_path(["/opt/a", "/usr/bin"], tmp_path, "/usr/bin:/bin") == os.pathsep.join(
        ["/opt/a", "/usr/bin", str(tmp_path / ".local/bin"), "/bin"]
    )


def test_read_traffic(tmp_path: Path) -> None:
    path = tmp_path / "traffic.jsonl"
    assert ai_usage.read_traffic(path) == {"usage": None, "profile": None}
    lines = [
        {"name": "usage", "status": 200, "body": json.dumps({"old": True})},
        {"name": "usage", "status": 200, "body": json.dumps(USAGE)},
        {"name": "profile", "status": 401, "body": "nope"},
        {"name": "other", "status": 200, "body": "{}"},
    ]
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\nnot json\n")
    assert ai_usage.read_traffic(path) == {"usage": USAGE, "profile": {"http_status": 401, "body": "nope"}}


# --- Credential write-back --------------------------------------------------------


def test_write_back_unchanged(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    real.write_bytes(original)
    copy.write_bytes(original)
    assert ai_usage.write_back(real, original, copy) == {
        "refreshed": False,
        "refresh_token_rotated": False,
        "written_back": False,
    }
    assert real.read_bytes() == original


def test_write_back_refreshed(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    real.write_bytes(original)
    real.chmod(0o600)
    copy.write_bytes(creds("a2", "r2"))
    assert ai_usage.write_back(real, original, copy) == {
        "refreshed": True,
        "refresh_token_rotated": True,
        "written_back": True,
    }
    assert real.read_bytes() == creds("a2", "r2")
    assert stat.S_IMODE(real.stat().st_mode) == 0o600
    assert set(os.listdir(tmp_path)) == {"real", "copy"}


def test_write_back_kept_refresh_token(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    real.write_bytes(original)
    copy.write_bytes(creds("a2", "r1"))
    status = ai_usage.write_back(real, original, copy)
    assert (status["refresh_token_rotated"], status["written_back"]) == (False, True)


def test_write_back_real_changed_meanwhile(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    real.write_bytes(creds("a3", "r3"))
    copy.write_bytes(creds("a2", "r2"))
    assert ai_usage.write_back(real, original, copy)["written_back"] is False
    assert real.read_bytes() == creds("a3", "r3")


def test_write_back_ignores_a_broken_copy(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    real.write_bytes(original)
    copy.write_bytes(b"{}")
    status = ai_usage.write_back(real, original, copy)
    assert (status["refreshed"], status["written_back"]) == (True, False)
    assert real.read_bytes() == original


def test_write_back_after_logout(tmp_path: Path) -> None:
    real, copy = tmp_path / "real", tmp_path / "copy"
    original = creds("a1", "r1")
    copy.write_bytes(creds("a2", "r2"))
    assert ai_usage.write_back(real, original, copy)["written_back"] is False
    assert not real.exists()


def test_mitmdump_exit_reports_log_tail(tmp_path: Path) -> None:
    log = tmp_path / "mitmdump.log"
    log.write_text("starting\nError: address in use\n")
    proc = subprocess.Popen(["sh", "-c", "exit 3"])
    proc.wait()
    with pytest.raises(ai_usage.ProbeError, match="^mitmdump exited 3: Error: address in use$"):
        ai_usage._wait_for_port(1, proc, time.monotonic() + 5, log)


def test_stop_group_kills_children(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    proc = subprocess.Popen(["sh", "-c", f"sleep 60 & echo $! > {pid_file}; wait"], start_new_session=True)
    while not pid_file.exists() or not pid_file.read_text().strip():
        time.sleep(0.05)
    child = int(pid_file.read_text())
    ai_usage._stop_group(proc)
    assert proc.returncode is not None
    # Gone, a zombie waiting for a container's PID 1 to reap it, or dead (X)
    # while it's being reaped.
    ended = (None, "Z", "X")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and process_state(child) not in ended:
        time.sleep(0.05)
    assert process_state(child) in ended


def process_state(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError, ProcessLookupError:
        return None


# --- agy ----------------------------------------------------------------------------


def test_probe_agy(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    fake_tool(
        bin_dir,
        "agy",
        'if [ "$1" = --version ]; then echo 1.4.2; else echo "{\\"status\\": \\"SUCCESS\\", \\"args\\": \\"$*\\"}"; fi',
    )
    result = ai_usage.probe_agy(env_with(bin_dir), tmp_path)
    assert result["error"] is None
    assert [c["cmd"] for c in result["commands"]] == [
        ["agy", "--version"],
        ["agy", "--output-format", "json", "-p", "/usage"],
    ]
    assert result["commands"][0]["stdout"] == "1.4.2\n"
    assert json.loads(result["commands"][1]["stdout"])["args"] == "--output-format json -p /usage"


def test_probe_agy_failures(tmp_path: Path) -> None:
    result = ai_usage.probe_agy(env_with(tmp_path / "empty"), tmp_path)
    assert result["error"] == "agy --output-format json: agy: not found"
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir, "agy", "echo oops >&2; exit 3")
    result = ai_usage.probe_agy(env_with(bin_dir), tmp_path)
    assert result["error"] == "agy --output-format json: exit 3"
    assert result["commands"][1]["stderr"] == "oops\n"


def test_run_command_timeout(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir, "slow", "sleep 5")
    entry = ai_usage.run_command(["slow"], env_with(bin_dir), tmp_path, timeout=0.2)
    assert (entry["returncode"], entry["stderr"]) == (None, "timed out after 0.2s")


# --- claude --------------------------------------------------------------------------


# A fake claude: records its environment, writes a usage response where the proxy
# would, and optionally refreshes its token in CLAUDE_CONFIG_DIR.
FAKE_CLAUDE = """\
case "$*" in
  --version) echo "2.1.300 (Claude Code)" ;;
  "auth status") echo '{"loggedIn": true, "email": "alice@example.com"}' ;;
  "-p /usage")
    env > "$CLAUDE_CONFIG_DIR/../env.txt"
    printf '%s\\n' "$FAKE_TRAFFIC" >> "$TRAFFIC_FILE"
    if [ -n "$FAKE_REFRESH" ]; then printf '%s' "$FAKE_REFRESH" > "$CLAUDE_CONFIG_DIR/.credentials.json"; fi
    echo "Current session: 8% used"
    exit "${FAKE_EXIT:-0}" ;;
esac
"""


@pytest.fixture
def claude_home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_bytes(creds("a1", "r1"))
    fake_tool(tmp_path / "bin", "claude", FAKE_CLAUDE)
    return home


def fake_proxy(confdir: Path, work: Path, env: dict[str, str]) -> contextlib.AbstractContextManager[ai_usage.Proxy]:
    @contextlib.contextmanager
    def proxy() -> Iterator[ai_usage.Proxy]:
        ca = confdir / "mitmproxy-ca-cert.pem"
        confdir.mkdir(parents=True, exist_ok=True)
        ca.write_text("fake CA")
        yield ai_usage.Proxy(port=8999, ca_cert=ca, traffic=work / "traffic.jsonl")

    return proxy()


def claude_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    traffic = {"name": "usage", "status": 200, "body": json.dumps(USAGE)}
    return {
        **env_with(tmp_path / "bin"),
        "TRAFFIC_FILE": str(tmp_path / "work" / "traffic.jsonl"),
        "FAKE_TRAFFIC": json.dumps(traffic),
        **extra,
    }


def probe_claude(tmp_path: Path, home: Path, **extra: str) -> dict[str, object]:
    work = tmp_path / "work"
    work.mkdir()
    return ai_usage.probe_claude(claude_env(tmp_path, **extra), home, work, start_proxy=fake_proxy)


def test_probe_claude(tmp_path: Path, claude_home: Path) -> None:
    result = probe_claude(tmp_path, claude_home)
    assert result["error"] is None
    commands = result["commands"]
    assert isinstance(commands, list)
    assert [c["cmd"] for c in commands] == [
        ["claude", "--version"],
        ["claude", "auth", "status"],
        ["claude", "-p", "/usage"],
    ]
    assert result["responses"] == {"usage": USAGE, "profile": None}
    assert result["credentials"] == {"refreshed": False, "refresh_token_rotated": False, "written_back": False}
    env = dict(line.split("=", 1) for line in (tmp_path / "work" / "env.txt").read_text().splitlines() if "=" in line)
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:8999"
    assert env["NODE_EXTRA_CA_CERTS"] == str(ai_usage.state_dir(claude_home) / "mitmproxy" / "mitmproxy-ca-cert.pem")
    assert env["TZ"] == "UTC"
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "work" / "claude")
    assert "access-1" not in json.dumps(result)
    assert "a1" not in json.dumps(result["credentials"])


def test_probe_claude_writes_refreshed_token_back(tmp_path: Path, claude_home: Path) -> None:
    result = probe_claude(tmp_path, claude_home, FAKE_REFRESH=creds("a2", "r2").decode())
    assert result["credentials"] == {"refreshed": True, "refresh_token_rotated": True, "written_back": True}
    assert (claude_home / ".claude" / ".credentials.json").read_bytes() == creds("a2", "r2")
    assert "r2" not in json.dumps(result)


def test_probe_claude_usage_failed(tmp_path: Path, claude_home: Path) -> None:
    result = probe_claude(tmp_path, claude_home, FAKE_EXIT="2")
    assert result["error"] == "claude -p /usage: exit 2"


def test_probe_claude_no_usage_response(tmp_path: Path, claude_home: Path) -> None:
    result = probe_claude(tmp_path, claude_home, FAKE_TRAFFIC="")
    assert result["error"] == "no usage response"


def test_probe_claude_usage_http_error(tmp_path: Path, claude_home: Path) -> None:
    traffic = json.dumps({"name": "usage", "status": 429, "body": "slow down"})
    result = probe_claude(tmp_path, claude_home, FAKE_TRAFFIC=traffic)
    assert result["error"] == "usage HTTP 429"


def test_probe_claude_proxy_failed(tmp_path: Path, claude_home: Path) -> None:
    def broken(confdir: Path, work: Path, env: dict[str, str]) -> contextlib.AbstractContextManager[ai_usage.Proxy]:
        raise ai_usage.ProbeError("uvx: not found")

    work = tmp_path / "work"
    work.mkdir()
    result = ai_usage.probe_claude(claude_env(tmp_path), claude_home, work, start_proxy=broken)
    assert result["error"] == "uvx: not found"
    assert result["commands"] == []


def test_probe_claude_without_credentials(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    with pytest.raises(ai_usage.ProbeError, match=r"\.credentials\.json: "):
        ai_usage.probe_claude(claude_env(tmp_path), tmp_path / "nobody", work, start_proxy=fake_proxy)


# --- Main ------------------------------------------------------------------------------


def test_main_rejects_other_commands(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "cat ~/.claude/.credentials.json")
    assert ai_usage.main([]) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "usage: netrecon-ai-usage {agy,claude,codex}"}


def test_main_agy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    bin_dir = tmp_path / "bin"
    fake_tool(bin_dir, "agy", 'echo \'{"status": "SUCCESS"}\'')
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", "agy")
    assert ai_usage.main(["--path", str(bin_dir)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert (result["tool"], result["error"]) == ("agy", None)
    assert (ai_usage.state_dir(tmp_path / "home") / "lock").exists()


def test_lock_refuses_a_second_probe(tmp_path: Path) -> None:
    lock = tmp_path / "state" / "lock"
    with ai_usage.locked(lock):
        with pytest.raises(ai_usage.ProbeError, match="^busy$"), ai_usage.locked(lock):
            pass


def test_codex_session(tmp_path: Path) -> None:
    fake_tool(
        tmp_path,
        "codex",
        """
if [ "$1" = --version ]; then echo codex-cli 1.2.3; exit; fi
[ "$1" = app-server ] || exit 1
read -r init
head -c 200000 /dev/zero >&2
printf '{"id":1,"result":{}}\\n{"meth'
read -r ready
read -r limits
echo 'od":"notice"}'
case "$limits" in *account/rateLimits/read*) ;; *) exit 1;; esac
echo
echo '{"method":"notice"}'
printf '{"id":2,'
sleep 0.02
echo '"result":{"rateLimits":{"primary":{"usedPercent":0}}}}'
read -r account
echo '{"id":3,"result":{"account":{"planType":"plus"}}}'
read -r usage
echo '{"id":4,"error":{"code":-32601}}'
read -r done
""",
    )
    report = ai_usage.probe("codex", [str(tmp_path)], tmp_path)
    assert report["error"] is None
    assert report["responses"] == {
        "limits": {"rateLimits": {"primary": {"usedPercent": 0}}},
        "account": {"account": {"planType": "plus"}},
    }


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("exit 1", "closed"),
        ("head -c 300000 /dev/zero", "oversized response to initialize"),
        (
            """echo '{"id":1,"error":{"code":-1,"message":"Sign in"}}'""",
            "codex app-server: initialize failed (-1, Sign in)",
        ),
        ("echo invalid", "Expecting value"),
        ('echo \'{"id":1,"error":{}}\'', "initialize failed"),
        ('echo \'{"id":1,"error":"no"}\'', "initialize failed"),
        ("while true; do echo '{}'; sleep 0.02; done", "timeout"),
    ],
)
def test_codex_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str, message: str) -> None:
    fake_tool(tmp_path, "codex", '[ "$1" = --version ] && exit 0\nread -r init\n' + script)
    monkeypatch.setattr(ai_usage, "CODEX_TIMEOUT", 0.3)
    assert message in ai_usage.probe("codex", [str(tmp_path)], tmp_path)["error"]
