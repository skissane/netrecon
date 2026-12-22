import json
import os
import signal
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from netrecon.collector import adb_server
from netrecon.collector.adb_server import AdbServer
from netrecon.collector.tools import ToolError

# Stands in for adb: makes keys, listens as the server, and prints a client command's arguments and environment.
FAKE_ADB = """#!{python} -I
import json, os, pathlib, signal, socket, sys
args = sys.argv[1:]
if args[0] == "keygen":
    pathlib.Path(args[1]).write_text("private")
    pathlib.Path(args[1] + ".pub").write_text("public netrecon@netrecon")
elif args[2:] == ["nodaemon", "server"]:
    home = pathlib.Path(os.environ["HOME"])
    if (home / "broken").exists():
        sys.exit("starting\\ncould not install listener")
    if (home / "deaf").exists():
        import time
        time.sleep(60)
    if (home / "stubborn").exists():
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    print("listening", flush=True)
    listener = socket.create_server(("127.0.0.1", int(args[1])))
    while True:
        listener.accept()[0].close()
else:
    print(json.dumps([args, dict(os.environ)]))
"""


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[AdbServer]:
    script = tmp_path / "bin" / "adb"
    script.parent.mkdir()
    script.write_text(FAKE_ADB.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(script.parent))
    monkeypatch.setenv("ADB_VENDOR_KEYS", "/someone/elses")
    server = AdbServer(tmp_path / "adb")
    yield server
    server.stop()


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_server(server: AdbServer) -> None:
    server.start(timeout=10)
    key = adb_server.key_path(server.home)
    assert _mode(key) == 0o600
    assert _mode(key.with_name("adbkey.pub")) == 0o640
    assert _mode(key.parent) & 0o777 == 0o750

    args, environment = json.loads(server.run("devices", "-l", timeout=10))
    assert args[0] == "-P"
    assert args[2:] == ["devices", "-l"]
    assert environment["HOME"] == str(server.home)
    assert environment["ADB_MDNS_AUTO_CONNECT"] == "0"
    assert "ADB_VENDOR_KEYS" not in environment

    # Still running, so it's kept, and its log emptied.
    process, log = server._process, server._log
    assert process is not None
    assert log is not None
    assert os.fstat(log.fileno()).st_size > 0
    server.start(timeout=10)
    assert server._process is process
    assert os.fstat(log.fileno()).st_size == 0

    # Gone, so there's a new one, with the same key.
    process.kill()
    process.wait()
    key.write_text("kept")
    stale = key.with_name("adb.40001")
    stale.touch()
    server.start(timeout=10)
    assert server._process is not process
    assert key.read_text() == "kept"
    assert not stale.exists()

    second = server._process
    assert second is not None
    server.stop()
    assert second.returncode is not None
    server.stop()


def test_server_exits(server: AdbServer) -> None:
    server.home.mkdir()
    (server.home / "broken").touch()
    with pytest.raises(ToolError, match="^adb server exited with status 1: could not install listener$"):
        server.start(timeout=10)


def test_server_not_listening(server: AdbServer) -> None:
    server.home.mkdir()
    (server.home / "deaf").touch()
    with pytest.raises(ToolError, match="^adb server not listening after 0.2s$"):
        server.start(timeout=0.2)
    assert server._process is None


def test_stop_kills_a_server_that_ignores_sigterm(server: AdbServer, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adb_server, "_STOP_TIMEOUT", 0.2)
    server.home.mkdir()
    (server.home / "stubborn").touch()
    server.start(timeout=10)
    process = server._process
    assert process is not None
    server.stop()
    assert process.returncode == -signal.SIGKILL


def test_adb_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    server = AdbServer(tmp_path / "adb")
    with pytest.raises(ToolError, match="^adb not found$"):
        server.start(timeout=1)
    adb_server.key_path(server.home).touch()
    with pytest.raises(ToolError, match="^adb not found$"):
        server.start(timeout=1)


def test_key_directory_not_writable(tmp_path: Path) -> None:
    (tmp_path / "adb").write_text("a file")
    with pytest.raises(ToolError, match="^adb key: "):
        AdbServer(tmp_path / "adb").start(timeout=1)
