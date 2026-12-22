"""netrecon's own adb server and key, for sources that talk to Android devices.

The server is a child process of the collector, listening on loopback in the
collector's network namespace on a free port rather than adb's usual 5037, so
netrecon never shares a server, or a key, with anyone else using adb. Anything
that can reach the port can use the server, which is why it isn't on a network.

The key pair is where adb looks for it, ``.android/adbkey`` under the server's
``HOME`` in the data directory. As with ``sshkey.py``, only the collector can
read the private key, and the group can read the public one.
"""

import atexit
import base64
import hashlib
import logging
import os
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import IO

from netrecon.collector import sshkey
from netrecon.collector.tools import ToolError, run_tool

logger = logging.getLogger(__name__)

_KEYGEN_TIMEOUT = 10.0
_POLL = 0.05
_STOP_TIMEOUT = 2.0


def key_path(home: Path) -> Path:
    """The private key; the public one is beside it with ``.pub`` added."""
    return home / ".android" / "adbkey"


def environment(home: Path) -> dict[str, str]:
    """What adb runs with: nothing inherited but ``PATH``, so no setting of the user's applies."""
    return {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(home),
        # Named in the key's comment, which devices list it under.
        "LOGNAME": "netrecon",
        "HOSTNAME": "netrecon",
        # Connect only to what netrecon asks for: nothing found over mDNS, and no local emulators.
        "ADB_MDNS_AUTO_CONNECT": "0",
        "ADB_LOCAL_TRANSPORT_MAX_PORT": "5553",
    }


def ensure_key(home: Path) -> bool:
    """Create the key pair if the private key doesn't exist; True if it did now."""
    private = key_path(home)
    # The group needs to get to the public key.
    home.mkdir(mode=0o750, exist_ok=True)
    private.parent.mkdir(mode=0o750, exist_ok=True)
    if private.exists():
        return False
    run_tool(["adb", "keygen", str(private)], timeout=_KEYGEN_TIMEOUT, env=environment(home))
    private.chmod(sshkey.PRIVATE_MODE)
    sshkey.public_key_path(private).chmod(sshkey.PUBLIC_MODE)
    return True


def key_fingerprint(home: Path) -> str | None:
    """The public key's fingerprint as devices show it when asking to allow debugging, or None if there's no key yet.

    Raises OSError or ValueError if the key can't be read."""
    line = sshkey.read_public_key(key_path(home))
    if line is None:
        return None
    digest = hashlib.md5(base64.b64decode(line.split()[0], validate=True), usedforsecurity=False)
    return digest.digest().hex(":").upper()


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


class AdbServer:
    """An adb server running as a child process, and the client commands sent to it."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self._lock = threading.Lock()
        self._process: subprocess.Popen[bytes] | None = None
        self._log: IO[bytes] | None = None
        self._port = 0

    def start(self, *, timeout: float) -> None:
        """Start the server, creating the key first if needed, unless it's running. Raises ToolError if it can't."""
        with self._lock:
            if self._process is not None and self._process.poll() is None:
                assert self._log is not None
                # adb logs every connection; only a failed start needs the log.
                self._log.truncate(0)
                return
            self._stop()
            try:
                if ensure_key(self.home):
                    logger.info("Created adb key %s", key_path(self.home))
                # adb leaves a file per port it has listened on.
                for stale in key_path(self.home).parent.glob("adb.[0-9]*"):
                    stale.unlink(missing_ok=True)
            except OSError as e:
                raise ToolError(f"adb key: {e}") from e
            self._start(timeout)

    def _start(self, timeout: float) -> None:
        self._port = _free_port()
        # Opened for appending, so adb carries on from the start after a truncate.
        self._log = tempfile.TemporaryFile("a+b")
        try:
            self._process = subprocess.Popen(
                ["adb", "-P", str(self._port), "nodaemon", "server"],
                env=environment(self.home),
                stdin=subprocess.DEVNULL,
                stdout=self._log,
                stderr=self._log,
            )
        except OSError as e:
            self._stop()
            raise ToolError("adb not found" if isinstance(e, FileNotFoundError) else f"adb server: {e}") from e
        atexit.register(self.stop)
        deadline = time.monotonic() + timeout
        while True:
            returncode = self._process.poll()
            if returncode is not None:
                error = f"adb server exited with status {returncode}: {self._last_log_line()}"
                self._stop()
                raise ToolError(error)
            try:
                socket.create_connection(("127.0.0.1", self._port), timeout=1).close()
            except OSError:
                if time.monotonic() >= deadline:
                    self._stop()
                    raise ToolError(f"adb server not listening after {timeout:g}s") from None
                time.sleep(_POLL)
            else:
                return

    def _last_log_line(self) -> str:
        assert self._log is not None
        self._log.seek(0)
        lines = self._log.read().decode(errors="replace").strip().splitlines()
        return lines[-1] if lines else ""

    def stop(self) -> None:
        """Stop the server if it's running, dropping its connections."""
        with self._lock:
            self._stop()

    def _stop(self) -> None:
        if self._process is not None:
            atexit.unregister(self.stop)
            self._process.terminate()
            try:
                self._process.wait(timeout=_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
            self._process = None
        if self._log is not None:
            self._log.close()
            self._log = None

    def run(self, *args: str, timeout: float) -> str:
        """Run an adb client command against the server and return its output. Raises ToolError if it fails."""
        return run_tool(["adb", "-P", str(self._port), *args], timeout=timeout, env=environment(self.home))
