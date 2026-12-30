"""Tests for install/upgrade.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import email.message
import io
import json
import os
import re
import subprocess
import sys
import urllib.error
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import override
from unittest import mock

import pytest

from install import upgrade

OLD_COMMIT = "0123456789abcdef0123456789abcdef01234567"
NEW_COMMIT = "fedcba9876543210fedcba9876543210fedcba98"
MASTER_URL = "https://api.github.com/repos/skissane/netrecon/commits/master"
TOKEN_URL = "https://ghcr.io/token?service=ghcr.io&scope=repository%3Askissane%2Fnetrecon%3Apull"


def manifest_url(commit: str) -> str:
    return f"https://ghcr.io/v2/skissane/netrecon/manifests/sha-{commit}"


def install_release(opt: Path, commit: str) -> Path:
    """Make ``opt/releases/<commit>`` and point ``opt/current`` at it; returns the link."""
    release = opt / "releases" / commit
    (release / "install").mkdir(parents=True, exist_ok=True)
    current = opt / "current"
    current.unlink(missing_ok=True)
    current.symlink_to(release)
    return current


class FakeSystem(upgrade.System):
    """A host with canned HTTP answers and a fake installer runner."""

    def __init__(
        self,
        *,
        root: bool = True,
        responses: Mapping[str, tuple[int, bytes]] | None = None,
        installer_rc: int = 0,
        locked: bool = False,
        logged_handler: Callable[[list[str], Path, bool], int] | None = None,
        phase_markers: Sequence[str] = (),
    ) -> None:
        self.root = root
        self.responses = (
            {
                MASTER_URL: (200, f"{NEW_COMMIT}\n".encode()),
                TOKEN_URL: (200, b'{"token": "anonymous"}'),
                manifest_url(NEW_COMMIT): (200, b""),
            }
            if responses is None
            else dict(responses)
        )
        self.installer_rc = installer_rc
        self.locked = locked
        self.logged_handler = logged_handler
        # The phases the first logged command marks.
        self.phase_markers = list(phase_markers)
        self._now = datetime(2026, 12, 11, 6, 0, 0, tzinfo=UTC)
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.installer_calls: list[tuple[Path, list[str]]] = []
        self.logged_calls: list[tuple[list[str], Path, bool]] = []
        self.written_statuses: list[dict[str, object]] = []

    @override
    def is_root(self) -> bool:
        return self.root

    @override
    def now(self) -> datetime:
        current = self._now
        self._now = current + timedelta(seconds=10)
        return current

    @override
    def http(self, method: str, url: str, headers: Mapping[str, str]) -> tuple[int, bytes]:
        self.requests.append((method, url, dict(headers)))
        if url not in self.responses:
            raise upgrade.UpgradeError(f"{url}: no answer")
        return self.responses[url]

    @override
    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        self.installer_calls.append((script, list(args)))
        return self.installer_rc

    @override
    @contextlib.contextmanager
    def try_lock(self, path: Path) -> Iterator[bool]:
        yield not self.locked

    @override
    def write_file(self, path: Path, text: str, mode: int) -> None:
        super().write_file(path, text, mode)
        if path.name == upgrade.STATUS_FILE:
            self.written_statuses.append(json.loads(text))

    @override
    def run_logged(
        self,
        command: Sequence[str],
        log_path: Path,
        *,
        append: bool = False,
        on_phase: Callable[[str], None] | None = None,
    ) -> int:
        cmd = list(command)
        self.logged_calls.append((cmd, log_path, append))
        if on_phase is not None:
            for name in self.phase_markers:
                on_phase(name)
            self.phase_markers = []
        if self.logged_handler is not None:
            return self.logged_handler(cmd, log_path, append)
        return 0


def run_main(system: upgrade.System, tmp_path: Path, *args: str) -> tuple[int, str, str]:
    """Run netrecon-upgrade from the release ``tmp_path/opt/current`` links to (if any)."""
    stdout, stderr = io.StringIO(), io.StringIO()
    current = tmp_path / "opt" / "current"
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = upgrade.main(list(args), system, release_dir=current, current=current)
    return status, stdout.getvalue(), stderr.getvalue()


def image_arg(commit: str) -> str:
    return f"--image=ghcr.io/skissane/netrecon:sha-{commit}"


# --- Upgrading -----------------------------------------------------------------------------------------------------


def test_installs_masters_head_and_forwards_args(tmp_path: Path) -> None:
    install_release(tmp_path / "opt", OLD_COMMIT)
    system = FakeSystem()
    status, stdout, stderr = run_main(system, tmp_path, "--reconfigure", "--ip-range", "192.0.2.200/29")
    assert (status, stdout, stderr) == (0, "", "")
    assert [(method, url) for method, url, _ in system.requests] == [
        ("GET", MASTER_URL),
        ("GET", TOKEN_URL),
        ("HEAD", manifest_url(NEW_COMMIT)),
    ]
    assert system.requests[0][2]["Accept"] == "application/vnd.github.sha"
    assert system.requests[2][2]["Authorization"] == "Bearer anonymous"
    # The current release's install.py, which installs the new commit's release.
    assert system.installer_calls == [
        (
            tmp_path / "opt" / "current" / "install" / "install.py",
            [image_arg(NEW_COMMIT), "--reconfigure", "--ip-range", "192.0.2.200/29"],
        )
    ]


def test_installer_status_is_the_exit_status(tmp_path: Path) -> None:
    status, _, _ = run_main(FakeSystem(installer_rc=3), tmp_path)
    assert status == 3


def test_target_skips_github(tmp_path: Path) -> None:
    system = FakeSystem(responses={})
    status, _, stderr = run_main(system, tmp_path, "--target", OLD_COMMIT)
    assert (status, stderr) == (0, "")
    assert system.requests == []
    assert system.installer_calls[0][1] == [image_arg(OLD_COMMIT)]


def test_dry_run_works_without_root(tmp_path: Path) -> None:
    system = FakeSystem(root=False)
    status, _, stderr = run_main(system, tmp_path, "--dry-run")
    assert (status, stderr) == (0, "")
    assert system.installer_calls[0][1] == [image_arg(NEW_COMMIT), "--dry-run"]


@pytest.mark.parametrize(
    ("system", "args", "message"),
    [
        (FakeSystem(root=False), [], "must be run as root (use sudo)"),
        (FakeSystem(), ["--build"], "--build: use --target"),
        (FakeSystem(), ["--image=ghcr.io/skissane/netrecon:sha-1", "--build"], "--build, --image: use --target"),
        (FakeSystem(), ["--target=abc1234"], "--target: abc1234: not a full commit SHA"),
        (FakeSystem(), ["--target", "F" * 40], f"--target: {'F' * 40}: not a full commit SHA"),
        (
            FakeSystem(responses={MASTER_URL: (200, b"{}"), TOKEN_URL: (200, b'{"token": "t"}')}),
            [],
            "api.github.com: master's head: HTTP 200",
        ),
        (FakeSystem(responses={MASTER_URL: (403, b"")}), [], "api.github.com: master's head: HTTP 403"),
        (
            FakeSystem(responses={MASTER_URL: (200, NEW_COMMIT.encode()), TOKEN_URL: (401, b"")}),
            [],
            "ghcr.io: pull token: HTTP 401",
        ),
        (
            FakeSystem(responses={MASTER_URL: (200, NEW_COMMIT.encode()), TOKEN_URL: (200, b"[]")}),
            [],
            "ghcr.io: pull token: HTTP 200",
        ),
        (
            FakeSystem(
                responses={
                    MASTER_URL: (200, NEW_COMMIT.encode()),
                    TOKEN_URL: (200, b'{"token": "t"}'),
                    manifest_url(NEW_COMMIT): (404, b""),
                }
            ),
            [],
            "sha-fedcba9: image not published yet",
        ),
        (
            FakeSystem(
                responses={
                    MASTER_URL: (200, NEW_COMMIT.encode()),
                    TOKEN_URL: (200, b'{"token": "t"}'),
                    manifest_url(NEW_COMMIT): (500, b""),
                }
            ),
            [],
            "ghcr.io: sha-fedcba9: HTTP 500",
        ),
    ],
)
def test_refusals(tmp_path: Path, system: FakeSystem, args: list[str], message: str) -> None:
    status, stdout, stderr = run_main(system, tmp_path, *args)
    assert (status, stdout) == (1, "")
    assert stderr == f"netrecon-upgrade: error: {message}\n"
    assert system.installer_calls == []


def test_parse_args_keeps_install_py_options() -> None:
    args, rest = upgrade.parse_args(["--dry-run", "--reconfigure", "--ip-range", "192.0.2.200/29"])
    assert args.dry_run is True
    assert rest == ["--reconfigure", "--ip-range", "192.0.2.200/29"]
    # No abbreviations, which could swallow one of install.py's options.
    _, rest = upgrade.parse_args(["--targ", OLD_COMMIT])
    assert rest == ["--targ", OLD_COMMIT]


def test_system_http(tmp_path: Path) -> None:
    class Response(io.BytesIO):
        status = 200

    system = upgrade.System()
    with mock.patch("urllib.request.urlopen", return_value=Response(b"x" * 100_000)) as urlopen:
        status, body = system.http("GET", "https://api.github.com/x", {"Accept": "a"})
    assert (status, len(body)) == (200, upgrade.MAX_RESPONSE_BYTES)
    request = urlopen.call_args.args[0]
    assert (request.get_method(), request.get_header("Accept"), request.get_header("User-agent")) == (
        "GET",
        "a",
        "netrecon-upgrade",
    )

    error = urllib.error.HTTPError("https://ghcr.io/x", 404, "Not Found", email.message.Message(), io.BytesIO(b"gone"))
    with mock.patch("urllib.request.urlopen", side_effect=error):
        assert system.http("HEAD", "https://ghcr.io/x", {}) == (404, b"")

    with (
        mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("no route")),
        pytest.raises(upgrade.UpgradeError, match="^ghcr.io: no route$"),
    ):
        system.http("GET", "https://ghcr.io/x", {})


def test_system_run_installer_and_say(tmp_path: Path) -> None:
    system = upgrade.System()
    script = tmp_path / "fake_install.py"
    script.write_text("import sys; sys.exit(0 if sys.argv[1:] == ['--check'] else 1)\n")
    assert system.run_installer(script, ["--check"]) == 0
    assert system.run_installer(script, []) == 1
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        system.say("hello")
    assert stdout.getvalue() == "hello\n"


def test_runs_on_the_hosts_python() -> None:
    """The script runs as a program, with no third-party imports."""
    script = Path(upgrade.__file__)
    assert os.access(script, os.X_OK)
    result = subprocess.run([sys.executable, "-I", str(script), "--help"], capture_output=True, text=True, check=True)
    assert "--dry-run" in result.stdout
    assert "install.py options" in result.stdout


# --- Preflight and status.json -------------------------------------------------------------------------------------


def test_installed_commit(tmp_path: Path) -> None:
    current = tmp_path / "opt" / "current"
    assert upgrade.installed_commit(current) is None
    install_release(tmp_path / "opt", OLD_COMMIT)
    assert upgrade.installed_commit(current) == OLD_COMMIT
    # Not a release.
    current.unlink()
    current.symlink_to(tmp_path)
    assert upgrade.installed_commit(current) is None


def test_check_preflight(tmp_path: Path) -> None:
    current = install_release(tmp_path / "opt", OLD_COMMIT)
    assert upgrade.check_preflight(FakeSystem(), current) == upgrade.Preflight(
        ok=True, head=OLD_COMMIT, reason=None, checked_at="2026-12-11T06:00:00+00:00"
    )
    current.unlink()
    assert upgrade.check_preflight(FakeSystem(), current) == upgrade.Preflight(
        ok=False, head=None, reason=f"{current}: no release installed", checked_at="2026-12-11T06:00:00+00:00"
    )


def test_init_status_creates_refreshes_and_preserves_running(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    status_path = upgrade_dir / "status.json"
    current = install_release(tmp_path / "opt", OLD_COMMIT)

    # Missing file -> fresh idle status.
    status, stdout, stderr = run_main(FakeSystem(), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stdout, stderr) == (0, "", "")
    assert (status_path.stat().st_mode & 0o7777) == 0o644
    data = json.loads(status_path.read_text())
    assert data == {
        "state": "idle",
        "from_sha": None,
        "to_sha": None,
        "started_at": None,
        "finished_at": None,
        "exit_code": None,
        "preflight": {"ok": True, "head": OLD_COMMIT, "reason": None, "checked_at": "2026-12-11T06:00:00+00:00"},
        "phases": [],
    }

    # Existing ok status, as an upgrade from a checkout left it -> keeps the run, refreshes the preflight.
    previous = {
        "state": "ok",
        "from_sha": OLD_COMMIT,
        "to_sha": NEW_COMMIT,
        "started_at": "2026-12-10T01:00:00+00:00",
        "finished_at": "2026-12-10T01:02:00+00:00",
        "exit_code": 0,
        "preflight": {"ok": True, "branch": "master", "dirty": False, "head": NEW_COMMIT},
        "phases": [{"name": "git", "started_at": "2026-12-10T01:00:01+00:00", "seconds": 2.0}],
    }
    status_path.write_text(json.dumps(previous))
    current.unlink()
    status, _, stderr = run_main(FakeSystem(), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    refreshed = json.loads(status_path.read_text())
    assert {key: refreshed[key] for key in previous if key != "preflight"} == {
        key: value for key, value in previous.items() if key != "preflight"
    }
    assert refreshed["preflight"] == {
        "ok": False,
        "head": None,
        "reason": f"{current}: no release installed",
        "checked_at": "2026-12-11T06:00:00+00:00",
    }

    # Running status with the lock held -> untouched.
    running_text = json.dumps({"state": "running", "from_sha": OLD_COMMIT, "started_at": "2026-12-10T01:00:00+00:00"})
    status_path.write_text(running_text)
    status, _, stderr = run_main(FakeSystem(locked=True), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    assert status_path.read_text() == running_text

    # Running status with the lock free -> interrupted, so failed.
    status, _, stderr = run_main(FakeSystem(), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    interrupted = json.loads(status_path.read_text())
    assert interrupted["state"] == "failed"
    assert interrupted["from_sha"] == OLD_COMMIT
    assert interrupted["started_at"] == "2026-12-10T01:00:00+00:00"
    assert interrupted["finished_at"] is None
    assert interrupted["exit_code"] is None

    # Corrupt JSON -> overwritten with fresh idle status.
    install_release(tmp_path / "opt", OLD_COMMIT)
    status_path.write_text("{not json")
    status, _, stderr = run_main(FakeSystem(), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    recovered = json.loads(status_path.read_text())
    assert recovered["state"] == "idle"
    assert recovered["preflight"]["ok"] is True


# --- The upgrade service -------------------------------------------------------------------------------------------


def service(system: FakeSystem, tmp_path: Path, *args: str) -> tuple[int, str, str]:
    return run_main(
        system,
        tmp_path,
        "--service",
        "--upgrade-dir",
        str(tmp_path / "upgrade"),
        "--upgrade-script",
        str(tmp_path / "netrecon-upgrade"),
        *args,
    )


def upgrades_to(opt: Path, commit: str, status: int = 0) -> Callable[[list[str], Path, bool], int]:
    """A logged command that, the first time, installs ``commit``'s release."""

    def handler(cmd: list[str], log: Path, append: bool) -> int:
        if not append:
            install_release(opt, commit)
        return status

    return handler


def test_service_happy_path(tmp_path: Path) -> None:
    opt = tmp_path / "opt"
    install_release(opt, OLD_COMMIT)
    system = FakeSystem(logged_handler=upgrades_to(opt, NEW_COMMIT), phase_markers=["target", "release"])
    status, stdout, stderr = service(system, tmp_path)
    assert (status, stdout, stderr) == (0, "", "")
    log_path = tmp_path / "upgrade" / "upgrade.log"
    assert system.logged_calls == [
        ([str(tmp_path / "netrecon-upgrade")], log_path, False),
        # The new release's.
        ([sys.executable, str(opt / "current" / "install" / "install.py"), "--check"], log_path, True),
    ]
    # Running, then once as each phase starts, then finished.
    assert [status["state"] for status in system.written_statuses] == ["running"] * 4 + ["ok"]
    assert system.written_statuses[0]["from_sha"] == OLD_COMMIT
    assert system.written_statuses[0]["to_sha"] is None
    assert system.written_statuses[0]["finished_at"] is None
    assert system.written_statuses[0]["exit_code"] is None
    assert system.written_statuses[0]["phases"] == []
    assert system.written_statuses[2]["phases"] == [
        {"name": "target", "started_at": "2026-12-11T06:00:20+00:00", "seconds": 10.0},
        {"name": "release", "started_at": "2026-12-11T06:00:30+00:00", "seconds": None},
    ]

    final = json.loads((tmp_path / "upgrade" / "status.json").read_text())
    assert final["state"] == "ok"
    assert final["from_sha"] == OLD_COMMIT
    assert final["to_sha"] == NEW_COMMIT
    assert final["started_at"] == "2026-12-11T06:00:10+00:00"
    assert final["finished_at"] == "2026-12-11T06:01:00+00:00"
    assert final["exit_code"] == 0
    assert final["preflight"]["ok"] is True
    assert final["preflight"]["head"] == NEW_COMMIT
    assert final["phases"] == [
        {"name": "target", "started_at": "2026-12-11T06:00:20+00:00", "seconds": 10.0},
        {"name": "release", "started_at": "2026-12-11T06:00:30+00:00", "seconds": 10.0},
        {"name": "check", "started_at": "2026-12-11T06:00:40+00:00", "seconds": 20.0},
    ]


def test_service_upgrade_failure_skips_check(tmp_path: Path) -> None:
    install_release(tmp_path / "opt", OLD_COMMIT)
    system = FakeSystem(logged_handler=lambda cmd, log, append: 2)
    status, _, stderr = service(system, tmp_path)
    assert (status, stderr) == (2, "")
    assert len(system.logged_calls) == 1
    final = json.loads((tmp_path / "upgrade" / "status.json").read_text())
    assert final["state"] == "failed"
    assert final["exit_code"] == 2
    assert final["to_sha"] == OLD_COMMIT
    assert final["finished_at"] is not None


def test_service_check_failure_marks_failed(tmp_path: Path) -> None:
    opt = tmp_path / "opt"
    install_release(opt, OLD_COMMIT)
    results = iter([0, 1])
    install_new = upgrades_to(opt, NEW_COMMIT)

    def handler(cmd: list[str], log: Path, append: bool) -> int:
        install_new(cmd, log, append)
        return next(results)

    system = FakeSystem(logged_handler=handler)
    status, _, stderr = service(system, tmp_path)
    assert (status, stderr) == (1, "")
    assert len(system.logged_calls) == 2
    final = json.loads((tmp_path / "upgrade" / "status.json").read_text())
    assert final["state"] == "failed"
    assert final["from_sha"] == OLD_COMMIT
    assert final["to_sha"] == NEW_COMMIT
    assert final["exit_code"] == 1


def test_service_ignores_concurrent_request(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    upgrade_dir.mkdir()
    status_path = upgrade_dir / "status.json"
    log_path = upgrade_dir / "upgrade.log"
    status_path.write_text('{"state": "running"}\n')
    log_path.write_text("in progress\n")

    system = FakeSystem(locked=True)
    status, stdout, stderr = run_main(system, tmp_path, "--service", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    assert "already running" in stdout
    assert system.logged_calls == []
    assert status_path.read_text() == '{"state": "running"}\n'
    assert log_path.read_text() == "in progress\n"


def test_service_exception_still_writes_failed_status(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"

    def explode(cmd: list[str], log: Path, append: bool) -> int:
        if not append:
            return 0
        raise RuntimeError("boom")

    system = FakeSystem(logged_handler=explode)
    with pytest.raises(RuntimeError, match="boom"):
        run_main(system, tmp_path, "--service", "--upgrade-dir", str(upgrade_dir))
    final = json.loads((upgrade_dir / "status.json").read_text())
    assert final["state"] == "failed"
    assert final["exit_code"] == 1
    assert final["finished_at"] is not None


@pytest.mark.parametrize(
    ("request_text", "expected"),
    [
        (json.dumps({"target_sha": NEW_COMMIT}), ["--target", NEW_COMMIT]),
        (json.dumps({"target_sha": "abc1234"}), []),
        (json.dumps({"target_sha": "--build"}), []),
        (json.dumps([NEW_COMMIT]), []),
        ("", []),
        (None, []),
    ],
)
def test_service_passes_requests_target(tmp_path: Path, request_text: str | None, expected: list[str]) -> None:
    upgrade_dir = tmp_path / "upgrade"
    upgrade_dir.mkdir()
    if request_text is not None:
        (upgrade_dir / "request").write_text(request_text)
    system = FakeSystem()
    status, _, _ = service(system, tmp_path)
    assert status == 0
    assert system.logged_calls[0][0] == [str(tmp_path / "netrecon-upgrade"), *expected]


@pytest.mark.parametrize(
    ("system", "args", "message"),
    [
        (FakeSystem(root=False), ["--service"], "must be run as root"),
        (FakeSystem(), ["--service", "--build"], "--service takes only --upgrade-dir and --upgrade-script"),
        (FakeSystem(), ["--service", "--dry-run"], "--service takes only --upgrade-dir and --upgrade-script"),
        (FakeSystem(), ["--service", "--target", NEW_COMMIT], "--service takes only"),
        (FakeSystem(), ["--init-status", "--build"], "--init-status takes only --upgrade-dir"),
        (FakeSystem(), ["--init-status", "--dry-run"], "--init-status takes only --upgrade-dir"),
        (FakeSystem(), ["--init-status", "--upgrade-script", "/x"], "--init-status takes only --upgrade-dir"),
        (FakeSystem(), ["--init-status", "--target", NEW_COMMIT], "--init-status takes only"),
        (FakeSystem(), ["--upgrade-dir", "/x"], "--upgrade-dir and --upgrade-script need --service or --init-status"),
        (
            FakeSystem(),
            ["--upgrade-script", "/x"],
            "--upgrade-dir and --upgrade-script need --service or --init-status",
        ),
    ],
)
def test_service_and_init_status_argument_errors(
    tmp_path: Path, system: FakeSystem, args: list[str], message: str
) -> None:
    status, stdout, stderr = run_main(system, tmp_path, *args)
    assert (status, stdout) == (1, "")
    assert message in stderr


def test_system_lock_write_and_run_logged(tmp_path: Path) -> None:
    system = upgrade.System()
    assert system.now().tzinfo is UTC

    # Atomic write_file and read_text.
    status_path = tmp_path / "upgrade" / "status.json"
    assert system.read_text(status_path) is None
    system.write_file(status_path, '{"state": "idle"}\n', 0o644)
    assert system.read_text(status_path) == '{"state": "idle"}\n'
    assert (status_path.stat().st_mode & 0o7777) == 0o644
    assert [child.name for child in status_path.parent.iterdir()] == ["status.json"]

    # Real flock contention.
    lock_path = tmp_path / "upgrade" / ".lock"
    with system.try_lock(lock_path) as first:
        assert first is True
        assert (lock_path.stat().st_mode & 0o7777) == 0o600
        with system.try_lock(lock_path) as second:
            assert second is False
    with system.try_lock(lock_path) as after_release:
        assert after_release is True

    # Real run_logged: truncate, append, stderr capture, and missing command.
    log_path = tmp_path / "upgrade" / "upgrade.log"
    rc1 = system.run_logged(
        [sys.executable, "-c", "import sys; print('out1'); print('err1', file=sys.stderr)"],
        log_path,
        append=False,
    )
    assert rc1 == 0
    assert (log_path.stat().st_mode & 0o7777) == 0o644
    # A phase marker with no on_phase is still logged as the phase.
    out2 = "print('out2'); print('::netrecon-phase::git')"
    rc2 = system.run_logged([sys.executable, "-c", out2], log_path, append=True)
    assert rc2 == 0
    content = log_path.read_text()
    assert "out1\n" in content
    assert "err1\n" in content
    assert "out2\n" in content
    assert content.endswith(" phase git\n")
    assert all(re.fullmatch(r"\d\d:\d\d:\d\d \S.*", line) for line in content.splitlines())

    # Phase markers go to on_phase, and the log shows them as "phase <name>".
    phases: list[str] = []
    script = "import os; print(os.environ['NETRECON_UPGRADE_PHASES']); print('::netrecon-phase::image'); print('done')"
    rc_phases = system.run_logged([sys.executable, "-c", script], log_path, on_phase=phases.append)
    assert (rc_phases, phases) == (0, ["image"])
    assert [line[9:] for line in log_path.read_text().splitlines()] == ["1", "phase image", "done"]

    rc3 = system.run_logged(["no-such-upgrade-command"], log_path, append=False)
    assert rc3 == 1
    assert "netrecon-upgrade: error:" in log_path.read_text()


def test_mark_and_parse_phase(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv(upgrade.PHASES_ENV, raising=False)
    upgrade.mark_phase("git")
    assert capsys.readouterr().out == ""
    monkeypatch.setenv(upgrade.PHASES_ENV, "1")
    upgrade.mark_phase("git")
    line = capsys.readouterr().out
    assert upgrade.parse_phase(line) == "git"
    assert upgrade.parse_phase("git\n") is None
    assert upgrade.parse_phase("::netrecon-phase::Bad Name\n") is None
