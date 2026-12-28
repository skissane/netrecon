"""Tests for install/upgrade.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import io
import json
import os
import pwd
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import override
from unittest import mock

import pytest

from install import upgrade

OWNER = upgrade.Owner(uid=1000, gid=1000, name="alice", home="/home/alice", extra_groups=(1000, 27))
OLD_COMMIT = "0123456789abcdef0123456789abcdef01234567"
NEW_COMMIT = "fedcba9876543210fedcba9876543210fedcba98"


class FakeSystem(upgrade.System):
    """A host with canned git state and a fake installer runner."""

    def __init__(
        self,
        *,
        root: bool = True,
        owner: upgrade.Owner = OWNER,
        owner_error: str | None = None,
        branch: str = "master",
        status: str = "",
        before: str = OLD_COMMIT,
        after: str = OLD_COMMIT,
        pull_output: str = "Already up to date.\n",
        pull_error: str | None = None,
        git_error: str | None = None,
        installer_rc: int = 0,
        locked: bool = False,
        logged_handler: Callable[[list[str], Path, bool], int] | None = None,
        phase_markers: Sequence[str] = (),
    ) -> None:
        self.root = root
        self.owner = owner
        self.owner_error = owner_error
        self.branch = branch
        self.status = status
        self.heads = [before, after]
        self.pull_output = pull_output
        self.pull_error = pull_error
        self.git_error = git_error
        self.installer_rc = installer_rc
        self.locked = locked
        self.logged_handler = logged_handler
        # The phases the first logged command marks.
        self.phase_markers = list(phase_markers)
        self._now = datetime(2026, 12, 11, 6, 0, 0, tzinfo=UTC)
        self.git_calls: list[tuple[list[str], upgrade.Owner]] = []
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
    def checkout_owner(self, repo_dir: Path) -> upgrade.Owner:
        if self.owner_error is not None:
            raise upgrade.UpgradeError(self.owner_error)
        return self.owner

    @override
    def run_git(
        self,
        repo_dir: Path,
        git_args: Sequence[str],
        owner: upgrade.Owner,
        *,
        timeout: float = 300,
    ) -> str:
        args = list(git_args)
        self.git_calls.append((args, owner))
        if self.git_error is not None:
            raise upgrade.UpgradeError(self.git_error)
        match args:
            case ["branch", "--show-current"]:
                return self.branch + "\n" if self.branch else ""
            case ["status", "--porcelain"]:
                return self.status
            case ["rev-parse", "HEAD"]:
                head = self.heads.pop(0) if len(self.heads) > 1 else self.heads[0]
                return head + "\n"
            case ["pull", "--ff-only"]:
                if self.pull_error is not None:
                    raise upgrade.UpgradeError(self.pull_error)
                return self.pull_output
            case _:
                raise AssertionError(args)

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


def run_main(system: upgrade.System, repo_dir: Path, *args: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = upgrade.main(list(args), system, repo_dir)
    return status, stdout.getvalue(), stderr.getvalue()


# --- Unit tests with FakeSystem -----------------------------------------------------------------------------------


def test_already_up_to_date_prints_nothing_extra(tmp_path: Path) -> None:
    system = FakeSystem()
    status, stdout, stderr = run_main(system, tmp_path)
    assert (status, stdout, stderr) == (0, "", "")
    assert [args for args, _ in system.git_calls] == [
        ["branch", "--show-current"],
        ["status", "--porcelain"],
        ["rev-parse", "HEAD"],
        ["pull", "--ff-only"],
        ["rev-parse", "HEAD"],
    ]
    assert all(owner == OWNER for _, owner in system.git_calls)
    assert system.installer_calls == [(tmp_path / "install" / "install.py", [])]


def test_pulls_new_commits_and_forwards_args(tmp_path: Path) -> None:
    pull_output = "Updating 0123456..fedcba9\nFast-forward\n install/install.py | 2 +-\n"
    system = FakeSystem(after=NEW_COMMIT, pull_output=pull_output, installer_rc=2)
    status, stdout, stderr = run_main(system, tmp_path, "--build")
    assert status == 2
    assert stderr == ""
    assert stdout == pull_output
    assert system.installer_calls == [(tmp_path / "install" / "install.py", ["--build"])]

    system = FakeSystem()
    status, stdout, stderr = run_main(
        system, tmp_path, "--image", "ghcr.io/skissane/netrecon:sha-1234", "--reconfigure"
    )
    assert (status, stdout, stderr) == (0, "", "")
    assert system.installer_calls == [
        (tmp_path / "install" / "install.py", ["--image", "ghcr.io/skissane/netrecon:sha-1234", "--reconfigure"])
    ]


def test_dry_run_skips_pull_and_works_without_root(tmp_path: Path) -> None:
    system = FakeSystem(root=False)
    status, stdout, stderr = run_main(system, tmp_path, "--dry-run", "--build")
    assert (status, stdout, stderr) == (0, "", "")
    assert [args for args, _ in system.git_calls] == [
        ["branch", "--show-current"],
        ["status", "--porcelain"],
        ["rev-parse", "HEAD"],
    ]
    assert system.installer_calls == [(tmp_path / "install" / "install.py", ["--dry-run", "--build"])]


@pytest.mark.parametrize(
    ("system", "message"),
    [
        (FakeSystem(root=False), "must be run as root"),
        (FakeSystem(owner_error="owned by root"), "owned by root"),
        (FakeSystem(branch="feature"), "on branch 'feature'; must be on master"),
        (FakeSystem(branch=""), "detached HEAD; must be on master"),
        (FakeSystem(status=" M install/install.py\n"), "uncommitted changes"),
        (FakeSystem(status="?? untracked.txt\n"), "uncommitted changes"),
        (FakeSystem(pull_error="Not possible to fast-forward"), "Not possible to fast-forward"),
    ],
)
def test_refusals(tmp_path: Path, system: FakeSystem, message: str) -> None:
    status, stdout, stderr = run_main(system, tmp_path)
    assert (status, stdout) == (1, "")
    assert "netrecon-upgrade: error: " in stderr
    assert re.search(message, stderr), stderr
    assert system.installer_calls == []


def test_parse_args_keeps_install_py_options() -> None:
    args, rest = upgrade.parse_args(["--build", "--dry-run", "--public-hosts=a.example"])
    assert args.dry_run
    assert rest == ["--build", "--public-hosts=a.example"]


# --- Owner resolution and real System -----------------------------------------------------------------------------


def test_resolve_owner(tmp_path: Path) -> None:
    # Any non-root account, so the test doesn't depend on who runs it.
    uid = next(entry.pw_uid for entry in pwd.getpwall() if entry.pw_uid != 0)
    with mock.patch.object(Path, "stat", return_value=mock.MagicMock(st_uid=uid)):
        owner = upgrade.resolve_owner(tmp_path)
        assert upgrade.System().checkout_owner(tmp_path) == owner
    assert owner.uid == uid
    assert owner.name
    assert owner.home
    assert owner.gid in owner.extra_groups

    with pytest.raises(upgrade.UpgradeError, match="can't stat"):
        upgrade.resolve_owner(tmp_path / "missing")

    fake_stat = mock.MagicMock(st_uid=0)
    with mock.patch.object(Path, "stat", return_value=fake_stat):
        with pytest.raises(upgrade.UpgradeError, match="owned by root"):
            upgrade.resolve_owner(tmp_path)

    with (
        mock.patch.object(Path, "stat", return_value=mock.MagicMock(st_uid=uid)),
        mock.patch.object(pwd, "getpwuid", side_effect=KeyError(uid)),
    ):
        with pytest.raises(upgrade.UpgradeError, match="no passwd entry"):
            upgrade.resolve_owner(tmp_path)


def test_system_run_git_drops_privileges_when_root(tmp_path: Path) -> None:
    system = upgrade.System()
    completed = subprocess.CompletedProcess([], 0, stdout="master\n", stderr="")
    with (
        mock.patch.object(os, "geteuid", return_value=0),
        mock.patch.object(subprocess, "run", return_value=completed) as run,
    ):
        output = system.run_git(tmp_path, ["branch", "--show-current"], OWNER)
    assert output == "master\n"
    run.assert_called_once()
    args, kwargs = run.call_args
    assert args == (["git", "-C", str(tmp_path), "branch", "--show-current"],)
    assert kwargs["user"] == OWNER.uid
    assert kwargs["group"] == OWNER.gid
    assert kwargs["extra_groups"] == OWNER.extra_groups
    assert kwargs["env"]["HOME"] == OWNER.home
    assert kwargs["env"]["USER"] == OWNER.name
    assert kwargs["env"]["LOGNAME"] == OWNER.name
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert kwargs["stdin"] == subprocess.DEVNULL


def test_system_run_git_without_root_omits_privilege_drop(tmp_path: Path) -> None:
    system = upgrade.System()
    completed = subprocess.CompletedProcess([], 0, stdout="master\n", stderr="")
    with (
        mock.patch.object(os, "geteuid", return_value=1000),
        mock.patch.object(subprocess, "run", return_value=completed) as run,
    ):
        output = system.run_git(tmp_path, ["branch", "--show-current"], OWNER)
    assert output == "master\n"
    run.assert_called_once()
    args, kwargs = run.call_args
    assert args == (["git", "-C", str(tmp_path), "branch", "--show-current"],)
    assert "user" not in kwargs
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert kwargs["stdin"] == subprocess.DEVNULL


def test_system_run_git_errors(tmp_path: Path) -> None:
    system = upgrade.System()
    with (
        mock.patch.object(os, "geteuid", return_value=1000),
        mock.patch.object(subprocess, "run", side_effect=FileNotFoundError),
        pytest.raises(upgrade.UpgradeError, match="git: command not found"),
    ):
        system.run_git(tmp_path, ["status"], OWNER)

    with (
        mock.patch.object(os, "geteuid", return_value=1000),
        mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 300)),
        pytest.raises(upgrade.UpgradeError, match="took too long"),
    ):
        system.run_git(tmp_path, ["pull"], OWNER)

    with (
        mock.patch.object(os, "geteuid", return_value=1000),
        mock.patch.object(
            subprocess, "run", return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="fatal: oops\n")
        ),
        pytest.raises(upgrade.UpgradeError, match="fatal: oops"),
    ):
        system.run_git(tmp_path, ["pull"], OWNER)

    with (
        mock.patch.object(os, "geteuid", return_value=1000),
        mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 3, stdout="", stderr="")),
        pytest.raises(upgrade.UpgradeError, match="exit status 3"),
    ):
        system.run_git(tmp_path, ["pull"], OWNER)


def test_system_run_installer_and_say(tmp_path: Path) -> None:
    system = upgrade.System()
    script = tmp_path / "fake_install.py"
    script.write_text("import sys; sys.exit(0 if sys.argv[1:] == ['--build'] else 1)\n")
    assert system.run_installer(script, ["--build"]) == 0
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


# --- Real git integration tests -----------------------------------------------------------------------------------


def git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True)
    return result.stdout


class RealGitSystem(upgrade.System):
    """Runs real git commands in tmp_path without dropping privileges, and records installer calls."""

    def __init__(self) -> None:
        self._in_git = False
        self.installer_calls: list[tuple[Path, list[str]]] = []

    @override
    def is_root(self) -> bool:
        return not self._in_git

    @override
    def checkout_owner(self, repo_dir: Path) -> upgrade.Owner:
        # Whoever runs the tests, even root, owns tmp_path.
        entry = pwd.getpwuid(os.getuid())
        return upgrade.Owner(entry.pw_uid, entry.pw_gid, entry.pw_name, entry.pw_dir, ())

    @override
    def run_git(
        self,
        repo_dir: Path,
        git_args: Sequence[str],
        owner: upgrade.Owner,
        *,
        timeout: float = 300,
    ) -> str:
        self._in_git = True
        try:
            return super().run_git(repo_dir, git_args, owner, timeout=timeout)
        finally:
            self._in_git = False

    @override
    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        self.installer_calls.append((script, list(args)))
        return 0


def make_repos(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create a bare origin, an upstream worktree to push from, and the host checkout on master."""
    origin = tmp_path / "origin.git"
    upstream = tmp_path / "upstream"
    checkout = tmp_path / "checkout"
    origin.mkdir()
    git(origin, "init", "--bare", "-b", "master")
    git(tmp_path, "clone", str(origin), str(upstream))
    git(upstream, "checkout", "-b", "master")
    (upstream / "README.md").write_text("v1\n")
    git(upstream, "add", "README.md")
    git(upstream, "commit", "-m", "initial")
    git(upstream, "push", "-u", "origin", "master")
    git(tmp_path, "clone", str(origin), str(checkout))
    return origin, upstream, checkout


def test_real_git_up_to_date(tmp_path: Path) -> None:
    _, _, checkout = make_repos(tmp_path)
    system = RealGitSystem()
    status, stdout, stderr = run_main(system, checkout)
    assert (status, stdout, stderr) == (0, "", "")
    assert system.installer_calls == [(checkout / "install" / "install.py", [])]


def test_real_git_fast_forwards(tmp_path: Path) -> None:
    _, upstream, checkout = make_repos(tmp_path)
    (upstream / "README.md").write_text("v2\n")
    git(upstream, "add", "README.md")
    git(upstream, "commit", "-m", "second")
    git(upstream, "push", "origin", "master")
    expected_head = git(upstream, "rev-parse", "HEAD").strip()

    system = RealGitSystem()
    status, stdout, stderr = run_main(system, checkout, "--build")
    assert (status, stderr) == (0, "")
    assert "Fast-forward" in stdout
    assert git(checkout, "rev-parse", "HEAD").strip() == expected_head
    assert system.installer_calls == [(checkout / "install" / "install.py", ["--build"])]


def test_real_git_diverged_refused(tmp_path: Path) -> None:
    _, upstream, checkout = make_repos(tmp_path)
    (upstream / "README.md").write_text("upstream\n")
    git(upstream, "add", "README.md")
    git(upstream, "commit", "-m", "upstream change")
    git(upstream, "push", "origin", "master")

    (checkout / "local.txt").write_text("local\n")
    git(checkout, "add", "local.txt")
    git(checkout, "commit", "-m", "local change")

    system = RealGitSystem()
    status, stdout, stderr = run_main(system, checkout)
    assert (status, stdout) == (1, "")
    assert "git -C" in stderr
    assert system.installer_calls == []


def test_real_git_dirty_branch_and_detached_refused(tmp_path: Path) -> None:
    _, _, checkout = make_repos(tmp_path)

    # Dirty tree.
    (checkout / "untracked.txt").write_text("dirty\n")
    system = RealGitSystem()
    status, _, stderr = run_main(system, checkout)
    assert status == 1
    assert "uncommitted changes" in stderr
    assert system.installer_calls == []
    (checkout / "untracked.txt").unlink()

    # Non-master branch.
    git(checkout, "checkout", "-b", "other")
    system = RealGitSystem()
    status, _, stderr = run_main(system, checkout)
    assert status == 1
    assert "on branch 'other'; must be on master" in stderr
    assert system.installer_calls == []

    # Detached HEAD.
    git(checkout, "checkout", "--detach", "HEAD")
    system = RealGitSystem()
    status, _, stderr = run_main(system, checkout)
    assert status == 1
    assert "detached HEAD; must be on master" in stderr
    assert system.installer_calls == []


# --- Preflight, --init-status and --service -----------------------------------------------------------------------


def test_check_preflight(tmp_path: Path) -> None:
    clean = upgrade.check_preflight(FakeSystem(), tmp_path)
    assert clean == upgrade.Preflight(
        ok=True,
        branch="master",
        dirty=False,
        head=OLD_COMMIT,
        reason=None,
        checked_at="2026-12-11T06:00:00+00:00",
    )

    dirty = upgrade.check_preflight(FakeSystem(status=" M README.md\n"), tmp_path)
    assert dirty.ok is False
    assert (dirty.branch, dirty.dirty, dirty.head) == ("master", True, OLD_COMMIT)
    assert dirty.reason == "checkout has uncommitted changes"

    wrong_branch = upgrade.check_preflight(FakeSystem(branch="feature"), tmp_path)
    assert wrong_branch.ok is False
    assert (wrong_branch.branch, wrong_branch.dirty, wrong_branch.head) == ("feature", False, OLD_COMMIT)
    assert wrong_branch.reason == "checkout is on branch 'feature'; must be on master"

    detached = upgrade.check_preflight(FakeSystem(branch=""), tmp_path)
    assert detached.ok is False
    assert (detached.branch, detached.dirty, detached.head) == (None, False, OLD_COMMIT)
    assert detached.reason == "checkout is on a detached HEAD; must be on master"

    root_owned = upgrade.check_preflight(FakeSystem(owner_error="owned by root"), tmp_path)
    assert root_owned.ok is False
    assert (root_owned.branch, root_owned.dirty, root_owned.head) == (None, None, None)
    assert root_owned.reason == "owned by root"

    git_failed = upgrade.check_preflight(FakeSystem(git_error="git failed"), tmp_path)
    assert git_failed.ok is False
    assert git_failed.reason == "git failed"


def test_init_status_creates_refreshes_and_preserves_running(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    status_path = upgrade_dir / "status.json"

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
        "preflight": {
            "ok": True,
            "branch": "master",
            "dirty": False,
            "head": OLD_COMMIT,
            "reason": None,
            "checked_at": "2026-12-11T06:00:00+00:00",
        },
        "phases": [],
    }

    # Existing ok status -> preserves run fields and refreshes preflight.
    previous = {
        "state": "ok",
        "from_sha": OLD_COMMIT,
        "to_sha": NEW_COMMIT,
        "started_at": "2026-12-10T01:00:00+00:00",
        "finished_at": "2026-12-10T01:02:00+00:00",
        "exit_code": 0,
        "preflight": {"ok": True},
        "phases": [{"name": "git", "started_at": "2026-12-10T01:00:01+00:00", "seconds": 2.0}],
    }
    status_path.write_text(json.dumps(previous))
    status, _, stderr = run_main(
        FakeSystem(status=" M file.py\n"), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir)
    )
    assert (status, stderr) == (0, "")
    refreshed = json.loads(status_path.read_text())
    assert refreshed["state"] == "ok"
    assert refreshed["from_sha"] == OLD_COMMIT
    assert refreshed["to_sha"] == NEW_COMMIT
    assert refreshed["started_at"] == "2026-12-10T01:00:00+00:00"
    assert refreshed["finished_at"] == "2026-12-10T01:02:00+00:00"
    assert refreshed["exit_code"] == 0
    assert refreshed["phases"] == previous["phases"]
    assert refreshed["preflight"]["ok"] is False
    assert refreshed["preflight"]["dirty"] is True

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
    status_path.write_text("{not json")
    status, _, stderr = run_main(FakeSystem(), tmp_path, "--init-status", "--upgrade-dir", str(upgrade_dir))
    assert (status, stderr) == (0, "")
    recovered = json.loads(status_path.read_text())
    assert recovered["state"] == "idle"
    assert recovered["preflight"]["ok"] is True


def test_service_happy_path(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    upgrade_script = tmp_path / "netrecon-upgrade"
    system = FakeSystem(before=OLD_COMMIT, after=NEW_COMMIT, phase_markers=["git", "image"])
    status, stdout, stderr = run_main(
        system,
        tmp_path,
        "--service",
        "--upgrade-dir",
        str(upgrade_dir),
        "--upgrade-script",
        str(upgrade_script),
    )
    assert (status, stdout, stderr) == (0, "", "")
    log_path = upgrade_dir / "upgrade.log"
    assert system.logged_calls == [
        ([str(upgrade_script)], log_path, False),
        ([sys.executable, str(tmp_path / "install" / "install.py"), "--check"], log_path, True),
    ]
    # Running, then once as each phase starts, then finished.
    assert [status["state"] for status in system.written_statuses] == ["running"] * 4 + ["ok"]
    assert system.written_statuses[0]["from_sha"] == OLD_COMMIT
    assert system.written_statuses[0]["to_sha"] is None
    assert system.written_statuses[0]["finished_at"] is None
    assert system.written_statuses[0]["exit_code"] is None
    assert system.written_statuses[0]["phases"] == []
    assert system.written_statuses[2]["phases"] == [
        {"name": "git", "started_at": "2026-12-11T06:00:20+00:00", "seconds": 10.0},
        {"name": "image", "started_at": "2026-12-11T06:00:30+00:00", "seconds": None},
    ]

    final = json.loads((upgrade_dir / "status.json").read_text())
    assert final["state"] == "ok"
    assert final["from_sha"] == OLD_COMMIT
    assert final["to_sha"] == NEW_COMMIT
    assert final["started_at"] == "2026-12-11T06:00:10+00:00"
    assert final["finished_at"] == "2026-12-11T06:01:00+00:00"
    assert final["exit_code"] == 0
    assert final["preflight"]["ok"] is True
    assert final["preflight"]["head"] == NEW_COMMIT
    assert final["phases"] == [
        {"name": "git", "started_at": "2026-12-11T06:00:20+00:00", "seconds": 10.0},
        {"name": "image", "started_at": "2026-12-11T06:00:30+00:00", "seconds": 10.0},
        {"name": "check", "started_at": "2026-12-11T06:00:40+00:00", "seconds": 20.0},
    ]


def test_service_upgrade_failure_skips_check(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    upgrade_script = tmp_path / "netrecon-upgrade"
    system = FakeSystem(logged_handler=lambda cmd, log, append: 2)
    status, _, stderr = run_main(
        system,
        tmp_path,
        "--service",
        "--upgrade-dir",
        str(upgrade_dir),
        "--upgrade-script",
        str(upgrade_script),
    )
    assert (status, stderr) == (2, "")
    assert len(system.logged_calls) == 1
    final = json.loads((upgrade_dir / "status.json").read_text())
    assert final["state"] == "failed"
    assert final["exit_code"] == 2
    assert final["finished_at"] is not None


def test_service_check_failure_marks_failed(tmp_path: Path) -> None:
    upgrade_dir = tmp_path / "upgrade"
    upgrade_script = tmp_path / "netrecon-upgrade"
    results = iter([0, 1])
    system = FakeSystem(before=OLD_COMMIT, after=NEW_COMMIT, logged_handler=lambda cmd, log, append: next(results))
    status, _, stderr = run_main(
        system,
        tmp_path,
        "--service",
        "--upgrade-dir",
        str(upgrade_dir),
        "--upgrade-script",
        str(upgrade_script),
    )
    assert (status, stderr) == (1, "")
    assert len(system.logged_calls) == 2
    final = json.loads((upgrade_dir / "status.json").read_text())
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
    ("system", "args", "message"),
    [
        (FakeSystem(root=False), ["--service"], "must be run as root"),
        (FakeSystem(), ["--service", "--build"], "--service takes only --upgrade-dir and --upgrade-script"),
        (FakeSystem(), ["--service", "--dry-run"], "--service takes only --upgrade-dir and --upgrade-script"),
        (FakeSystem(), ["--init-status", "--build"], "--init-status takes only --upgrade-dir"),
        (FakeSystem(), ["--init-status", "--dry-run"], "--init-status takes only --upgrade-dir"),
        (FakeSystem(), ["--init-status", "--upgrade-script", "/x"], "--init-status takes only --upgrade-dir"),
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


def test_real_git_service_integration(tmp_path: Path) -> None:
    _, upstream, checkout = make_repos(tmp_path)
    from_sha = git(checkout, "rev-parse", "HEAD").strip()

    (upstream / "README.md").write_text("v2\n")
    (upstream / "install").mkdir()
    (upstream / "install" / "install.py").write_text(
        "import sys\nassert sys.argv[1:] == ['--check']\nprint('All checks passed')\n"
    )
    git(upstream, "add", "README.md", "install/install.py")
    git(upstream, "commit", "-m", "second")
    git(upstream, "push", "origin", "master")
    to_sha = git(upstream, "rev-parse", "HEAD").strip()

    upgrade_script = tmp_path / "netrecon-upgrade"
    upgrade_script.write_text(
        f"#!/bin/sh\nset -e\n[ $# -eq 0 ]\ngit -C '{checkout}' pull --ff-only\necho 'upgrade done'\n"
    )
    upgrade_script.chmod(0o755)
    upgrade_dir = tmp_path / "upgrade"

    system = RealGitSystem()
    status, _, stderr = run_main(
        system,
        checkout,
        "--service",
        "--upgrade-dir",
        str(upgrade_dir),
        "--upgrade-script",
        str(upgrade_script),
    )
    assert (status, stderr) == (0, "")
    data = json.loads((upgrade_dir / "status.json").read_text())
    assert data["state"] == "ok"
    assert data["from_sha"] == from_sha
    assert data["to_sha"] == to_sha
    assert data["exit_code"] == 0
    assert data["preflight"]["ok"] is True
    assert data["preflight"]["head"] == to_sha
    log_text = (upgrade_dir / "upgrade.log").read_text()
    assert "upgrade done" in log_text
    assert "All checks passed" in log_text


# --- --target ------------------------------------------------------------------------------------------------------


def commit(upstream: Path, text: str) -> str:
    (upstream / "README.md").write_text(text)
    git(upstream, "add", "README.md")
    git(upstream, "commit", "-m", text)
    git(upstream, "push", "origin", "master")
    return git(upstream, "rev-parse", "HEAD").strip()


def test_real_git_target_stops_short_of_masters_head(tmp_path: Path) -> None:
    _, upstream, checkout = make_repos(tmp_path)
    target = commit(upstream, "v2\n")
    commit(upstream, "v3\n")

    system = RealGitSystem()
    status, stdout, stderr = run_main(system, checkout, "--target", target)
    assert (status, stderr) == (0, "")
    assert "Fast-forward" in stdout
    assert git(checkout, "rev-parse", "HEAD").strip() == target
    assert system.installer_calls == [(checkout / "install" / "install.py", [])]


def test_real_git_target_not_on_master_refused(tmp_path: Path) -> None:
    _, upstream, checkout = make_repos(tmp_path)
    git(upstream, "checkout", "-b", "other")
    (upstream / "other.txt").write_text("other\n")
    git(upstream, "add", "other.txt")
    git(upstream, "commit", "-m", "other")
    git(upstream, "push", "origin", "other")
    other = git(upstream, "rev-parse", "HEAD").strip()

    system = RealGitSystem()
    status, _, stderr = run_main(system, checkout, "--target", other)
    assert status == 1
    assert f"{other[:7]}: not on master's upstream" in stderr
    assert git(checkout, "rev-parse", "HEAD").strip() != other
    assert system.installer_calls == []


@pytest.mark.parametrize("target", ["abc1234", "-x", "F" * 40])
def test_target_must_be_full_sha(tmp_path: Path, target: str) -> None:
    system = FakeSystem()
    status, _, stderr = run_main(system, tmp_path, f"--target={target}")
    assert status == 1
    assert "not a full commit SHA" in stderr
    assert ["pull", "--ff-only"] not in [args for args, _ in system.git_calls]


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
    upgrade_script = tmp_path / "netrecon-upgrade"
    system = FakeSystem()
    status, _, _ = run_main(
        system, tmp_path, "--service", "--upgrade-dir", str(upgrade_dir), "--upgrade-script", str(upgrade_script)
    )
    assert status == 0
    assert system.logged_calls[0][0] == [str(upgrade_script), *expected]


def test_target_not_with_service_or_init_status(tmp_path: Path) -> None:
    for mode in ("--service", "--init-status"):
        status, _, stderr = run_main(FakeSystem(), tmp_path, mode, "--target", NEW_COMMIT)
        assert status == 1
        assert "takes only" in stderr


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
