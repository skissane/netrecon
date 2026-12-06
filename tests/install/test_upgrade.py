"""Tests for install/upgrade.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import io
import os
import pwd
import re
import subprocess
import sys
from collections.abc import Sequence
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
        installer_rc: int = 0,
    ) -> None:
        self.root = root
        self.owner = owner
        self.owner_error = owner_error
        self.branch = branch
        self.status = status
        self.heads = [before, after]
        self.pull_output = pull_output
        self.pull_error = pull_error
        self.installer_rc = installer_rc
        self.git_calls: list[tuple[list[str], upgrade.Owner]] = []
        self.installer_calls: list[tuple[Path, list[str]]] = []

    @override
    def is_root(self) -> bool:
        return self.root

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
        match args:
            case ["branch", "--show-current"]:
                return self.branch + "\n" if self.branch else ""
            case ["status", "--porcelain"]:
                return self.status
            case ["rev-parse", "HEAD"]:
                return self.heads.pop(0) + "\n"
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
