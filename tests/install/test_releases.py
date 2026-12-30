"""Tests for install.py's releases: copying a commit's host files out of its image and running them from there."""

import contextlib
import io
import json
import os
import sys
import types
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, override
from unittest import mock

import pytest

from install import install
from tests.fixtures import FIXTURES
from tests.install.test_install import (
    COMMIT,
    IMAGES,
    OLDER,
    FakeSystem,
    image_line,
    make_release,
    mode,
    paths,
    run_main,
    upgrade_env,
)

IMAGE = f"ghcr.io/skissane/netrecon:sha-{COMMIT}"
OLDER_IMAGE = f"ghcr.io/skissane/netrecon:sha-{OLDER}"


def upgraded(tmp_path: Path) -> install.Paths:
    """An installed host, whose env file is there already."""
    where = paths(tmp_path)
    where.config_dir.mkdir()
    where.env_file.write_text(upgrade_env(where))
    return where


def phases(stdout: str) -> list[str]:
    return [line.removeprefix(install.PHASE_MARKER) for line in stdout.splitlines() if install.PHASE_MARKER in line]


def test_a_checkout_installs_its_commits_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(install.PHASES_ENV, "1")
    where = paths(tmp_path)
    # Left by an interrupted copy, and a copy of this release made earlier.
    (where.releases_dir / f".{COMMIT}.tmp").mkdir(parents=True)
    (where.releases_dir / COMMIT / "stale").mkdir(parents=True)
    system = FakeSystem(files=True, installer_rc=3)
    status, stdout, stderr = run_main(system, where, "--yes", "--ip-range=192.0.2.200/29", release=None)
    # The release's install.py's.
    assert (status, stderr) == (3, "")

    release = where.releases_dir / COMMIT
    script = release / "install" / "install.py"
    assert system.installer_calls == [(script, ["--yes", "--ip-range=192.0.2.200/29", f"--image={IMAGE}"])]
    assert f"Running {script}\n" in stdout
    assert phases(stdout) == ["release"]
    assert system.commands[-5:] == [
        f"docker image inspect {IMAGE}",
        f"docker pull {IMAGE}",
        f"docker create {IMAGE}",
        f"docker cp c0ffee:/app/host/. {where.releases_dir / f'.{COMMIT}.tmp'}",
        "docker rm --volumes c0ffee",
    ]
    assert sorted(path.name for path in where.releases_dir.iterdir()) == [COMMIT]
    assert not (release / "stale").exists()
    assert script.read_text() == Path(install.__file__).read_text()
    assert (release / "compose" / "compose.yaml").is_file()
    # Root's, and only root can change it.
    entries = [release, *release.rglob("*")]
    copied = where.releases_dir / f".{COMMIT}.tmp"
    assert {release / path.relative_to(copied) for path, *_ in system.chowned} == set(entries)
    assert {(uid, gid) for _, uid, gid in system.chowned} == {(0, 0)}
    assert {mode(path) for path in entries if path.is_dir()} == {0o755}
    # Executable as they are in the repository, so the README's `sudo /opt/netrecon/current/install/install.py` works.
    assert {path.name for path in entries if path.is_file() and mode(path) == 0o755} == {
        path.name for path in (install.REPO_DIR / "install").glob("*.py") if os.access(path, os.X_OK)
    }
    assert "install.py" in {path.name for path in entries if mode(path) == 0o755}
    assert {mode(path) for path in entries if path.is_file()} == {0o644, 0o755}
    # The release does the rest.
    assert not where.env_file.exists()
    assert not where.current.exists()


def test_a_release_hands_another_commit_to_its_own_release(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    system = FakeSystem(files=True, local_images=[OLDER_IMAGE])
    status, _, stderr = run_main(system, where, f"--image={OLDER_IMAGE}", "--reconfigure")
    assert (status, stderr) == (0, "")
    assert system.installer_calls == [
        (where.releases_dir / OLDER / "install" / "install.py", ["--reconfigure", f"--image={OLDER_IMAGE}"])
    ]
    assert f"docker pull {OLDER_IMAGE}" not in system.commands
    # Nothing else changed yet.
    assert install.parse_env_file(where.env_file.read_text())["NETRECON_IMAGE"] == "ghcr.io/skissane/netrecon:sha-old"


def test_a_release_installs_its_own_image(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    system = FakeSystem(files=True, local_images=[OLDER_IMAGE])
    status, _, stderr = run_main(system, where, f"--image={OLDER_IMAGE}", release=OLDER)
    assert (status, stderr) == (0, "")
    assert system.installer_calls == []
    assert install.parse_env_file(where.env_file.read_text())["NETRECON_IMAGE"] == OLDER_IMAGE
    assert where.current.readlink() == (where.releases_dir / OLDER).resolve()


def test_rolling_back_to_an_image_with_no_installer(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    system = FakeSystem(files=True, local_images=[OLDER_IMAGE], no_installer=True)
    status, _, stderr = run_main(system, where, f"--image={OLDER_IMAGE}")
    assert status == 1
    assert stderr == f"install.py: error: sha-{OLDER}: image has no installer; install it from a checkout\n"
    assert system.commands[-1] == "docker rm --volumes c0ffee"
    assert not (where.releases_dir / OLDER).exists()
    assert system.installer_calls == []


def test_an_image_with_only_part_of_an_installer(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    system = FakeSystem(files=True, local_images=[OLDER_IMAGE], failing=["docker rm"])
    with mock.patch.object(Path, "exists", lambda path: path.name != "compose.yaml" and os.path.exists(path)):
        status, _, stderr = run_main(system, where, f"--image={OLDER_IMAGE}")
    assert status == 1
    assert stderr == f"install.py: error: sha-{OLDER}: image has no installer; install it from a checkout\n"
    assert system.warnings == ["can't remove container c0ffee: `docker rm --volumes c0ffee` failed"]
    assert not (where.releases_dir / OLDER).exists()


def test_a_checkout_builds_its_image(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    image = f"netrecon:local-{COMMIT}"
    system = FakeSystem(files=True, local_images=[image])
    status, _, stderr = run_main(system, where, "--build", release=None)
    assert (status, stderr) == (0, "")
    assert (
        f"docker buildx build --load --build-arg NETRECON_COMMIT_ID={COMMIT} -t {image} {install.REPO_DIR}"
        in system.commands
    )
    # A rebuilt image keeps its tag, so the release restarts netrecon even if nothing else changed.
    assert system.installer_calls == [
        (where.releases_dir / COMMIT / "install" / "install.py", [f"--image={image}", "--restart"])
    ]

    for _ in range(2):
        system = FakeSystem(files=True, active=True, local_images=[image])
        status, _, stderr = run_main(system, where, f"--image={image}", "--restart")
        assert (status, stderr) == (0, "")
        assert "systemctl restart netrecon" in system.commands
    assert install.parse_env_file(where.env_file.read_text())["NETRECON_IMAGE"] == image


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--build"], "--build needs a checkout"),
        (["--image=ghcr.io/skissane/netrecon:latest"], "--image: ghcr.io/skissane/netrecon:latest: tag must be sha-"),
        (["--image=ghcr.io/skissane/netrecon:sha-abc1234"], "tag must be sha-<commit> or local-<commit>"),
    ],
)
def test_image_errors(tmp_path: Path, args: list[str], message: str) -> None:
    system = FakeSystem(files=True)
    status, _, stderr = run_main(system, upgraded(tmp_path), *args)
    assert status == 1
    assert message in stderr
    assert system.installer_calls == []


def test_without_image_flags() -> None:
    assert install.without_image_flags(
        ["--yes", "--image", "x", "--build", "--image=y", "--restart", "--public-hosts=a"]
    ) == ["--yes", "--public-hosts=a"]
    # A release's install.py gets the rest as they are, so they can't be abbreviated.
    with contextlib.redirect_stderr(io.StringIO()), pytest.raises(SystemExit):
        install.parse_args(["--imag=x"])


def test_old_releases_go_with_their_images(tmp_path: Path) -> None:
    where = upgraded(tmp_path)
    newest, kept, pruned = ("1" * 40, "2" * 40, "3" * 40)
    images = "\n".join(
        image_line(f"ghcr.io/skissane/netrecon:sha-{commit}", f"2026-12-0{day} 10:00:00")
        for day, commit in ((4, newest), (3, kept), (2, OLDER), (1, pruned))
    )
    for commit in (newest, kept, pruned):
        make_release(where, commit)
    # One whose image is gone, and one left by an interrupted copy.
    make_release(where, OLDER)
    (where.releases_dir / f".{pruned}.tmp").mkdir()
    system = FakeSystem(files=True, local_images=[IMAGE], images=images)
    status, stdout, stderr = run_main(system, where)
    assert (status, stderr) == (0, "")
    assert f"Removed old image ghcr.io/skissane/netrecon:sha-{pruned}" in stdout
    assert sorted(path.name for path in where.releases_dir.iterdir()) == sorted([COMMIT, newest, kept, OLDER])
    assert f"Removed old release {pruned}\n" in stdout
    assert f"Removed old release .{pruned}.tmp\n" in stdout

    # An image that can't be removed keeps its release.
    system = FakeSystem(files=True, local_images=[IMAGE], images=IMAGES, failing=["docker image rm"])
    status, _, stderr = run_main(system, where)
    assert (status, stderr) == (0, "")
    assert sorted(path.name for path in where.releases_dir.iterdir()) == [COMMIT]


def test_system_link_and_own_tree(tmp_path: Path) -> None:
    system = install.System()
    link = tmp_path / "current"
    assert system.link(link, tmp_path / "a") is True
    assert system.link(link, tmp_path / "a") is False
    assert system.link(link, tmp_path / "b") is True
    assert link.readlink() == tmp_path / "b"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["current"]

    tree = tmp_path / "tree"
    (tree / "install").mkdir(parents=True)
    (tree / "install" / "install.py").write_text("")
    (tree / "install" / "install.py").chmod(0o700)
    (tree / "install" / "pins.toml").write_text("")
    (tree / "install" / "pins.toml").chmod(0o600)
    (tree / "install").chmod(0o700)
    with mock.patch.object(system, "chown") as chown:
        system.own_tree(tree)
    assert {call.args for call in chown.call_args_list} == {
        (tree, 0, 0),
        (tree / "install", 0, 0),
        (tree / "install" / "install.py", 0, 0),
        (tree / "install" / "pins.toml", 0, 0),
    }
    assert [mode(tree / "install" / name) for name in (".", "install.py", "pins.toml")] == [0o755, 0o755, 0o644]

    (tree / "install" / "link").symlink_to("/etc/passwd")
    with mock.patch.object(system, "chown"), pytest.raises(install.InstallError, match="unexpected symbolic link"):
        system.own_tree(tree)
    assert sorted(path.name for path in system.list_dir(tree / "install")) == ["install.py", "link", "pins.toml"]
    assert system.list_dir(tmp_path / "missing") == []


def test_system_run_installer(tmp_path: Path) -> None:
    script = tmp_path / "install.py"
    script.write_text("import sys; sys.exit(0 if sys.argv[1:] == ['--image=x'] else 1)\n")
    assert install.System().run_installer(script, ["--image=x"]) == 0
    assert install.System().run_installer(script, []) == 1


# --- From a checkout to releases ----------------------------------------------------------------------------------


def load_old_upgrade() -> types.ModuleType:
    """upgrade.py as it was before releases: the code the first upgrade to this commit runs."""
    module = types.ModuleType("upgrade_before_releases")
    module.__file__ = "/home/admin/netrecon/install/upgrade.py"
    sys.modules[module.__name__] = module
    try:
        text = (FIXTURES / "upgrade_before_releases.py.txt").read_text()
        exec(compile(text, module.__file__, "exec"), module.__dict__)
    finally:
        del sys.modules[module.__name__]
    return module


class ReleaseRunner(FakeSystem):
    """A host whose install.py hands off to its release's in this process, as the same code from the release."""

    def __init__(self, where: install.Paths, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.where = where

    @override
    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        super().run_installer(script, args)
        release = script.parent.parent.resolve()
        with mock.patch.object(install, "REPO_DIR", release):
            return install.main(list(args), self, self.where)


def old_system(old: types.ModuleType, checkout: Path, installer: Callable[[list[str]], int]) -> Any:
    """The old upgrade.py's System for a clean checkout on master, fast-forwarding from OLDER to COMMIT."""

    class OldSystem:
        """Its git, installer and logged commands, and the old System's own files, clock and lock."""

        def __init__(self) -> None:
            self.heads = [OLDER, COMMIT]
            self.logged: list[list[str]] = []
            self.real = old.System()

        def __getattr__(self, name: str) -> Any:
            return getattr(self.real, name)

        def is_root(self) -> bool:
            return True

        def checkout_owner(self, repo_dir: Path) -> Any:
            return old.Owner(uid=1000, gid=1000, name="admin", home="/home/admin", extra_groups=(1000,))

        def run_git(self, repo_dir: Path, git_args: Sequence[str], owner: Any, *, timeout: float = 300) -> str:
            match list(git_args):
                case ["branch", "--show-current"]:
                    return "master\n"
                case ["status", "--porcelain"]:
                    return ""
                case ["rev-parse", "HEAD"]:
                    return (self.heads.pop(0) if len(self.heads) > 1 else self.heads[0]) + "\n"
                case ["fetch", "--quiet"] | ["merge-base", *_]:
                    return ""
                case ["merge", "--ff-only", _]:
                    return "Fast-forward\n"
                case args:
                    raise AssertionError(args)

        def run_installer(self, script: Path, args: Sequence[str]) -> int:
            assert script == checkout / "install" / "install.py"
            return installer(list(args))

        def run_logged(
            self,
            command: Sequence[str],
            log_path: Path,
            *,
            append: bool = False,
            on_phase: Callable[[str], None] | None = None,
        ) -> int:
            """Run netrecon-upgrade (the old upgrade.py) here, passing its phase markers on as the real one does."""
            self.logged.append(list(command))
            if command[-1] == "--check":
                return 0
            stdout = io.StringIO()
            with mock.patch.dict(os.environ, {old.PHASES_ENV: "1"}), contextlib.redirect_stdout(stdout):
                status: int = old.main(list(command[1:]), self, checkout)
            for line in stdout.getvalue().splitlines():
                phase = old.parse_phase(line)
                if phase is not None and on_phase is not None:
                    on_phase(phase)
            return status

    return OldSystem()


def test_the_last_upgrade_from_a_checkout_switches_to_releases(tmp_path: Path) -> None:
    """The web UI asks for this commit on a host installed from a checkout before releases."""
    old = load_old_upgrade()
    where = upgraded(tmp_path)
    where.upgrade_dir.mkdir(parents=True)
    (where.upgrade_dir / "request").write_text(json.dumps({"target_sha": COMMIT}))
    checkout = install.REPO_DIR
    new_install = ReleaseRunner(where, files=True, active=True, local_images=[IMAGE])

    def checkout_install(args: list[str]) -> int:
        # The checkout's install.py, which is this commit's.
        return install.main(args, new_install, where)

    system = old_system(old, checkout, checkout_install)
    upgrade_script = where.upgrade_script
    with contextlib.redirect_stdout(io.StringIO()) as stdout:
        status = old.run_service(system, checkout, where.upgrade_dir, upgrade_script)
    assert status == 0, stdout.getvalue()

    assert system.logged == [
        [str(upgrade_script), "--target", COMMIT],
        [sys.executable, str(checkout / "install" / "install.py"), "--check"],
    ]
    # The checkout's install.py copied the release out, and ran it.
    release = (where.releases_dir / COMMIT).resolve()
    assert new_install.installer_calls == [
        (where.releases_dir / COMMIT / "install" / "install.py", [f"--image={IMAGE}"])
    ]
    assert where.current.readlink() == release
    # Every later upgrade runs only from the release.
    assert where.upgrade_script.read_text() == install.render_upgrade_script(where.current)
    assert where.upgrade_unit_file.read_text() == install.render_upgrade_service(
        where.upgrade_dir, where.upgrade_script, where.current
    )
    assert install.parse_env_file(where.env_file.read_text())["NETRECON_IMAGE"] == IMAGE
    assert "systemctl restart netrecon" in new_install.commands

    # The old status, with the new phases.
    final = json.loads((where.upgrade_dir / "status.json").read_text())
    assert (final["state"], final["from_sha"], final["to_sha"], final["exit_code"]) == ("ok", OLDER, COMMIT, 0)
    assert [phase["name"] for phase in final["phases"]] == [
        "git",
        "release",
        "image",
        "setup",
        "restart",
        "prune",
        "check",
    ]
