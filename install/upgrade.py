#!/usr/bin/env python3
"""Upgrade netrecon on this host from the checkout it was installed from.

Installed as ``/usr/local/sbin/netrecon-upgrade`` by ``install/install.py``.
It checks that the checkout is clean and on ``master``, runs ``git pull --ff-only``
as the checkout's non-root owner so ``.git`` stays user-owned, and then runs the
newly pulled ``install/install.py``, passing it every other argument.

It uses only the standard library and runs on the host's own Python, so it must
keep working on Python 3.12 (Ubuntu 24.04's): ruff checks it against 3.12.
"""

import argparse
import dataclasses
import os
import pwd
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
BRANCH = "master"


class UpgradeError(Exception):
    """Something stops the upgrade; the message says what, for the user."""


@dataclasses.dataclass(frozen=True)
class Owner:
    """The non-root user who owns the checkout."""

    uid: int
    gid: int
    name: str
    home: str
    extra_groups: tuple[int, ...]


def resolve_owner(repo_dir: Path) -> Owner:
    """Return the non-root user who owns ``repo_dir``, refusing if root owns it."""
    try:
        st_uid = repo_dir.stat().st_uid
    except OSError as error:
        raise UpgradeError(f"can't stat {repo_dir}: {error}") from None
    if st_uid == 0:
        raise UpgradeError(f"{repo_dir} is owned by root; refusing to run git as root")
    try:
        entry = pwd.getpwuid(st_uid)
    except KeyError:
        raise UpgradeError(f"checkout owner UID {st_uid} has no passwd entry") from None
    extra_groups = tuple(os.getgrouplist(entry.pw_name, entry.pw_gid))
    return Owner(
        uid=entry.pw_uid,
        gid=entry.pw_gid,
        name=entry.pw_name,
        home=entry.pw_dir,
        extra_groups=extra_groups,
    )


class System:
    """Everything upgrade.py reads from or does to the host, so tests can replace it."""

    def is_root(self) -> bool:
        return os.geteuid() == 0

    def checkout_owner(self, repo_dir: Path) -> Owner:
        return resolve_owner(repo_dir)

    def run_git(self, repo_dir: Path, git_args: Sequence[str], owner: Owner, *, timeout: float = 300) -> str:
        """Run git against ``repo_dir`` as ``owner`` (dropping privileges when root)."""
        command = ["git", "-C", str(repo_dir), *git_args]
        # Fail rather than wait for credentials nobody will type.
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        try:
            if self.is_root():
                env.update(HOME=owner.home, USER=owner.name, LOGNAME=owner.name)
                result = subprocess.run(
                    command,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    user=owner.uid,
                    group=owner.gid,
                    extra_groups=owner.extra_groups,
                    env=env,
                )
            else:
                result = subprocess.run(
                    command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env
                )
        except FileNotFoundError:
            raise UpgradeError("git: command not found") from None
        except subprocess.TimeoutExpired:
            raise UpgradeError(f"`{' '.join(command)}` took too long") from None
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip() or f"exit status {result.returncode}"
            raise UpgradeError(f"`{' '.join(command)}` failed: {detail}")
        return result.stdout or ""

    def run_installer(self, script: Path, args: Sequence[str]) -> int:
        """Run ``install.py`` in a fresh Python process and return its exit status."""
        return subprocess.run([sys.executable, str(script), *args]).returncode

    def say(self, message: str) -> None:
        print(message, flush=True)


def parse_args(argv: Sequence[str]) -> tuple[argparse.Namespace, list[str]]:
    """Return upgrade.py's own options and the rest, which go to ``install.py`` unchanged."""
    parser = argparse.ArgumentParser(
        prog="netrecon-upgrade",
        usage="%(prog)s [--dry-run] [install.py options]",
        description="Pull master and run install.py. Other options go to install.py.",
    )
    parser.add_argument("--dry-run", action="store_true", help="don't pull; run install.py --dry-run")
    return parser.parse_known_args(argv)


def installer_args(args: argparse.Namespace, rest: Sequence[str]) -> list[str]:
    """The arguments to pass to ``install/install.py``."""
    return [*(["--dry-run"] if args.dry_run else []), *rest]


def upgrade(args: argparse.Namespace, rest: Sequence[str], system: System, repo_dir: Path) -> int:
    """Validate git state, fast-forward master as the checkout's owner, and run ``install.py``."""
    if not args.dry_run and not system.is_root():
        raise UpgradeError("must be run as root (use sudo)")
    owner = system.checkout_owner(repo_dir)
    branch = system.run_git(repo_dir, ["branch", "--show-current"], owner).strip()
    if not branch:
        raise UpgradeError(f"checkout is on a detached HEAD; must be on {BRANCH}")
    if branch != BRANCH:
        raise UpgradeError(f"checkout is on branch {branch!r}; must be on {BRANCH}")
    status = system.run_git(repo_dir, ["status", "--porcelain"], owner)
    if status.strip():
        raise UpgradeError("checkout has uncommitted changes")
    if not args.dry_run:
        before = system.run_git(repo_dir, ["rev-parse", "HEAD"], owner).strip()
        output = system.run_git(repo_dir, ["pull", "--ff-only"], owner)
        after = system.run_git(repo_dir, ["rev-parse", "HEAD"], owner).strip()
        if after != before and output.strip():
            system.say(output.rstrip("\n"))
    return system.run_installer(repo_dir / "install" / "install.py", installer_args(args, rest))


def main(
    argv: Sequence[str] | None = None,
    system: System | None = None,
    repo_dir: Path | None = None,
) -> int:
    args, rest = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return upgrade(args, rest, system or System(), repo_dir or REPO_DIR)
    except UpgradeError as error:
        print(f"netrecon-upgrade: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
