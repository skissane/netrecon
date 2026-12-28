#!/usr/bin/env python3
"""Upgrade netrecon on this host from the checkout it was installed from.

Installed as ``/usr/local/sbin/netrecon-upgrade`` by ``install/install.py``.
It checks that the checkout is clean and on ``master``, runs ``git pull --ff-only``
as the checkout's non-root owner so ``.git`` stays user-owned, and then runs the
newly pulled ``install/install.py``, passing it every other argument.
With ``--target``, it fetches and fast-forwards to that commit instead of master's head,
so a commit merged since the request, whose image may not be published yet, isn't installed.

It uses only the standard library and runs on the host's own Python, so it must
keep working on Python 3.12 (Ubuntu 24.04's): ruff checks it against 3.12.
"""

import argparse
import contextlib
import dataclasses
import fcntl
import json
import os
import pwd
import re
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
BRANCH = "master"
DEFAULT_UPGRADE_DIR = Path("/var/opt/netrecon/upgrade")
DEFAULT_UPGRADE_SCRIPT = Path("/usr/local/sbin/netrecon-upgrade")
STATUS_FILE = "status.json"
LOG_FILE = "upgrade.log"
LOCK_FILE = ".lock"
REQUEST_FILE = "request"
FULL_SHA = re.compile(r"[0-9a-f]{40}")
NON_RUNNING_STATES = ("idle", "ok", "failed")
# The service sets this for the commands it runs, which then print a phase
# marker (PHASE_MARKER and a name) as each phase of the upgrade starts.
PHASES_ENV = "NETRECON_UPGRADE_PHASES"
PHASE_MARKER = "::netrecon-phase::"
PHASE_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")


def mark_phase(name: str) -> None:
    """Print the marker for phase ``name``, if run by the upgrade service."""
    if os.environ.get(PHASES_ENV):
        print(f"{PHASE_MARKER}{name}", flush=True)


def parse_phase(line: str) -> str | None:
    """The phase a marker line starts, or None if ``line`` isn't one."""
    if not line.startswith(PHASE_MARKER):
        return None
    name = line[len(PHASE_MARKER) :].strip()
    return name if PHASE_NAME.fullmatch(name) else None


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


@dataclasses.dataclass(frozen=True)
class Preflight:
    """Whether the checkout is ready to upgrade, recorded in ``status.json``."""

    ok: bool
    branch: str | None
    dirty: bool | None
    head: str | None
    reason: str | None
    checked_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "branch": self.branch,
            "dirty": self.dirty,
            "head": self.head,
            "reason": self.reason,
            "checked_at": self.checked_at,
        }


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

    def now(self) -> datetime:
        return datetime.now(UTC)

    def read_text(self, path: Path) -> str | None:
        try:
            return path.read_text()
        except FileNotFoundError:
            return None

    def write_file(self, path: Path, text: str, mode: int) -> None:
        """Write ``text`` to ``path`` with ``mode`` atomically via a temporary file and rename."""
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, mode)
        with os.fdopen(fd, "w") as file:
            file.write(text)
        os.chmod(temporary, mode)
        os.replace(temporary, path)

    @contextlib.contextmanager
    def try_lock(self, path: Path) -> Iterator[bool]:
        """Acquire a non-blocking exclusive lock on ``path``, yielding whether it was acquired."""
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            yield False
            return
        try:
            os.fchmod(fd, 0o600)
            yield True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def run_logged(
        self,
        command: Sequence[str],
        log_path: Path,
        *,
        append: bool = False,
        on_phase: Callable[[str], None] | None = None,
    ) -> int:
        """Run ``command``, writing its combined stdout and stderr to ``log_path`` a line at a time, each
        line prefixed with the UTC time, and return its exit status. Phase markers go to ``on_phase``."""
        log_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_WRONLY | (os.O_APPEND if append else os.O_TRUNC)
        fd = os.open(log_path, flags, 0o644)
        os.fchmod(fd, 0o644)
        env = {**os.environ, "PYTHONUNBUFFERED": "1", PHASES_ENV: "1"}
        with os.fdopen(fd, "w") as log_file:
            try:
                process = subprocess.Popen(
                    list(command),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    env=env,
                    text=True,
                    errors="replace",
                )
            except OSError as error:
                log_file.write(f"{self.now():%H:%M:%S} netrecon-upgrade: error: {error}\n")
                log_file.flush()
                return 1
            with process:
                assert process.stdout is not None
                for line in process.stdout:
                    phase = parse_phase(line)
                    if phase is not None:
                        if on_phase is not None:
                            on_phase(phase)
                        line = f"phase {phase}"
                    line = line.removesuffix("\n")
                    log_file.write(f"{self.now():%H:%M:%S} {line}\n")
                    log_file.flush()
            return process.returncode

    def say(self, message: str) -> None:
        print(message, flush=True)


def _run_preflight(system: System, repo_dir: Path) -> tuple[Preflight, Owner | None]:
    """Inspect the checkout's owner, branch, cleanliness, and HEAD without mutating anything."""
    checked_at = system.now().isoformat()
    branch: str | None = None
    dirty: bool | None = None
    head: str | None = None
    try:
        owner = system.checkout_owner(repo_dir)
    except UpgradeError as error:
        return Preflight(ok=False, branch=None, dirty=None, head=None, reason=str(error), checked_at=checked_at), None
    try:
        branch = system.run_git(repo_dir, ["branch", "--show-current"], owner).strip() or None
        dirty = bool(system.run_git(repo_dir, ["status", "--porcelain"], owner).strip())
        head = system.run_git(repo_dir, ["rev-parse", "HEAD"], owner).strip() or None
    except UpgradeError as error:
        return (
            Preflight(ok=False, branch=branch, dirty=dirty, head=head, reason=str(error), checked_at=checked_at),
            owner,
        )

    reason: str | None = None
    if not branch:
        reason = f"checkout is on a detached HEAD; must be on {BRANCH}"
    elif branch != BRANCH:
        reason = f"checkout is on branch {branch!r}; must be on {BRANCH}"
    elif dirty:
        reason = "checkout has uncommitted changes"
    return (
        Preflight(
            ok=reason is None,
            branch=branch,
            dirty=dirty,
            head=head,
            reason=reason,
            checked_at=checked_at,
        ),
        owner,
    )


def check_preflight(system: System, repo_dir: Path) -> Preflight:
    """Return the checkout's preflight result."""
    preflight, _ = _run_preflight(system, repo_dir)
    return preflight


def render_status(
    *,
    state: str,
    from_sha: str | None,
    to_sha: str | None,
    started_at: str | None,
    finished_at: str | None,
    exit_code: int | None,
    preflight: Preflight,
    phases: Sequence[Mapping[str, object]] = (),
) -> str:
    """Render ``status.json`` as formatted JSON."""
    payload = {
        "state": state,
        "from_sha": from_sha,
        "to_sha": to_sha,
        "started_at": started_at,
        "finished_at": finished_at,
        "exit_code": exit_code,
        "preflight": preflight.to_dict(),
        "phases": list(phases),
    }
    return json.dumps(payload, indent=2) + "\n"


def init_status(system: System, repo_dir: Path, upgrade_dir: Path) -> None:
    """Create or refresh ``status.json`` in ``upgrade_dir``, leaving a running upgrade untouched.

    A ``running`` status whose lock is free was left by an interrupted upgrade, so it becomes ``failed``.
    """
    with system.try_lock(upgrade_dir / LOCK_FILE) as acquired:
        if acquired:
            _write_init_status(system, repo_dir, upgrade_dir)


def _write_init_status(system: System, repo_dir: Path, upgrade_dir: Path) -> None:
    status_path = upgrade_dir / STATUS_FILE
    existing_text = system.read_text(status_path)
    existing: dict[str, Any] | None = None
    if existing_text is not None:
        try:
            parsed = json.loads(existing_text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            existing = parsed
    preflight = check_preflight(system, repo_dir)
    if existing is not None and existing.get("state") in (*NON_RUNNING_STATES, "running"):
        phases = existing.get("phases")
        text = render_status(
            state="failed" if existing["state"] == "running" else existing["state"],
            from_sha=existing.get("from_sha"),
            to_sha=existing.get("to_sha"),
            started_at=existing.get("started_at"),
            finished_at=existing.get("finished_at"),
            exit_code=existing.get("exit_code"),
            preflight=preflight,
            phases=phases if isinstance(phases, list) else (),
        )
    else:
        text = render_status(
            state="idle",
            from_sha=None,
            to_sha=None,
            started_at=None,
            finished_at=None,
            exit_code=None,
            preflight=preflight,
        )
    system.write_file(status_path, text, 0o644)


def request_target(system: System, upgrade_dir: Path) -> str | None:
    """The commit the web UI's request names, or None if it names none."""
    text = system.read_text(upgrade_dir / REQUEST_FILE)
    try:
        data = json.loads(text or "")
    except ValueError:
        return None
    target = data.get("target_sha") if isinstance(data, dict) else None
    return target if isinstance(target, str) and FULL_SHA.fullmatch(target) else None


class Phases:
    """The upgrade's phases so far, each with its start and, once the next starts, its length in seconds."""

    def __init__(self) -> None:
        self.items: list[dict[str, object]] = []
        self._started: datetime | None = None

    def start(self, name: str, now: datetime) -> None:
        self.finish(now)
        self.items.append({"name": name, "started_at": now.isoformat(), "seconds": None})
        self._started = now

    def finish(self, now: datetime) -> None:
        if self.items and self._started is not None:
            self.items[-1]["seconds"] = round((now - self._started).total_seconds(), 1)
        self._started = None


def run_service(system: System, repo_dir: Path, upgrade_dir: Path, upgrade_script: Path) -> int:
    """Run ``netrecon-upgrade`` then ``install.py --check``, recording ``status.json`` and ``upgrade.log``.

    ``status.json`` is rewritten as each phase starts, so the web UI and CI can see where the time goes.
    """
    if not system.is_root():
        raise UpgradeError("must be run as root (use sudo)")
    lock_path = upgrade_dir / LOCK_FILE
    status_path = upgrade_dir / STATUS_FILE
    log_path = upgrade_dir / LOG_FILE
    with system.try_lock(lock_path) as acquired:
        if not acquired:
            system.say("netrecon-upgrade: upgrade already running; request ignored")
            return 0
        pre = check_preflight(system, repo_dir)
        from_sha = pre.head
        started_at = system.now().isoformat()
        phases = Phases()

        def write_running() -> None:
            text = render_status(
                state="running",
                from_sha=from_sha,
                to_sha=None,
                started_at=started_at,
                finished_at=None,
                exit_code=None,
                preflight=pre,
                phases=phases.items,
            )
            system.write_file(status_path, text, 0o644)

        def on_phase(name: str) -> None:
            phases.start(name, system.now())
            write_running()

        write_running()
        exit_code = 1
        target = request_target(system, upgrade_dir)
        try:
            command = [str(upgrade_script), *(["--target", target] if target else [])]
            step1 = system.run_logged(command, log_path, append=False, on_phase=on_phase)
            if step1 != 0:
                exit_code = step1
            else:
                on_phase("check")
                exit_code = system.run_logged(
                    [sys.executable, str(repo_dir / "install" / "install.py"), "--check"],
                    log_path,
                    append=True,
                    on_phase=on_phase,
                )
        finally:
            post = check_preflight(system, repo_dir)
            finished = system.now()
            phases.finish(finished)
            system.write_file(
                status_path,
                render_status(
                    state="ok" if exit_code == 0 else "failed",
                    from_sha=from_sha,
                    to_sha=post.head,
                    started_at=started_at,
                    finished_at=finished.isoformat(),
                    exit_code=exit_code,
                    preflight=post,
                    phases=phases.items,
                ),
                0o644,
            )
        return exit_code


def parse_args(argv: Sequence[str]) -> tuple[argparse.Namespace, list[str]]:
    """Return upgrade.py's own options and the rest, which go to ``install.py`` unchanged."""
    parser = argparse.ArgumentParser(
        prog="netrecon-upgrade",
        usage="%(prog)s [--dry-run] [--target SHA] [install.py options]",
        description="Pull master and run install.py. Other options go to install.py.",
    )
    parser.add_argument("--dry-run", action="store_true", help="don't pull; run install.py --dry-run")
    parser.add_argument(
        "--target",
        metavar="SHA",
        help="fast-forward to this commit, which must be on master's upstream, instead of its head",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--service",
        action="store_true",
        help="run as the systemd upgrade service, recording status.json and upgrade.log",
    )
    mode.add_argument(
        "--init-status",
        action="store_true",
        help="create or refresh status.json in --upgrade-dir",
    )
    parser.add_argument(
        "--upgrade-dir",
        type=Path,
        help=f"directory for status.json, upgrade.log and .lock (default: {DEFAULT_UPGRADE_DIR})",
    )
    parser.add_argument(
        "--upgrade-script",
        type=Path,
        help=f"path to the netrecon-upgrade wrapper, with --service (default: {DEFAULT_UPGRADE_SCRIPT})",
    )
    return parser.parse_known_args(argv)


def installer_args(args: argparse.Namespace, rest: Sequence[str]) -> list[str]:
    """The arguments to pass to ``install/install.py``."""
    return [*(["--dry-run"] if args.dry_run else []), *rest]


def pull(system: System, repo_dir: Path, owner: Owner, target: str | None) -> str:
    """Fast-forward the checkout to ``target``, or to its upstream's head; returns git's output."""
    if target is None:
        return system.run_git(repo_dir, ["pull", "--ff-only"], owner)
    system.run_git(repo_dir, ["fetch", "--quiet"], owner)
    try:
        system.run_git(repo_dir, ["merge-base", "--is-ancestor", target, "@{upstream}"], owner)
    except UpgradeError:
        raise UpgradeError(f"{target[:7]}: not on {BRANCH}'s upstream") from None
    return system.run_git(repo_dir, ["merge", "--ff-only", target], owner)


def upgrade(args: argparse.Namespace, rest: Sequence[str], system: System, repo_dir: Path) -> int:
    """Validate git state, fast-forward master as the checkout's owner, and run ``install.py``."""
    if not args.dry_run and not system.is_root():
        raise UpgradeError("must be run as root (use sudo)")
    mark_phase("git")
    preflight, owner = _run_preflight(system, repo_dir)
    if not preflight.ok:
        raise UpgradeError(preflight.reason or "preflight failed")
    assert owner is not None
    if args.target is not None and not FULL_SHA.fullmatch(args.target):
        raise UpgradeError(f"--target: {args.target}: not a full commit SHA")
    if not args.dry_run:
        before = preflight.head
        output = pull(system, repo_dir, owner, args.target)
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
    host = system or System()
    repo = repo_dir or REPO_DIR
    upgrade_dir = args.upgrade_dir or DEFAULT_UPGRADE_DIR
    upgrade_script = args.upgrade_script or DEFAULT_UPGRADE_SCRIPT
    try:
        if args.init_status:
            if args.dry_run or rest or args.upgrade_script is not None or args.target is not None:
                raise UpgradeError("--init-status takes only --upgrade-dir")
            init_status(host, repo, upgrade_dir)
            return 0
        if args.service:
            if args.dry_run or rest or args.target is not None:
                raise UpgradeError("--service takes only --upgrade-dir and --upgrade-script")
            return run_service(host, repo, upgrade_dir, upgrade_script)
        if args.upgrade_dir is not None or args.upgrade_script is not None:
            raise UpgradeError("--upgrade-dir and --upgrade-script need --service or --init-status")
        return upgrade(args, rest, host, repo)
    except UpgradeError as error:
        print(f"netrecon-upgrade: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
