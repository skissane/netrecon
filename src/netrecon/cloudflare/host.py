"""Runs netrecon's ``manage.py`` commands on its host over SSH, or on this machine, with ``docker exec``."""

import shlex
import subprocess
from collections.abc import Sequence

from netrecon.cloudflare.published import AppError

MANAGE = ("docker", "exec", "netrecon-web-1", "python", "manage.py")
# netrecon's host answers in seconds; this stops an SSH connection that hangs.
TIMEOUT = 60


def command(host: str | None, argv: Sequence[str]) -> tuple[str, ...]:
    """The command that runs ``manage.py argv`` on ``host``, or this machine."""
    manage = (*MANAGE, *argv)
    return manage if host is None else ("ssh", "--", host, shlex.join(manage))


def manage(host: str | None, argv: Sequence[str], what: str, ssh_option: str = "--ssh") -> bytes:
    """``manage.py argv``'s output; ssh, docker and the command print their own errors to the terminal.

    ``ssh_option`` is the caller's option for netrecon's host, named in the hint when there's no host.
    """
    run = command(host, argv)
    hint = f"; use {ssh_option} HOST if netrecon runs elsewhere" if host is None else ""
    try:
        result = subprocess.run(run, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=TIMEOUT, check=False)
    except FileNotFoundError:
        raise AppError(f"{run[0]}: command not found{hint}") from None
    except subprocess.TimeoutExpired:
        raise AppError(f"{host or 'netrecon'}: {what} timed out after {TIMEOUT}s") from None
    if result.returncode:
        raise AppError(f"{host or 'netrecon'}: {what} failed (exit {result.returncode}){hint}")
    return result.stdout
