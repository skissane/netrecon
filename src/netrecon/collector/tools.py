"""Running the external tools the sources depend on (``ip``, ``arp-scan`` and so on)."""

import subprocess
from collections.abc import Collection, Mapping, Sequence


class ToolError(Exception):
    """A tool couldn't be run, timed out, or exited with an error."""


def run_tool(
    args: Sequence[str],
    *,
    timeout: float,
    ok_returncodes: Collection[int] = (0,),
    env: Mapping[str, str] | None = None,
) -> str:
    """Run ``args`` and return its standard output. Raises ToolError, with the
    tool's standard error, if it exits with a status not in ``ok_returncodes``
    or takes longer than ``timeout`` seconds. ``env`` replaces the environment."""
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except FileNotFoundError as e:
        raise ToolError(f"{args[0]} not found") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{args[0]} timed out after {timeout:g}s") from e
    if completed.returncode not in ok_returncodes:
        raise ToolError(f"{args[0]} exited with status {completed.returncode}: {completed.stderr.strip()}")
    return completed.stdout
