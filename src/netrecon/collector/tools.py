"""Running the external tools the sources depend on (``ip``, ``arp-scan`` and so on)."""

import subprocess
from collections.abc import Sequence


class ToolError(Exception):
    """A tool couldn't be run, timed out, or exited with an error."""


def run_tool(args: Sequence[str], *, timeout: float) -> str:
    """Run ``args`` and return its standard output. Raises ToolError, with the
    tool's standard error, if it fails or takes longer than ``timeout`` seconds."""
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except FileNotFoundError as e:
        raise ToolError(f"{args[0]} not found") from e
    except subprocess.TimeoutExpired as e:
        raise ToolError(f"{args[0]} timed out after {timeout:g}s") from e
    if completed.returncode != 0:
        raise ToolError(f"{args[0]} exited with status {completed.returncode}: {completed.stderr.strip()}")
    return completed.stdout
