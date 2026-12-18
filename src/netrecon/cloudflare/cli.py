"""``netrecon-cf``: the Cloudflare configuration netrecon runs behind (#192)."""

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from netrecon.cloudflare import credentials, dump
from netrecon.cloudflare.api import Client, CloudflareError, Fetch, urllib_fetch

PROG = "netrecon-cf"
# src/netrecon/cloudflare/cli.py -> the checkout's root.
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT = REPO_ROOT / "local" / "cloudflare" / "dump.yaml"


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=PROG, description="Cloudflare configuration for netrecon.")
    commands = parser.add_subparsers(dest="command", required=True)
    dump_parser = commands.add_parser("dump", help="write the current configuration as YAML")
    dump_parser.add_argument("--account", help="account id or name (default: the only account)")
    dump_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output file, - for stdout (default: {DEFAULT_OUTPUT})",
    )
    return parser.parse_args(argv)


def write_private(path: Path, text: str) -> None:
    """Writes ``text`` readable only by its owner, since it names real hosts and emails."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    tmp.replace(path)


def run_dump(args: argparse.Namespace, system: credentials.System, fetch: Fetch) -> None:
    client = Client(credentials.find_token(system), fetch)
    text = dump.to_yaml(dump.normalize(dump.fetch(client, args.account)))
    if str(args.output) == "-":
        sys.stdout.write(text)
        return
    write_private(args.output, text)
    print(f"wrote {args.output}")


def main(
    argv: Sequence[str] | None = None, system: credentials.System | None = None, fetch: Fetch = urllib_fetch
) -> int:
    args = parse_args(argv)
    try:
        run_dump(args, system or credentials.default_system(), fetch)
    except (CloudflareError, credentials.CredentialsError) as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"{PROG}: {e.filename or ''}: {e.strerror}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
