"""``netrecon-cf``: the Cloudflare configuration netrecon runs behind (#192)."""

import argparse
import os
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

from netrecon.cloudflare import apply, check, credentials, dump, published
from netrecon.cloudflare.api import Client, CloudflareError, Fetch, Send, urllib_fetch, urllib_send

PROG = "netrecon-cf"
# src/netrecon/cloudflare/cli.py -> the checkout's root.
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT = REPO_ROOT / "local" / "cloudflare" / "dump.yaml"
# netrecon's own entry, when it isn't given with --hostname.
OWN_FILE = REPO_ROOT / "local" / "cloudflare" / "netrecon.yaml"
TTY = "/dev/tty"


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
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--account", help="account id or name (default: the only account)")
    common.add_argument("--hostname", help=f"public hostname serving netrecon (default: read {OWN_FILE})")
    common.add_argument(
        "--email",
        action="append",
        dest="emails",
        help="allowed email address (repeatable)",
    )
    common.add_argument(
        "--port",
        type=int,
        help=f"netrecon web port (default: {check.DEFAULT_WEB_PORT})",
    )
    common.add_argument("--apps", help="YAML file of other apps, from export_published_apps, - for stdin")
    commands.add_parser("check", parents=[common], help="check the configuration against what netrecon needs")
    action = commands.add_parser("apply", parents=[common], help="fix the configuration so check passes")
    action.add_argument("--yes", action="store_true", help="skip confirmation")
    action.add_argument("--dry-run", action="store_true", help="only print the plan")
    action.add_argument("--tunnel", help="remote tunnel id or name for missing ingress")
    action.add_argument("--origin", help="netrecon's HTTP origin hostname (default for new rules: localhost)")
    args = parser.parse_args(argv)
    if args.command in ("check", "apply"):
        if problem := _own_flags_problem(args):
            parser.error(problem)
    return args


def _own_flags_problem(args: argparse.Namespace) -> str | None:
    """What's wrong with the flags describing netrecon's own entry, if anything."""
    if args.hostname is None:
        origin = getattr(args, "origin", None)
        return "--email, --port and --origin need --hostname" if args.emails or args.port or origin else None
    if not args.emails:
        return "--hostname needs --email"
    if not dump.norm_host(args.hostname):
        return "--hostname must not be empty"
    if any(not email.strip() for email in args.emails):
        return "--email must not be empty"
    if args.port is not None and not 1 <= args.port <= 65535:
        return "--port must be between 1 and 65535"
    return None


def write_private(path: Path, text: str) -> None:
    """Writes ``text`` readable only by its owner, since it names real hosts and emails."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def run_dump(args: argparse.Namespace, system: credentials.System, fetch: Fetch) -> None:
    client = Client(credentials.find_token(system), fetch)
    text = dump.to_yaml(dump.normalize(dump.fetch(client, args.account)))
    if str(args.output) == "-":
        sys.stdout.write(text)
        return
    write_private(args.output, text)
    print(f"wrote {args.output}")


def _own_app(args: argparse.Namespace, own_file: Path) -> published.App:
    if args.hostname is None:
        try:
            data = own_file.read_bytes()
        except FileNotFoundError:
            raise published.AppError(f"no --hostname and no {own_file}") from None
        try:
            return published.parse_app(data)
        except published.AppError as e:
            raise published.AppError(f"{own_file}: {e}") from e
    return published.App(
        hostname=published.clean_hostname(args.hostname),
        port=args.port or check.DEFAULT_WEB_PORT,
        emails=published.clean_emails(args.emails),
        origin=published.clean_origin(getattr(args, "origin", None) or ""),
    )


def _targets(args: argparse.Namespace, own_file: Path) -> list[published.App]:
    own = _own_app(args, own_file)
    if args.apps is None:
        return [own]
    data = sys.stdin.buffer.read() if args.apps == "-" else Path(args.apps).read_bytes()
    try:
        return published.combine(own, published.parse_apps(data))
    except published.AppError as e:
        raise published.AppError(f"{'stdin' if args.apps == '-' else args.apps}: {e}") from e


def _ask_terminal(prompt: str) -> str:
    """``input``, for when stdin is the apps file."""
    try:
        with open(TTY, "r+b", buffering=0) as tty:
            tty.write(prompt.encode())
            return tty.readline().decode(errors="replace")
    except OSError as e:
        raise CloudflareError("no terminal to confirm on; use --yes") from e


def _run(args: argparse.Namespace, system: credentials.System, fetch: Fetch, send: Send, own_file: Path) -> int:
    if args.command == "dump":
        run_dump(args, system, fetch)
        return 0
    targets = _targets(args, own_file)
    client = Client(credentials.find_token(system), fetch, send=send)
    if args.command == "check":
        return check.print_reports(dump.fetch(client, args.account), targets)
    ask: Callable[[str], str] = _ask_terminal if args.apps == "-" else input
    return apply.run(client, args, targets, ask)


def main(
    argv: Sequence[str] | None = None,
    system: credentials.System | None = None,
    fetch: Fetch = urllib_fetch,
    *,
    send: Send = urllib_send,
    own_file: Path = OWN_FILE,
) -> int:
    args = parse_args(argv)
    try:
        return _run(args, system or credentials.default_system(), fetch, send, own_file)
    except (CloudflareError, credentials.CredentialsError, published.AppError) as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        where = f"{e.filename}: " if e.filename else ""
        print(f"{PROG}: {where}{e.strerror or e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
