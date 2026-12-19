"""``netrecon-cf``: the Cloudflare configuration netrecon runs behind (#192)."""

import argparse
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from netrecon.cloudflare import apply, check, credentials, dump
from netrecon.cloudflare.api import Client, CloudflareError, Fetch, Send, urllib_fetch, urllib_send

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
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--account", help="account id or name (default: the only account)")
    common.add_argument("--hostname", required=True, help="public hostname serving netrecon")
    common.add_argument(
        "--email",
        required=True,
        action="append",
        dest="emails",
        help="allowed email address (repeatable)",
    )
    common.add_argument(
        "--port",
        type=int,
        default=check.DEFAULT_WEB_PORT,
        help=f"netrecon web port (default: {check.DEFAULT_WEB_PORT})",
    )
    commands.add_parser("check", parents=[common], help="check the configuration against what netrecon needs")
    action = commands.add_parser("apply", parents=[common], help="plan and repair Cloudflare configuration")
    action.add_argument("--yes", action="store_true", help="skip confirmation")
    action.add_argument("--dry-run", action="store_true", help="only print the plan")
    action.add_argument("--tunnel", help="remote tunnel id or name for missing ingress")
    action.add_argument("--origin", help="HTTP origin hostname (default for new rules: localhost)")
    args = parser.parse_args(argv)
    if args.command in ("check", "apply"):
        if not dump.norm_host(args.hostname):
            parser.error("--hostname must not be empty")
        if any(not email.strip() for email in args.emails):
            parser.error("--email must not be empty")
        if not 1 <= args.port <= 65535:
            parser.error("--port must be between 1 and 65535")
    return args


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


def run_check(args: argparse.Namespace, system: credentials.System, fetch: Fetch) -> int:
    client = Client(credentials.find_token(system), fetch)
    config = dump.normalize(dump.fetch(client, args.account))
    report = check.check_config(config, hostname=args.hostname, emails=args.emails, port=args.port)
    sys.stdout.write(check.format_report(report))
    return 0 if report.ok else 1


def main(
    argv: Sequence[str] | None = None,
    system: credentials.System | None = None,
    fetch: Fetch = urllib_fetch,
    *,
    send: Send = urllib_send,
) -> int:
    args = parse_args(argv)
    resolved_system = system or credentials.default_system()
    try:
        if args.command == "apply":
            client = Client(credentials.find_token(resolved_system), fetch, send=send)
            return apply.run(client, args)
        if args.command == "check":
            return run_check(args, resolved_system, fetch)
        run_dump(args, resolved_system, fetch)
    except (CloudflareError, credentials.CredentialsError) as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        where = f"{e.filename}: " if e.filename else ""
        print(f"{PROG}: {where}{e.strerror or e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
