"""``netrecon-cf``: the Cloudflare configuration netrecon runs behind (#192)."""

import argparse
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from netrecon.cloudflare import apply, check, credentials, dump, health_token, published
from netrecon.cloudflare.api import Client, CloudflareError, Fetch, Log, Send, urllib_fetch, urllib_send

PROG = "netrecon-cf"
# src/netrecon/cloudflare/cli.py -> the checkout's root.
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUTPUT = REPO_ROOT / "local" / "cloudflare" / "dump.yaml"
# netrecon's host answers in seconds; this stops an SSH connection that hangs.
EXPORT_TIMEOUT = 60
EXPORT_COMMAND = ("docker", "exec", "netrecon-web-1", "python", "manage.py", "export_published_apps")


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=PROG, description="Cloudflare configuration for netrecon.")
    commands = parser.add_subparsers(dest="command", required=True)
    verbose = argparse.ArgumentParser(add_help=False)
    verbose.add_argument("-v", "--verbose", action="store_true", help="log each request and command to stderr")
    dump_parser = commands.add_parser("dump", parents=[verbose], help="write the current configuration as YAML")
    dump_parser.add_argument("--account", help="account id or name (default: the only account)")
    dump_parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"output file, - for stdout (default: {DEFAULT_OUTPUT})",
    )
    common = argparse.ArgumentParser(add_help=False, parents=[verbose])
    common.add_argument("--account", help="account id or name (default: the only account)")
    common.add_argument("--hostname", help="public hostname serving netrecon (default: ask netrecon)")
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
    source = common.add_mutually_exclusive_group()
    source.add_argument("--ssh", metavar="HOST", help="netrecon's host, to ask over SSH (default: this machine)")
    source.add_argument("--apps", type=Path, metavar="FILE", help="read export_published_apps' output instead")
    commands.add_parser("check", parents=[common], help="check the configuration against what netrecon needs")
    action = commands.add_parser("apply", parents=[common], help="fix the configuration so check passes")
    action.add_argument("--yes", action="store_true", help="skip confirmation")
    action.add_argument("--dry-run", action="store_true", help="only print the plan")
    action.add_argument("--tunnel", help="remote tunnel id or name for new routes (default: netrecon's)")
    action.add_argument("--origin", help="netrecon's HTTP origin hostname (default for new rules: localhost)")
    action.add_argument(
        "--deploy",
        action="store_true",
        help="also set up CI's deploy application and token, passing it to --ssh HOST, then to gh secret set",
    )
    action.add_argument(
        "--rotate-deploy-token",
        action="store_true",
        help="give the deploy service token a new secret and store it (implies --deploy)",
    )
    action.add_argument(
        "--health-token",
        action="store_true",
        help="also create the read-only API token for Health, unless the host's works, and pass it to --ssh HOST",
    )
    action.add_argument(
        "--rotate-health-token",
        action="store_true",
        help="replace the health token even if it works, deleting the old one (implies --health-token)",
    )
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


def _log(args: argparse.Namespace) -> Log | None:
    """With ``--verbose``, what logs each step to stderr."""
    if not args.verbose:
        return None
    return lambda message: print(f"{PROG}: {message}", file=sys.stderr, flush=True)


def _note(args: argparse.Namespace, message: str) -> None:
    if (log := _log(args)) is not None:
        log(message)


def run_dump(args: argparse.Namespace, system: credentials.System, fetch: Fetch) -> None:
    _note(args, "finding the API token")
    client = Client(
        credentials.find_token(system), fetch, log=_log(args), refresh=lambda: credentials.find_token(system)
    )
    text = dump.to_yaml(dump.normalize(dump.fetch(client, args.account)))
    if str(args.output) == "-":
        sys.stdout.write(text)
        return
    write_private(args.output, text)
    print(f"wrote {args.output}")


def _own_app(args: argparse.Namespace) -> published.App | None:
    """netrecon's own entry from the flags, if they're given."""
    if args.hostname is None:
        return None
    return published.App(
        hostname=published.clean_hostname(args.hostname),
        port=args.port or check.DEFAULT_WEB_PORT,
        emails=published.clean_emails(args.emails),
        origin=published.clean_origin(getattr(args, "origin", None) or ""),
    )


def _run_export(host: str | None) -> bytes:
    """The export from netrecon's host, or this machine; ssh and docker print their own errors to the terminal."""
    command = EXPORT_COMMAND if host is None else ("ssh", "--", host, " ".join(EXPORT_COMMAND))
    hint = "; use --ssh HOST if netrecon runs elsewhere" if host is None else ""
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=EXPORT_TIMEOUT, check=False
        )
    except FileNotFoundError:
        raise published.AppError(f"{command[0]}: command not found{hint}") from None
    except subprocess.TimeoutExpired:
        raise published.AppError(f"{host or 'netrecon'}: export timed out after {EXPORT_TIMEOUT}s") from None
    if result.returncode:
        raise published.AppError(f"{host or 'netrecon'}: export failed (exit {result.returncode}){hint}")
    return result.stdout


def _targets(args: argparse.Namespace) -> list[published.App]:
    own = _own_app(args)
    if own is not None and args.ssh is None and args.apps is None:
        return [own]
    source = args.apps or args.ssh or "netrecon"
    if not args.apps:
        _note(args, f"{source}: export_published_apps")
    data = args.apps.read_bytes() if args.apps else _run_export(args.ssh)
    try:
        targets = published.parse_export(data).targets(own)
    except published.AppError as e:
        raise published.AppError(f"{source}: {e}") from e
    if not targets:
        raise published.AppError(f"{source}: no public hostnames or published apps")
    return targets


def _run(args: argparse.Namespace, system: credentials.System, fetch: Fetch, send: Send) -> int:
    if args.command == "dump":
        run_dump(args, system, fetch)
        return 0
    targets = _targets(args)
    creates_token = args.command == "apply" and (args.health_token or args.rotate_health_token)
    scopes = [health_token.CREATE_SCOPE] if creates_token else []
    _note(args, "finding the API token")
    client = Client(
        credentials.find_token(system, scopes=scopes),
        fetch,
        send=send,
        log=_log(args),
        # sudo and an upgrade on netrecon's host can outlast cf's access token.
        refresh=lambda: credentials.find_token(system, scopes=scopes),
    )
    if args.command == "check":
        return check.print_reports(dump.fetch(client, args.account), targets)
    return apply.run(client, args, targets)


def main(
    argv: Sequence[str] | None = None,
    system: credentials.System | None = None,
    fetch: Fetch = urllib_fetch,
    *,
    send: Send = urllib_send,
) -> int:
    args = parse_args(argv)
    try:
        return _run(args, system or credentials.default_system(), fetch, send)
    except (CloudflareError, credentials.CredentialsError, published.AppError) as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        where = f"{e.filename}: " if e.filename else ""
        print(f"{PROG}: {where}{e.strerror or e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
