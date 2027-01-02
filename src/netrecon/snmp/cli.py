"""``netrecon-snmp``: set up and check SNMPv3 agents."""

import argparse
import sys
from collections.abc import Callable, Sequence

from netrecon.cloudflare.published import AppError
from netrecon.snmp import PROG, check, client, dump, saved, setup


def passphrase(value: str) -> str:
    """An argparse type for a passphrase, which SNMPv3 needs to be at least 8 characters (RFC 3414 11.2)."""
    if len(value) < setup.MIN_PASSPHRASE:
        raise argparse.ArgumentTypeError(f"must be at least {setup.MIN_PASSPHRASE} characters")
    return value


def add_credentials(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "credentials",
        "Any of these left out come from the ones saved in netrecon's admin, "
        "fetched from its web container with docker exec.",
    )
    group.add_argument("--user", help=f"SNMPv3 user name (default: netrecon's saved one, else {saved.DEFAULT_USER})")
    group.add_argument(
        "--authpass",
        type=passphrase,
        help=f"SHA authentication passphrase (at least {setup.MIN_PASSPHRASE} characters)",
    )
    group.add_argument(
        "--privpass",
        type=passphrase,
        help=f"AES privacy passphrase (at least {setup.MIN_PASSPHRASE} characters)",
    )
    group.add_argument(
        "--netrecon",
        metavar="HOST",
        help="fetch the saved credentials from netrecon on HOST over SSH (default: this machine, if needed)",
    )


def add_agent(parser: argparse.ArgumentParser) -> None:
    """The arguments that say which agent to query and how."""
    parser.add_argument("host", help="the agent's host name or address")
    parser.add_argument(
        "--port", type=int, default=client.DEFAULT_PORT, help=f"UDP port (default: {client.DEFAULT_PORT})"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=client.DEFAULT_TIMEOUT,
        help=f"seconds to wait for each reply (default: {client.DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=client.DEFAULT_RETRIES,
        help=f"times to resend a request that gets no reply (default: {client.DEFAULT_RETRIES})",
    )
    add_credentials(parser)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog=PROG, description="Set up and check SNMPv3 agents.")
    commands = parser.add_subparsers(dest="command", required=True)

    setup_parser = commands.add_parser(
        "setup",
        help="configure snmpd on a macOS or Ubuntu machine over SSH",
        description="Configure SNMPv3 (authPriv) on a macOS or Ubuntu machine over SSH.",
    )
    setup_parser.add_argument("target", help="SSH target, such as user@host")
    add_credentials(setup_parser)

    check_parser = commands.add_parser(
        "check",
        help="check that the user can authenticate to an SNMPv3 agent",
        description="Authenticate to an SNMPv3 agent with authPriv and read its system group.",
    )
    add_agent(check_parser)

    dump_parser = commands.add_parser(
        "dump",
        help="walk an SNMPv3 agent and print what it exposes",
        description=dump.__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_agent(dump_parser)
    dump_parser.add_argument(
        "root", nargs="?", default=dump.DEFAULT_ROOT, help=f"the subtree to walk (default: {dump.DEFAULT_ROOT})"
    )
    dump_parser.add_argument(
        "--show", choices=dump.SHOW_CHOICES, default="values", help="what to print for each variable (default: values)"
    )
    dump_parser.add_argument(
        "--unknown-only", action="store_true", help="only print variables the bundled OID table doesn't name"
    )
    dump_parser.add_argument(
        "--max-repetitions",
        type=int,
        default=client.DEFAULT_MAX_REPETITIONS,
        help=f"variables to ask for in each request (default: {client.DEFAULT_MAX_REPETITIONS})",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    commands: dict[str, Callable[[argparse.Namespace], int]] = {
        "setup": setup.main,
        "check": check.main,
        "dump": dump.main,
    }
    try:
        saved.resolve(args)
    except AppError as error:
        print(f"{PROG}: {error}", file=sys.stderr)
        return 1
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
