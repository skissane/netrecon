"""``netrecon-snmp``: set up and check SNMPv3 agents."""

import argparse
import sys
from collections.abc import Sequence

from netrecon.snmp import PROG, check, client, setup

DEFAULT_USER = "netrecon"
MIN_PASSPHRASE = 8


def passphrase(value: str) -> str:
    """An argparse type for a passphrase, which SNMPv3 needs to be at least 8 characters (RFC 3414 11.2)."""
    if len(value) < MIN_PASSPHRASE:
        raise argparse.ArgumentTypeError(f"must be at least {MIN_PASSPHRASE} characters")
    return value


def add_credentials(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--user", default=DEFAULT_USER, help=f"SNMPv3 user name (default: {DEFAULT_USER})")
    parser.add_argument(
        "--authpass",
        required=True,
        type=passphrase,
        help=f"SHA authentication passphrase (at least {MIN_PASSPHRASE} characters)",
    )
    parser.add_argument(
        "--privpass",
        required=True,
        type=passphrase,
        help=f"AES privacy passphrase (at least {MIN_PASSPHRASE} characters)",
    )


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
    check_parser.add_argument("host", help="the agent's host name or address")
    check_parser.add_argument(
        "--port", type=int, default=client.DEFAULT_PORT, help=f"UDP port (default: {client.DEFAULT_PORT})"
    )
    check_parser.add_argument(
        "--timeout",
        type=float,
        default=client.DEFAULT_TIMEOUT,
        help=f"seconds to wait for each reply (default: {client.DEFAULT_TIMEOUT:g})",
    )
    check_parser.add_argument(
        "--retries",
        type=int,
        default=client.DEFAULT_RETRIES,
        help=f"times to resend a request that gets no reply (default: {client.DEFAULT_RETRIES})",
    )
    add_credentials(check_parser)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "setup":
        return setup.main(args)
    return check.main(args)


if __name__ == "__main__":
    sys.exit(main())
