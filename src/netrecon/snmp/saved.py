"""The SNMPv3 credentials saved in netrecon's admin, fetched with ``manage.py snmp_credentials``.

It runs in netrecon's web container with ``docker exec``, over SSH when
netrecon runs on another machine, as ``netrecon-cf`` does.
"""

import argparse
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from netrecon.cloudflare import host
from netrecon.cloudflare.published import AppError

COMMAND = ("snmp_credentials",)
DEFAULT_USER = "netrecon"

Manage = Callable[[str | None, Sequence[str], str], bytes]


class SavedCredentialsError(AppError):
    pass


@dataclass(frozen=True)
class Saved:
    user: str
    authpass: str
    privpass: str


def parse(output: bytes) -> Saved:
    try:
        data = json.loads(output)
    except ValueError:
        raise SavedCredentialsError("netrecon's snmp_credentials didn't print JSON") from None
    fields = ("user", "authpass", "privpass")
    if not isinstance(data, dict) or not all(isinstance(data.get(field), str) for field in fields):
        raise SavedCredentialsError(f"netrecon's snmp_credentials didn't print {', '.join(fields)}")
    return Saved(data["user"], data["authpass"], data["privpass"])


def manage_here_or_over_ssh(netrecon_host: str | None, argv: Sequence[str], what: str) -> bytes:
    return host.manage(netrecon_host, argv, what, ssh_option="--netrecon")


def fetch(netrecon_host: str | None, manage: Manage = manage_here_or_over_ssh) -> Saved:
    return parse(manage(netrecon_host, COMMAND, "reading the SNMPv3 credentials"))


def resolve(args: argparse.Namespace, manage: Manage = manage_here_or_over_ssh) -> argparse.Namespace:
    """Fill in the credentials the command line left out from netrecon's saved ones.

    Only fetches them when a passphrase is missing or ``--netrecon`` is given,
    and what the command line gives wins.
    """
    if args.authpass is not None and args.privpass is not None and args.netrecon is None:
        args.user = args.user or DEFAULT_USER
        return args
    saved = fetch(args.netrecon, manage)
    args.user = args.user or saved.user
    args.authpass = args.authpass or saved.authpass
    args.privpass = args.privpass or saved.privpass
    return args
