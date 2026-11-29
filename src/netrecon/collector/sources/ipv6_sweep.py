"""Source: the IPv6 sweep. One echo request to all nodes (``ff02::1``) on the
LAN interface, so the kernel's neighbour table learns about IPv6 hosts, then
a read of the neighbour table to attach MACs to the addresses that replied.

The sweep pings twice: once from the default (link-local) source address, and
once from the collector's global address, because hosts then reply from their
global addresses too (the Phase 0 spike, docs/spike.md). Many devices (Windows,
some Android) don't answer multicast echo at all; the MLD query (Phase 3) is
for those.

The raw output of a run is every command's output, each after a ``$ <command>``
line, so ``parse`` can split it again and the admin shows what was run.
"""

import dataclasses
import ipaddress
import logging
import re
import shlex
from collections.abc import Sequence
from datetime import datetime

from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.collector.tools import run_tool

logger = logging.getLogger(__name__)

SOURCE = "ipv6_sweep"

ALL_NODES = "ff02::1"

# ``-i 3 -w 2`` sends one request and listens for 2 seconds, exiting before a
# second request is due. ``-n`` keeps ping from looking up names.
_PING = ("ping", "-6", "-n", "-i", "3", "-w", "2")

# ping exits with 1 when nothing replied, which isn't an error here.
_PING_OK = (0, 1)

_PROMPT = "$ "

# "64 bytes from fe80::14%eth1: icmp_seq=1 ttl=64 time=0.51 ms (DUP!)"
_REPLY = re.compile(r"^\d+ bytes from ([0-9A-Fa-f:.]+)(?:%[^:\s]+)?: ")


def ping_command(interface: str, source: ipaddress.IPv6Address | None = None) -> list[str]:
    """The ping to all nodes on ``interface``, from ``source`` if given."""
    args = list(_PING)
    if source is not None:
        args += ["-I", str(source)]
    return [*args, f"{ALL_NODES}%{interface}"]


def neigh_command(interface: str) -> list[str]:
    return ["ip", "-j", "neigh", "show", "dev", interface]


def run(
    interface: str,
    source: ipaddress.IPv6Address | None,
    *,
    timeout: float = 10,
) -> str:
    """Ping all nodes on ``interface`` (a second time from ``source``, if
    given), then read its neighbour table. Returns every command's output,
    each after a ``$ <command>`` line."""
    commands: list[tuple[list[str], tuple[int, ...]]] = [(ping_command(interface), _PING_OK)]
    if source is not None:
        commands.append((ping_command(interface, source), _PING_OK))
    commands.append((neigh_command(interface), (0,)))
    sections = []
    for args, ok in commands:
        output = run_tool(args, timeout=timeout, ok_returncodes=ok)
        if output and not output.endswith("\n"):
            output += "\n"
        sections.append(f"{_PROMPT}{shlex.join(args)}\n{output}")
    return "".join(sections)


def split_sections(text: str) -> list[tuple[str, str]]:
    """``(command, output)`` for each section of ``run``'s output."""
    sections: list[tuple[str, list[str]]] = []
    for line in text.splitlines(keepends=True):
        if line.startswith(_PROMPT):
            sections.append((line.removeprefix(_PROMPT).strip(), []))
        elif sections:
            sections[-1][1].append(line)
    return [(command, "".join(lines)) for command, lines in sections]


def parse_replies(text: str) -> set[ipaddress.IPv6Address]:
    """The addresses that replied in ``ping`` output, duplicates (``DUP!``)
    included, without their zone (``%eth1``)."""
    replies = set()
    for line in text.splitlines():
        match = _REPLY.match(line)
        if match is None:
            continue
        try:
            address = ipaddress.ip_address(match.group(1))
        except ValueError:
            logger.warning("Skipping ping reply %r: not an IP address", line)
            continue
        if isinstance(address, ipaddress.IPv6Address):
            replies.add(address)
    return replies


def observations(
    replies: set[ipaddress.IPv6Address], neighbours: Sequence[Observation], seen: datetime
) -> list[Observation]:
    """The neighbour-table observations for addresses that replied, as this
    source's. Replies with no neighbour entry (such as the collector's own)
    are left out, since without a MAC they belong to no interface."""
    found = [
        dataclasses.replace(neighbour, source=SOURCE, seen=seen)
        for neighbour in neighbours
        if neighbour.address in replies
    ]
    missing = len(replies) - len({o.address for o in found})
    if missing:
        logger.info("%d of %d addresses that replied have no neighbour entry", missing, len(replies))
    return found


def parse(text: str, seen: datetime) -> list[Observation]:
    """Observations for the addresses that replied to the pings in ``run``'s
    output, with MACs from its neighbour table."""
    replies: set[ipaddress.IPv6Address] = set()
    neighbours: list[Observation] = []
    for command, output in split_sections(text):
        program = shlex.split(command)[0] if command else ""
        if program == "ping":
            replies |= parse_replies(output)
        elif program == "ip":
            neighbours += neigh.parse(output, seen)
    return observations(replies, neighbours, seen)
