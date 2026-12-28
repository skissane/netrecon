"""Saves published apps' blank AUDs in netrecon from their Access applications, once apply has made them."""

import shlex
import sys
from collections.abc import Sequence
from dataclasses import replace

from netrecon.cloudflare import check, host
from netrecon.cloudflare.api import JSONObject
from netrecon.cloudflare.published import App

SET_COMMAND = "set_published_app_aud"


def missing(targets: Sequence[App]) -> list[str]:
    """The published apps that have no AUD yet."""
    return [target.name for target in targets if target.name and not target.aud]


def save(raw: JSONObject, targets: Sequence[App], ssh_host: str | None, *, from_file: bool) -> list[App]:
    """``targets`` with the missing AUDs from ``raw`` saved in netrecon, or the command printed with --apps."""
    found: dict[str, str] = {}
    names = missing(targets)
    for target in targets:
        if target.name not in names:
            continue
        if aud := check.check_target(raw, target).aud:
            found[target.name] = aud
        else:
            print(f"netrecon-cf: {target.name}: no Access application AUD", file=sys.stderr)
    if not found:
        return list(targets)
    argv = [SET_COMMAND, *(f"{name}={aud}" for name, aud in found.items())]
    if from_file:
        print(f"on netrecon's host, run: {shlex.join(host.command(None, argv))}")
        return list(targets)
    sys.stdout.write(host.manage(ssh_host, argv, "saving AUDs").decode(errors="replace"))
    return [replace(target, aud=found.get(target.name, target.aud)) for target in targets]
