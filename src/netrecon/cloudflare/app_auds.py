"""Saves published apps' blank AUDs in netrecon from their Access applications, once apply has made them.

That's the AUD of each app's own application, and of each of its service token paths' (#296).
"""

import shlex
import sys
from collections.abc import Sequence
from dataclasses import replace

from netrecon.cloudflare import check, host
from netrecon.cloudflare.api import JSONObject
from netrecon.cloudflare.published import App

SET_COMMAND = "set_published_app_aud"


def missing(targets: Sequence[App]) -> list[str]:
    """The published apps, and their service token paths, that have no AUD yet."""
    found = []
    for target in targets:
        if not target.name:
            continue
        if not target.aud:
            found.append(target.name)
        found += [f"{target.name} {path.path}" for path in target.paths if not path.aud]
    return found


def _with_auds(target: App, aud: str, paths: dict[str, str]) -> App:
    new_paths = tuple(replace(path, aud=path.aud or paths.get(path.path, "")) for path in target.paths)
    return replace(target, aud=target.aud or aud, paths=new_paths)


def save(raw: JSONObject, targets: Sequence[App], ssh_host: str | None, *, from_file: bool) -> list[App]:
    """``targets`` with the missing AUDs from ``raw`` saved in netrecon, or the command printed with --apps."""
    argv = [SET_COMMAND]
    saved = []
    for target in targets:
        if not target.name or not missing([target]):
            saved.append(target)
            continue
        report = check.check_target(raw, target)
        if not target.aud and report.aud:
            argv.append(f"{target.name}={report.aud}")
        elif not target.aud:
            print(f"netrecon-cf: {target.name}: no Access application AUD", file=sys.stderr)
        paths = dict(report.path_auds)
        for path in target.paths:
            if path.aud:
                continue
            if path.path in paths:
                argv += ["--path-aud", target.name, path.path, paths[path.path]]
            else:
                print(f"netrecon-cf: {target.name}: {path.path}: no Access application AUD", file=sys.stderr)
        saved.append(_with_auds(target, report.aud or "", paths))
    if len(argv) == 1:
        return list(targets)
    if from_file:
        print(f"on netrecon's host, run: {shlex.join(host.command(None, argv))}")
        return list(targets)
    sys.stdout.write(host.manage(ssh_host, argv, "saving AUDs").decode(errors="replace"))
    return saved
