"""Management command: set_published_app_aud.

Sets published apps' blank AUDs from their Access applications, and those of
their service token paths. ``netrecon-cf apply`` runs it once the applications exist.
"""

from typing import Any, override

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction

from netrecon.cloudflare import published
from netrecon.core.models import PublishedApp, PublishedAppPath


class Command(BaseCommand):
    help = "Set published apps' blank AUDs, for netrecon-cf apply."

    @override
    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("pairs", nargs="*", metavar="NAME=AUD")
        parser.add_argument(
            "--path-aud",
            nargs=3,
            action="append",
            default=[],
            metavar=("NAME", "PATH", "AUD"),
            help="set the AUD of a service token path",
        )

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        if not options["pairs"] and not options["path_aud"]:
            raise CommandError("nothing to set")
        with transaction.atomic():
            for pair in options["pairs"]:
                self._set(pair)
            for name, path, value in options["path_aud"]:
                self._set_path(name, path, value)

    def _set_path(self, name: str, path: str, value: str) -> None:
        aud = _clean_aud(name, value)
        try:
            path = published.clean_path(path)
        except published.AppError as e:
            raise CommandError(f"{name}: {e}") from e
        app = PublishedApp.objects.filter(name=name).first()
        if app is None or path not in app.token_reach()[1]:
            raise CommandError(f"{name}: no such service token path: {path}")
        found, _ = PublishedAppPath.objects.get_or_create(app=app, path=path)
        if found.aud == aud:
            return
        if found.aud:
            raise CommandError(f"{name}: {path}: AUD already set")
        found.aud = aud
        found.save(update_fields=["aud"])
        self.stdout.write(f"{name}: {path}: AUD {aud}")

    def _set(self, pair: str) -> None:
        name, sep, value = pair.rpartition("=")
        if not sep or not name:
            raise CommandError(f"bad argument: {pair}")
        aud = _clean_aud(name, value)
        app = PublishedApp.objects.filter(name=name).first()
        if app is None:
            raise CommandError(f"{name}: no such published app")
        if app.aud == aud:
            return
        if app.aud:
            raise CommandError(f"{name}: AUD already set")
        app.aud = aud
        app.save(update_fields=["aud"])
        self.stdout.write(f"{name}: AUD {aud}")


def _clean_aud(name: str, value: str) -> str:
    try:
        aud = published.clean_aud(value)
    except published.AppError as e:
        raise CommandError(str(e)) from e
    if not aud:
        raise CommandError(f"{name}: empty AUD")
    return aud
