"""Management command: set_published_app_aud.

Sets published apps' blank AUDs from their Access applications. ``netrecon-cf
apply`` runs it once the applications exist.
"""

from typing import Any, override

from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction

from netrecon.cloudflare import published
from netrecon.core.models import PublishedApp


class Command(BaseCommand):
    help = "Set published apps' blank AUDs, for netrecon-cf apply."

    @override
    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("pairs", nargs="+", metavar="NAME=AUD")

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        with transaction.atomic():
            for pair in options["pairs"]:
                self._set(pair)

    def _set(self, pair: str) -> None:
        name, sep, value = pair.rpartition("=")
        if not sep or not name:
            raise CommandError(f"bad argument: {pair}")
        try:
            aud = published.clean_aud(value)
        except published.AppError as e:
            raise CommandError(str(e)) from e
        if not aud:
            raise CommandError(f"{name}: empty AUD")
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
