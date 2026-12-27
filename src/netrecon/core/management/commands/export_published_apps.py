"""Management command: export_published_apps.

Prints netrecon's own public hostnames, port and users' emails, and the enabled
published apps, as YAML. ``netrecon-cf check`` and ``netrecon-cf apply`` run it
with ``--ssh``.
"""

from typing import Any, override

from django.core.management.base import BaseCommand, CommandError

from netrecon.cloudflare import published
from netrecon.core import published_apps


class Command(BaseCommand):
    help = "Print netrecon's own entry and the enabled published apps as YAML, for netrecon-cf."

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        export = published_apps.export()
        if any(not app.emails for app in export.netrecon):
            raise CommandError("no active user has an email address")
        self.stdout.write(published.to_yaml(export), ending="")
