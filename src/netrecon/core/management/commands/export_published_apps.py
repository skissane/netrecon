"""Management command: export_published_apps.

Prints the enabled published apps as YAML for ``netrecon-cf check`` and
``netrecon-cf apply``, e.g. ``docker exec netrecon-web-1 python manage.py
export_published_apps``.
"""

from typing import Any, override

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from netrecon.cloudflare import published
from netrecon.core.models import PublishedApp


class Command(BaseCommand):
    help = "Print the enabled published apps as YAML, for netrecon-cf."

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        apps = [app.as_app() for app in PublishedApp.objects.filter(enabled=True)]
        # NETRECON_PUBLIC_HOSTS can change after an app is saved.
        for app in apps:
            if app.hostname in settings.NETRECON_PUBLIC_HOSTS:
                raise CommandError(f"{app.hostname} is netrecon's own hostname")
        self.stdout.write(published.to_yaml(apps), ending="")
