"""Management command: healthcheck, which prints the app's health checks (see
collector/health.py). ``install.py --check`` runs it with ``--json`` in the web
container."""

import json
from typing import Any, override

from django.core.management.base import BaseCommand, CommandError, CommandParser

from netrecon.collector import health


class Command(BaseCommand):
    help = "Check the database, the collector's sources and what they've found, and print the results."

    @override
    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument(
            "--json", action="store_true", help="Print the results as a JSON list, and exit 0 whatever they are."
        )

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        checks = health.run_checks()
        if options["json"]:
            self.stdout.write(json.dumps([check.as_dict() for check in checks]))
            return
        for check in checks:
            self.stdout.write(f"{check.status.upper():8} {check.name}: {check.detail}")
        status = health.overall(checks)
        if status != health.Status.OK:
            raise CommandError(f"The health check {'failed' if status == health.Status.FAILED else 'is pending'}")
