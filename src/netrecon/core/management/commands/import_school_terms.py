from pathlib import Path
from typing import Any, override

from django.core.management.base import BaseCommand, CommandError, CommandParser

from netrecon.core.models import Jurisdiction
from netrecon.core.school_days import import_school_terms


class Command(BaseCommand):
    help = "Import a full year's school terms from a NSW Education ICS file."

    @override
    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("calendar", type=Path)
        parser.add_argument("--jurisdiction", default="NSW")

    @override
    def handle(self, *args: Any, **options: Any) -> str:
        code = options["jurisdiction"]
        try:
            year = import_school_terms(options["calendar"].read_bytes(), code)
        except Jurisdiction.DoesNotExist as exc:
            raise CommandError(f"Unknown jurisdiction: {code}") from exc
        except (OSError, ValueError) as exc:
            raise CommandError(f"Cannot import school terms: {exc}") from exc
        return f"Imported four school terms for {code} {year}."
