"""Management command: collector, the collector container's long-running process."""

import threading
from typing import Any, override

from django.core.management.base import BaseCommand, CommandParser

from netrecon.collector import runner


class Command(BaseCommand):
    help = "Run the collector until SIGTERM or SIGINT."

    @override
    def add_arguments(self, parser: CommandParser) -> None:
        parser.add_argument("--interval", type=float, default=60.0, help="Seconds between passes (default: 60).")
        parser.add_argument("--once", action="store_true", help="Run a single pass and exit.")

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        if options["once"]:
            runner.run_once(options["interval"])
            return
        stop = threading.Event()
        runner.stop_on_signals(stop)
        runner.run(stop, options["interval"])
