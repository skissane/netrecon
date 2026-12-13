"""Management command: ai_usage_config, which prints JSON with netrecon's SSH
public key and the collector's LAN addresses. ``install/ai_usage_setup.py``
runs it in the web container when called on netrecon's own host."""

import json
from typing import Any, override

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from netrecon.collector import sshkey


class Command(BaseCommand):
    help = "Print netrecon's SSH public key and collector addresses as JSON for ai_usage_setup.py."

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        try:
            public_key = sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
        except OSError as error:
            raise CommandError(f"could not read SSH client key: {error}") from None
        if public_key is None:
            raise CommandError("SSH client key not created yet")
        self.stdout.write(json.dumps({"key": public_key, "sources": sshkey.collector_sources()}))
