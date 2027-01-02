"""Management command: snmp_credentials, which prints the saved SNMPv3 user
and passphrases as JSON. ``netrecon-snmp`` runs it in the web container, over
SSH or on this machine, when it isn't given the passphrases."""

import json
from typing import Any, override

from django.core.management.base import BaseCommand, CommandError

from netrecon.inventory.models import SnmpCredentials


class Command(BaseCommand):
    help = "Print the saved SNMPv3 user and passphrases as JSON, for netrecon-snmp."

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        saved = SnmpCredentials.objects.first()
        if saved is None:
            raise CommandError("no SNMPv3 credentials saved; add them in the admin under SNMPv3 credentials")
        self.stdout.write(
            json.dumps({"user": saved.user, "authpass": saved.auth_passphrase, "privpass": saved.priv_passphrase})
        )
