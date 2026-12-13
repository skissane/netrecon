import io
import json
from ipaddress import IPv6Address, ip_network
from pathlib import Path

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from pytest_django.fixtures import Settings

from netrecon.collector import sshkey


def test_ai_usage_config_outputs_key_and_sources(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    settings.NETRECON_LAN_IP_RANGE = ip_network("192.0.2.250/32")
    settings.NETRECON_LAN_IP6 = IPv6Address("2001:db8:0:1::7")
    sshkey.ensure_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    public = sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    assert public is not None

    out = io.StringIO()
    call_command("ai_usage_config", stdout=out)
    assert json.loads(out.getvalue()) == {"key": public, "sources": ["192.0.2.250/32", "2001:db8:0:1::7"]}


def test_ai_usage_config_without_lan_addresses(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    settings.NETRECON_LAN_IP_RANGE = None
    settings.NETRECON_LAN_IP6 = None
    sshkey.ensure_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    public = sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    assert public is not None

    out = io.StringIO()
    call_command("ai_usage_config", stdout=out)
    assert json.loads(out.getvalue()) == {"key": public, "sources": []}


def test_ai_usage_config_missing_key(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    with pytest.raises(CommandError, match="SSH client key not created yet"):
        call_command("ai_usage_config")


def test_ai_usage_config_unreadable_key(settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"

    def fail(path: Path) -> str | None:
        raise PermissionError("permission denied")

    monkeypatch.setattr(sshkey, "read_public_key", fail)
    with pytest.raises(CommandError, match="could not read SSH client key: permission denied"):
        call_command("ai_usage_config")
