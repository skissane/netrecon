from pathlib import Path

import pytest
from pytest_django.fixtures import Settings


@pytest.fixture(autouse=True)
def _data_dir(settings: Settings, tmp_path: Path) -> None:
    """Keep anything a test writes to the data directory out of the source tree,
    and isolate tests from any host-installed OUI database."""
    settings.NETRECON_DATA_DIR = tmp_path
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    settings.NETRECON_JWT_PRIVATE_KEY_FILE = tmp_path / "jwt_private_key.pem"
    settings.NETRECON_OUI_FILE = None
