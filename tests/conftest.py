from pathlib import Path

import pytest
from pytest_django.fixtures import Settings


@pytest.fixture(autouse=True)
def _data_dir(settings: Settings, tmp_path: Path) -> None:
    """Keep anything a test writes to the data directory out of the source tree."""
    settings.NETRECON_DATA_DIR = tmp_path
