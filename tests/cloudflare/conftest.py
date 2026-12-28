"""Fixtures the ``netrecon-cf`` tests share."""

from pathlib import Path

import pytest

from netrecon.cloudflare import app_tokens


@pytest.fixture
def secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Where new service tokens' secrets are written."""
    directory = tmp_path / "secrets"
    monkeypatch.setattr(app_tokens, "SECRETS_DIR", directory)
    return directory
