"""Tests for the JWT signing key (core/jwt_auth.py)."""

import stat
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.core.exceptions import ImproperlyConfigured
from pytest_django.fixtures import Settings

from netrecon.core import jwt_auth


def _key_file(settings: Settings) -> Path:
    path = settings.NETRECON_JWT_PRIVATE_KEY_FILE
    assert isinstance(path, Path)
    return path


def test_key_is_created_once(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _key_file(settings)
    _, kid = jwt_auth.signing_key()
    pem = path.read_bytes()
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert [entry.name for entry in path.parent.iterdir()] == [path.name]
    # Another process, with nothing cached, reads the same key.
    monkeypatch.setattr(jwt_auth, "_keys", {})
    assert jwt_auth.signing_key()[1] == kid
    assert path.read_bytes() == pem


def test_another_process_creates_the_key_first(settings: Settings) -> None:
    path = _key_file(settings)
    path.write_bytes(b"theirs")
    assert jwt_auth._create_private_key_file(path) == b"theirs"
    assert [entry.name for entry in path.parent.iterdir()] == [path.name]


def test_wrong_kind_of_key(settings: Settings) -> None:
    key = generate_private_key(SECP256R1())
    _key_file(settings).write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    with pytest.raises(ImproperlyConfigured, match="is not an Ed25519 private key"):
        jwt_auth.signing_key()
