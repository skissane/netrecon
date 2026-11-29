import os
import stat
from pathlib import Path

import pytest
from django.core.exceptions import ImproperlyConfigured

from netrecon import settings


def test_secret_key_created_then_reused(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "secret_key"
    key = settings._secret_key(path)
    assert len(key) == 100
    assert stat.S_IMODE(path.stat().st_mode) & 0o007 == 0
    assert settings._secret_key(path) == key


def test_secret_key_unreadable(tmp_path: Path) -> None:
    # A directory where the file should be can't be read as one.
    path = tmp_path / "secret_key"
    path.mkdir()
    with pytest.raises(ImproperlyConfigured, match="Could not read"):
        settings._secret_key(path)


def test_secret_key_unwritable(tmp_path: Path) -> None:
    parent = tmp_path / "file"
    parent.write_text("")
    with pytest.raises(ImproperlyConfigured, match="Could not write"):
        settings._secret_key(parent / "secret_key")


def test_secret_key_created_by_another_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "secret_key"

    def lose_race(target: Path, text: str) -> None:
        target.write_text("theirs\n")
        raise FileExistsError(target)

    monkeypatch.setattr(settings, "_write_new_file_private", lose_race)
    assert settings._secret_key(path) == "theirs"


@pytest.mark.parametrize(("value", "expected"), [("1", True), ("true", True), ("0", False), ("FALSE", False)])
def test_env_bool(monkeypatch: pytest.MonkeyPatch, value: str, expected: bool) -> None:
    monkeypatch.setenv("NETRECON_TEST_BOOL", value)
    assert settings._env_bool("NETRECON_TEST_BOOL", not expected) is expected


def test_env_bool_default_and_invalid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_TEST_BOOL", raising=False)
    assert settings._env_bool("NETRECON_TEST_BOOL", True) is True
    monkeypatch.setenv("NETRECON_TEST_BOOL", "yes")
    with pytest.raises(ImproperlyConfigured):
        settings._env_bool("NETRECON_TEST_BOOL", True)


def test_env_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_LIST", " a, ,b ")
    assert settings._env_list("NETRECON_TEST_LIST") == ["a", "b"]


def test_secret_key_write_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(target: Path, text: str) -> None:
        raise PermissionError(target)

    monkeypatch.setattr(settings, "_write_new_file_private", fail)
    with pytest.raises(ImproperlyConfigured, match="Could not write"):
        settings._secret_key(tmp_path / "secret_key")


def test_wsgi_application() -> None:
    previous = os.umask(0o022)
    try:
        from netrecon import wsgi  # noqa: PLC0415

        assert callable(wsgi.application)
        assert os.umask(0o022) == 0o007
    finally:
        os.umask(previous)


def test_env_positive_int(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_TEST_INT", raising=False)
    assert settings._env_positive_int("NETRECON_TEST_INT", 10) == 10
    monkeypatch.setenv("NETRECON_TEST_INT", " ")
    assert settings._env_positive_int("NETRECON_TEST_INT", 10) == 10
    monkeypatch.setenv("NETRECON_TEST_INT", "15")
    assert settings._env_positive_int("NETRECON_TEST_INT", 10) == 15
    for bad in ("0", "-1", "ten"):
        monkeypatch.setenv("NETRECON_TEST_INT", bad)
        with pytest.raises(ImproperlyConfigured, match="positive whole number"):
            settings._env_positive_int("NETRECON_TEST_INT", 10)
