import os
import runpy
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
    monkeypatch.setenv("NETRECON_TEST_BOOL", " ")
    assert settings._env_bool("NETRECON_TEST_BOOL", True) is True
    monkeypatch.setenv("NETRECON_TEST_BOOL", "yes")
    with pytest.raises(ImproperlyConfigured):
        settings._env_bool("NETRECON_TEST_BOOL", True)


def test_env_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_LIST", " a, ,b ")
    assert settings._env_list("NETRECON_TEST_LIST") == ["a", "b"]


def test_env_hostnames(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_HOSTS", "Netrecon.Example.com, localhost,")
    assert settings._env_hostnames("NETRECON_TEST_HOSTS") == ["netrecon.example.com", "localhost"]


@pytest.mark.parametrize(
    "value", ["https://netrecon.example.com", "netrecon.example.com:443", "-bad.example.com", "a..b"]
)
def test_env_hostnames_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_HOSTS", value)
    with pytest.raises(ImproperlyConfigured, match="must be hostnames"):
        settings._env_hostnames("NETRECON_TEST_HOSTS")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", ""),
        ("  ", ""),
        ("example.cloudflareaccess.com", "https://example.cloudflareaccess.com"),
        ("https://example.cloudflareaccess.com", "https://example.cloudflareaccess.com"),
        ("HTTPS://Example.CloudflareAccess.com/", "https://example.cloudflareaccess.com"),
    ],
)
def test_env_cf_access_team_domain(monkeypatch: pytest.MonkeyPatch, value: str, expected: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_CF_TEAM", value)
    assert settings._env_cf_access_team_domain("NETRECON_TEST_CF_TEAM") == expected


@pytest.mark.parametrize(
    "value",
    [
        "http://example.cloudflareaccess.com",
        "https://example.cloudflareaccess.com:443",
        "https://example.cloudflareaccess.com/cdn-cgi/access/certs",
        "https://example.cloudflareaccess.com//",
        "https://",
        "-bad.cloudflareaccess.com",
    ],
)
def test_env_cf_access_team_domain_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_CF_TEAM", value)
    with pytest.raises(ImproperlyConfigured, match="Cloudflare Access team domain"):
        settings._env_cf_access_team_domain("NETRECON_TEST_CF_TEAM")


def test_env_cf_access_aud(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_TEST_CF_AUD", raising=False)
    assert settings._env_cf_access_aud("NETRECON_TEST_CF_AUD") == ""
    monkeypatch.setenv("NETRECON_TEST_CF_AUD", "  abc123  ")
    assert settings._env_cf_access_aud("NETRECON_TEST_CF_AUD") == "abc123"
    monkeypatch.setenv("NETRECON_TEST_CF_AUD", "abc 123")
    with pytest.raises(ImproperlyConfigured, match="must not contain whitespace"):
        settings._env_cf_access_aud("NETRECON_TEST_CF_AUD")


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


def test_env_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_NET", " 2001:db8:0:1::/64 ")
    assert str(settings._env_network("NETRECON_TEST_NET")) == "2001:db8:0:1::/64"
    monkeypatch.setenv("NETRECON_TEST_NET", "")
    assert settings._env_network("NETRECON_TEST_NET") is None


@pytest.mark.parametrize("value", ["192.0.2.1/24", "nonsense"])
def test_env_network_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_NET", value)
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_NET must be a network"):
        settings._env_network("NETRECON_TEST_NET")


def test_env_macs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_MACS", "02:00:5E:00:00:01, 02-00-5e-00-00-02")
    assert settings._env_macs("NETRECON_TEST_MACS") == {"02:00:5e:00:00:01", "02:00:5e:00:00:02"}
    monkeypatch.setenv("NETRECON_TEST_MACS", "02:00:5e:00:00:01,nonsense")
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_MACS must be"):
        settings._env_macs("NETRECON_TEST_MACS")


def test_env_ip_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_TEST_IP", raising=False)
    assert settings._env_ip_address("NETRECON_TEST_IP") is None
    monkeypatch.setenv("NETRECON_TEST_IP", "  ")
    assert settings._env_ip_address("NETRECON_TEST_IP") is None
    monkeypatch.setenv("NETRECON_TEST_IP", " 192.0.2.1 ")
    assert str(settings._env_ip_address("NETRECON_TEST_IP")) == "192.0.2.1"
    monkeypatch.setenv("NETRECON_TEST_IP", " 2001:db8:0:1::1 ")
    assert str(settings._env_ip_address("NETRECON_TEST_IP")) == "2001:db8:0:1::1"


@pytest.mark.parametrize("value", ["192.0.2.0/24", "example.com", "nonsense"])
def test_env_ip_address_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_IP", value)
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_IP must be an IP address"):
        settings._env_ip_address("NETRECON_TEST_IP")


def test_env_ip_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_TEST_IPS", raising=False)
    assert settings._env_ip_addresses("NETRECON_TEST_IPS") == frozenset()
    monkeypatch.setenv("NETRECON_TEST_IPS", " 192.0.2.10, , 2001:db8:0:1::10 ")
    assert {str(ip) for ip in settings._env_ip_addresses("NETRECON_TEST_IPS")} == {
        "192.0.2.10",
        "2001:db8:0:1::10",
    }
    monkeypatch.setenv("NETRECON_TEST_IPS", "192.0.2.10,192.0.2.0/24")
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_IPS must be"):
        settings._env_ip_addresses("NETRECON_TEST_IPS")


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


def test_env_ipv6_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_IP6", " 2001:db8:0:1::f8 ")
    assert str(settings._env_ipv6_address("NETRECON_TEST_IP6")) == "2001:db8:0:1::f8"
    monkeypatch.setenv("NETRECON_TEST_IP6", "")
    assert settings._env_ipv6_address("NETRECON_TEST_IP6") is None


@pytest.mark.parametrize("value", ["192.0.2.1", "2001:db8::/64", "nonsense"])
def test_env_ipv6_address_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_IP6", value)
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_IP6 must be an IPv6 address"):
        settings._env_ipv6_address("NETRECON_TEST_IP6")


def test_env_ipv6_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_NET6", " 2001:db8:0:1::/64 ")
    assert str(settings._env_ipv6_network("NETRECON_TEST_NET6")) == "2001:db8:0:1::/64"
    monkeypatch.setenv("NETRECON_TEST_NET6", "")
    assert settings._env_ipv6_network("NETRECON_TEST_NET6") is None


@pytest.mark.parametrize("value", ["192.0.2.0/24", "2001:db8:0:1::1/64", "nonsense"])
def test_env_ipv6_network_invalid(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("NETRECON_TEST_NET6", value)
    with pytest.raises(ImproperlyConfigured, match="NETRECON_TEST_NET6 must be an IPv6 network"):
        settings._env_ipv6_network("NETRECON_TEST_NET6")


def test_env_client_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETRECON_TEST_IDS", " a1.access, b2.access ,")
    assert settings._env_client_ids("NETRECON_TEST_IDS") == {"a1.access", "b2.access"}
    monkeypatch.setenv("NETRECON_TEST_IDS", "a1.access,b 2")
    with pytest.raises(ImproperlyConfigured, match="client IDs"):
        settings._env_client_ids("NETRECON_TEST_IDS")


@pytest.mark.parametrize(("root", "debug"), [(None, "0"), ("", "0"), ("staticfiles", "0"), ("staticfiles", "1")])
def test_static_storage(monkeypatch: pytest.MonkeyPatch, root: str | None, debug: str) -> None:
    monkeypatch.setenv("NETRECON_DEBUG", debug)
    if root is None:
        monkeypatch.delenv("NETRECON_STATIC_ROOT", raising=False)
    else:
        monkeypatch.setenv("NETRECON_STATIC_ROOT", root)

    config = runpy.run_path(settings.__file__)
    if root:
        storages = config["STORAGES"]
        assert storages["default"]["BACKEND"] == "django.core.files.storage.FileSystemStorage"
        assert storages["staticfiles"]["BACKEND"] == "whitenoise.storage.CompressedManifestStaticFilesStorage"
    else:
        assert "STORAGES" not in config
