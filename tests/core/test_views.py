import stat
from datetime import timedelta
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.collector.sources import fingerbank
from netrecon.core import views


def test_settings_rows(settings: Settings) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "0123456789abcdef"
    settings.ALLOWED_HOSTS = ["localhost", "netrecon.example.com"]
    settings.SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    settings.NETRECON_LAN_SUBNETS = [ip_network("192.0.2.0/24"), ip_network("2001:db8:0:1::/64")]
    settings.NETRECON_LAN_GATEWAY = ip_address("192.0.2.1")
    settings.NETRECON_LAN_IP6 = IPv6Address("2001:db8:0:1::7")
    settings.NETRECON_RDNS_RESOLVER = ip_address("192.0.2.1")
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:02", "02:00:5e:00:00:01"})
    settings.NETRECON_HOST_IPS = frozenset({ip_address("2001:db8:0:1::10"), ip_address("192.0.2.10")})
    settings.NETRECON_ONLINE_WINDOW = timedelta(minutes=10)
    settings.NETRECON_NEIGH_INTERVAL = timedelta(seconds=60)
    settings.NETRECON_SSDP_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_WSD_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_NETBIOS_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_RDNS_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_LOCKDOWND_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_MLD_INTERVAL = timedelta(seconds=900)
    settings.NETRECON_SSH_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_TUYA_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_FINGERBANK_INTERVAL = timedelta(seconds=900)
    settings.NETRECON_FINGERBANK_API_KEY_FILE = Path("/data/fingerbank_api_key")
    settings.NETRECON_FINGERBANK_MAX_PER_HOUR = 500
    settings.NETRECON_PASSIVE_ENABLED = True
    settings.NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=10)
    settings.NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(seconds=300)
    settings.NETRECON_PASSIVE_GAP = timedelta(minutes=60)
    settings.NETRECON_OUI_FILE = None
    settings.DEBUG = False
    rows = dict(views.settings_rows())
    assert rows["NETRECON_PUBLIC_HOSTS"] == "netrecon.example.com"
    assert rows["NETRECON_CF_ACCESS_TEAM_DOMAIN"] == "https://example.cloudflareaccess.com"
    assert rows["NETRECON_CF_ACCESS_AUD"] == "0123456789abcdef"
    assert rows["ALLOWED_HOSTS"] == "localhost, netrecon.example.com"
    assert rows["SECURE_PROXY_SSL_HEADER"] == "HTTP_X_FORWARDED_PROTO, https"
    assert rows["NETRECON_LAN_SUBNET, NETRECON_LAN_SUBNET6"] == "192.0.2.0/24, 2001:db8:0:1::/64"
    assert rows["NETRECON_LAN_GATEWAY"] == "192.0.2.1"
    assert rows["NETRECON_LAN_IP6"] == "2001:db8:0:1::7"
    assert rows["NETRECON_RDNS_RESOLVER"] == "192.0.2.1"
    assert rows["NETRECON_HOST_MACS"] == "02:00:5e:00:00:01, 02:00:5e:00:00:02"
    assert rows["NETRECON_HOST_IPS"] == "192.0.2.10, 2001:db8:0:1::10"
    assert rows["NETRECON_ONLINE_WINDOW_MINUTES"] == "10"
    assert rows["NETRECON_NEIGH_INTERVAL_SECONDS"] == "60"
    assert rows["NETRECON_SSDP_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_WSD_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_NETBIOS_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_RDNS_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_LOCKDOWND_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_MLD_INTERVAL_SECONDS"] == "900"
    assert rows["NETRECON_SSH_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_TUYA_INTERVAL_SECONDS"] == "1800"
    assert rows["NETRECON_FINGERBANK_INTERVAL_SECONDS"] == "900"
    assert rows["NETRECON_FINGERBANK_API_KEY_FILE"] == "/data/fingerbank_api_key"
    assert rows["NETRECON_FINGERBANK_MAX_PER_HOUR"] == "500"
    assert rows["NETRECON_PASSIVE_ENABLED"] == "1"
    assert rows["NETRECON_PASSIVE_FLUSH_INTERVAL_SECONDS"] == "10"
    assert rows["NETRECON_PASSIVE_REPORT_INTERVAL_SECONDS"] == "300"
    assert rows["NETRECON_PASSIVE_GAP_MINUTES"] == "60"
    assert rows["NETRECON_OUI_FILE"] == ""
    assert rows["NETRECON_DEBUG"] == "0"


def test_show_path() -> None:
    assert views._show(Path("/data")) == "/data"


@pytest.mark.django_db
def test_settings_page(client: Client) -> None:
    assert client.get("/admin/settings/").status_code == 302
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    content = client.get("/admin/settings/").content.decode()
    assert "NETRECON_PUBLIC_HOSTS" in content
    assert "http://testserver/" in content
    assert 'href="/admin/settings/"' in client.get("/admin/").content.decode()


@pytest.mark.django_db
def test_login_through_https_proxy(settings: Settings) -> None:
    # What settings.py sets for NETRECON_PUBLIC_HOSTS=netrecon.example.com.
    settings.ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]", "netrecon.example.com"]
    settings.CSRF_TRUSTED_ORIGINS = ["https://netrecon.example.com"]
    settings.SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    User.objects.create_superuser(username="netadmin", password="secret")
    for host, origin, proxied in (
        ("netrecon.example.com", "https://netrecon.example.com", True),
        ("localhost:8000", "http://localhost:8000", False),
    ):
        client = Client(enforce_csrf_checks=True)
        headers = {"Host": host, "Origin": origin, "Referer": f"{origin}/admin/login/"}
        if proxied:
            headers["X-Forwarded-Proto"] = "https"
        client.get("/admin/login/", headers=headers)
        token = client.cookies["csrftoken"].value
        response = client.post(
            "/admin/login/",
            {"username": "netadmin", "password": "secret", "csrfmiddlewaretoken": token, "next": "/admin/"},
            headers=headers,
        )
        assert response.status_code == 302, (host, response.status_code)
        assert response["Location"] == "/admin/"


@pytest.mark.django_db
def test_settings_fingerbank_api_key_lifecycle(client: Client, settings: Settings, tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    settings.NETRECON_FINGERBANK_API_KEY_FILE = key_file

    superuser = User.objects.create_superuser(username="netadmin", password="x")
    staff = User.objects.create_user(username="viewer", password="x", is_staff=True)

    # Non-superuser staff can view settings but cannot modify the key.
    client.force_login(staff)
    resp = client.get("/admin/settings/")
    assert resp.status_code == 200
    assert "Not set" in resp.content.decode()
    assert 'name="api_key"' not in resp.content.decode()
    assert (
        client.post("/admin/settings/fingerbank-key/", {"action": "save", "api_key": "secret-key-1234"}).status_code
        == 403
    )

    # Superuser can save the key; full key is never echoed back.
    client.force_login(superuser)
    secret = "super-secret-fingerbank-9999"
    save_resp = client.post("/admin/settings/fingerbank-key/", {"action": "save", "api_key": secret}, follow=True)
    assert save_resp.status_code == 200
    html = save_resp.content.decode()
    assert "Fingerbank API key saved." in html
    assert "Set (…9999)" in html
    assert secret not in html
    assert fingerbank.read_api_key(key_file) == secret
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o640

    # Invalid key shows an error and leaves existing key intact.
    bad_resp = client.post("/admin/settings/fingerbank-key/", {"action": "save", "api_key": "bad key"}, follow=True)
    assert "must not contain whitespace" in bad_resp.content.decode()
    assert fingerbank.read_api_key(key_file) == secret

    # Superuser can remove the key.
    del_resp = client.post("/admin/settings/fingerbank-key/", {"action": "remove"}, follow=True)
    assert "Fingerbank API key removed." in del_resp.content.decode()
    assert "Not set" in del_resp.content.decode()
    assert not key_file.exists()

    # GET to the POST-only endpoint is rejected.
    assert client.get("/admin/settings/fingerbank-key/").status_code == 405


@pytest.mark.django_db
def test_settings_fingerbank_api_key_enforces_csrf(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_FINGERBANK_API_KEY_FILE = tmp_path / "fingerbank_api_key"
    User.objects.create_superuser(username="netadmin", password="x")
    csrf_client = Client(enforce_csrf_checks=True)
    csrf_client.force_login(User.objects.get(username="netadmin"))
    resp = csrf_client.post("/admin/settings/fingerbank-key/", {"action": "save", "api_key": "secret-key-1234"})
    assert resp.status_code == 403
    assert not settings.NETRECON_FINGERBANK_API_KEY_FILE.exists()
