from datetime import timedelta
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.core import views


def test_settings_rows(settings: Settings) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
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
    settings.NETRECON_PASSIVE_ENABLED = True
    settings.NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=10)
    settings.NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(seconds=300)
    settings.NETRECON_OUI_FILE = None
    settings.DEBUG = False
    rows = dict(views.settings_rows())
    assert rows["NETRECON_PUBLIC_HOSTS"] == "netrecon.example.com"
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
    assert rows["NETRECON_PASSIVE_ENABLED"] == "1"
    assert rows["NETRECON_PASSIVE_FLUSH_INTERVAL_SECONDS"] == "10"
    assert rows["NETRECON_PASSIVE_REPORT_INTERVAL_SECONDS"] == "300"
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
