import json
import stat
import time
from datetime import timedelta
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth.models import User
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.collector import adb_server, sshkey
from netrecon.collector.sources import fingerbank
from netrecon.core import cf_access, views
from netrecon.core.models import DeploySettings


def test_settings_rows(settings: Settings) -> None:
    settings.NETRECON_IMAGE = "ghcr.io/skissane/netrecon:sha-0123456789abcdef"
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
    settings.NETRECON_AW_INTERVAL = timedelta(seconds=300)
    settings.NETRECON_AI_USAGE_INTERVAL = timedelta(seconds=900)
    settings.NETRECON_ADB_INTERVAL = timedelta(seconds=60)
    settings.NETRECON_UPDATE_CHECK_INTERVAL = timedelta(seconds=3600)
    settings.NETRECON_SSH_CLIENT_KEY_FILE = Path("/data/ssh_client_key")
    settings.NETRECON_LAN_IP_RANGE = ip_network("192.0.2.250/32")
    settings.NETRECON_FINGERBANK_API_KEY_FILE = Path("/data/fingerbank_api_key")
    settings.NETRECON_FINGERBANK_MAX_PER_HOUR = 500
    settings.NETRECON_AUTO_MERGE_HOSTKEY = False
    settings.NETRECON_PASSIVE_ENABLED = True
    settings.NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=10)
    settings.NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(seconds=300)
    settings.NETRECON_PASSIVE_GAP = timedelta(minutes=60)
    settings.NETRECON_OUI_FILE = None
    settings.NETRECON_UPGRADE_DIR = Path("/upgrade")
    settings.DEBUG = False
    rows = dict(views.settings_rows())
    assert rows["NETRECON_IMAGE"] == "ghcr.io/skissane/netrecon:sha-0123456789abcdef"
    assert rows["NETRECON_UPGRADE_DIR"] == "/upgrade"
    assert rows["NETRECON_PUBLIC_HOSTS"] == "netrecon.example.com"
    assert rows["NETRECON_CF_ACCESS_TEAM_DOMAIN"] == "https://example.cloudflareaccess.com"
    assert rows["NETRECON_CF_ACCESS_AUD"] == "0123456789abcdef"
    assert rows["NETRECON_CF_API_TOKEN"] == ""
    settings.NETRECON_CF_API_TOKEN = "test-token"
    assert dict(views.settings_rows())["NETRECON_CF_API_TOKEN"] == "set"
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
    assert rows["NETRECON_AW_INTERVAL_SECONDS"] == "300"
    assert rows["NETRECON_AI_USAGE_INTERVAL_SECONDS"] == "900"
    assert rows["NETRECON_ADB_INTERVAL_SECONDS"] == "60"
    assert rows["NETRECON_UPDATE_CHECK_INTERVAL_SECONDS"] == "3600"
    assert rows["NETRECON_SSH_CLIENT_KEY_FILE"] == "/data/ssh_client_key"
    assert rows["NETRECON_LAN_IP_RANGE"] == "192.0.2.250/32"
    assert rows["NETRECON_FINGERBANK_API_KEY_FILE"] == "/data/fingerbank_api_key"
    assert rows["NETRECON_FINGERBANK_MAX_PER_HOUR"] == "500"
    assert rows["NETRECON_AUTO_MERGE_HOSTKEY"] == "0"
    assert rows["NETRECON_PASSIVE_ENABLED"] == "1"
    assert rows["NETRECON_PASSIVE_FLUSH_INTERVAL_SECONDS"] == "10"
    assert rows["NETRECON_PASSIVE_REPORT_INTERVAL_SECONDS"] == "300"
    assert rows["NETRECON_PASSIVE_GAP_MINUTES"] == "60"
    assert rows["NETRECON_OUI_FILE"] == ""
    assert rows["NETRECON_DEBUG"] == "0"


def test_show_path() -> None:
    assert views._show(Path("/data")) == "/data"


@pytest.mark.django_db
def test_settings_page(client: Client, settings: Settings) -> None:
    sha = "0123456789abcdef0123456789abcdef01234567"
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha}"
    assert client.get("/admin/settings/").status_code == 302
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    content = client.get("/admin/settings/").content.decode()
    assert "Running SHA" in content
    assert f'href="https://github.com/skissane/netrecon/commit/{sha}"' in content
    assert f"<code>{sha}</code>" in content
    assert "NETRECON_PUBLIC_HOSTS" in content
    assert "http://testserver/" in content
    assert 'href="/admin/settings/"' in client.get("/admin/").content.decode()
    assert "Not created yet." in content


@pytest.mark.django_db
def test_settings_page_ssh_client_key(client: Client, settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    settings.NETRECON_LAN_IP_RANGE = ip_network("192.0.2.250/32")
    settings.NETRECON_LAN_IP6 = IPv6Address("2001:db8:0:1::7")
    sshkey.ensure_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    public = sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    assert public is not None
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    content = client.get("/admin/settings/").content.decode()
    assert public in content
    assert (
        f"sudo python3 aw_setup.py --user USER --key &#x27;{public}&#x27; --from 192.0.2.250/32,2001:db8:0:1::7"
        in content
    )
    assert "<code>python3 /opt/netrecon/current/install/aw_deploy.py ADMIN@DESKTOP --user USER</code>" in content
    assert "<code>python3 /opt/netrecon/current/install/ai_usage_setup.py</code>" in content
    assert (
        f"python3 install/ai_usage_setup.py --key &#x27;{public}&#x27; --from 192.0.2.250/32,2001:db8:0:1::7" in content
    )
    assert "--docker-network netrecon_default" not in content


@pytest.mark.django_db
def test_settings_page_adb_key(admin_client: Client, settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_ADB_HOME = tmp_path / "adb"

    def section() -> str:
        return admin_client.get("/admin/settings/").content.decode().partition("<h2>adb key</h2>")[2]

    assert "Not created yet." in section()
    public = sshkey.public_key_path(adb_server.key_path(settings.NETRECON_ADB_HOME))
    public.parent.mkdir(parents=True)
    # "hello" in base64, so this is its MD5.
    public.write_text("aGVsbG8= netrecon@netrecon\n")
    assert "5D:41:40:2A:BC:4B:2A:76:B9:71:9D:91:10:17:C5:92" in section()
    public.write_text("x netrecon@netrecon\n")
    assert "<strong>Unreadable</strong>" in section()


def test_ai_usage_setup_command(settings: Settings) -> None:
    settings.NETRECON_LAN_IP_RANGE = None
    settings.NETRECON_LAN_IP6 = None
    assert views.ai_usage_setup_command("ssh-ed25519 AAAA netrecon") == (
        "python3 install/ai_usage_setup.py --key 'ssh-ed25519 AAAA netrecon'"
    )


def test_aw_setup_command(settings: Settings) -> None:
    settings.NETRECON_LAN_IP_RANGE = None
    settings.NETRECON_LAN_IP6 = None
    assert views.aw_setup_command("ssh-ed25519 AAAA netrecon") == (
        "sudo python3 aw_setup.py --user USER --key 'ssh-ed25519 AAAA netrecon'"
    )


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


@pytest.mark.django_db
def test_settings_deploy_mode(client: Client, settings: Settings) -> None:
    superuser = User.objects.create_superuser(username="netadmin", password="x")
    staff = User.objects.create_user(username="viewer", password="x", is_staff=True)

    client.force_login(staff)
    html = client.get("/admin/settings/").content.decode()
    assert "Mode: <strong>Notify only</strong>" in html
    assert "(default)" in html
    assert 'name="mode"' not in html
    assert client.post("/admin/settings/deploy-mode/", {"mode": "upgrade"}).status_code == 403
    assert not DeploySettings.objects.exists()

    client.force_login(superuser)
    html = client.post("/admin/settings/deploy-mode/", {"mode": "upgrade"}, follow=True).content.decode()
    assert "Deploy mode: upgrade" in html
    assert "Mode: <strong>Upgrade</strong>" in html
    assert "set by <code>netadmin</code>" in html
    assert DeploySettings.current_mode() == DeploySettings.Mode.UPGRADE

    html = client.post("/admin/settings/deploy-mode/", {"mode": "sometimes"}, follow=True).content.decode()
    assert "Unknown deploy mode: sometimes" in html
    assert DeploySettings.current_mode() == DeploySettings.Mode.UPGRADE
    assert client.get("/admin/settings/deploy-mode/").status_code == 405

    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "example.cloudflareaccess.com"
    settings.NETRECON_CF_DEPLOY_AUD = "aud"
    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({"id.access"})
    assert "Deploy endpoint not configured." not in client.get("/admin/settings/").content.decode()
    assert "CI deploys: upgrade" in client.get("/admin/upgrade/").content.decode()


def _make_cf_token(
    private_key: rsa.RSAPrivateKey,
    *,
    kid: str = "kid-1",
    claims: dict[str, Any],
) -> str:
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": kid})


def _mock_cf_jwks(monkeypatch: pytest.MonkeyPatch, private_key: rsa.RSAPrivateKey, kid: str = "kid-1") -> None:
    jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    cf_access.reset_jwk_client()
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda self: {"keys": [jwk]})


@pytest.mark.django_db
def test_settings_session_password_without_access_header(settings: Settings) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = ""
    settings.NETRECON_CF_ACCESS_AUD = ""
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    client = Client()
    assert client.login(username="netadmin", password="secret")
    resp = client.get("/admin/settings/")
    assert resp.status_code == 200
    html = resp.content.decode()
    assert "<h2>Session</h2>" in html
    assert "<code>netadmin</code>" in html
    assert "<code>admin@example.com</code>" in html
    assert "<td>Password</td>" in html
    assert "No Access token" in html
    assert "Token header" not in html
    assert cf_access.IDENTITY_URL not in html


@pytest.mark.django_db
def test_settings_identity_link_needs_access_token(settings: Settings) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "0123456789abcdef"
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    client = Client()
    assert client.login(username="netadmin", password="secret")
    html = client.get("/admin/settings/").content.decode()
    assert "No Access token" in html
    assert cf_access.jwks_url("https://example.cloudflareaccess.com") in html
    assert cf_access.IDENTITY_URL not in html


@pytest.mark.django_db
def test_settings_session_cf_access_valid_token(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    team_domain = "https://example.cloudflareaccess.com"
    aud = "0123456789abcdef0123456789abcdef"
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = team_domain
    settings.NETRECON_CF_ACCESS_AUD = aud
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _mock_cf_jwks(monkeypatch, private_key)
    now_ts = int(time.time())
    token = _make_cf_token(
        private_key,
        claims={
            "email": "admin@example.com",
            "aud": aud,
            "iss": team_domain,
            "exp": now_ts + 3600,
            "iat": now_ts - 60,
            "nbf": now_ts - 60,
            "country": "AU",
        },
    )

    client = Client()
    resp = client.get("/admin/settings/", headers={cf_access.HEADER_NAME: token})
    assert resp.status_code == 200
    html = resp.content.decode()
    assert "<code>netadmin</code>" in html
    assert "<code>admin@example.com</code>" in html
    assert "<td>Cloudflare Access</td>" in html
    assert "<strong>Verified</strong>" in html
    assert "<code>RS256</code>" in html
    assert "<code>kid-1</code>" in html
    assert "data-lt-local" in html
    assert "UTC</time>" in html
    assert "(in " in html
    assert "&quot;country&quot;: &quot;AU&quot;" in html
    assert cf_access.jwks_url(team_domain) in html
    assert cf_access.IDENTITY_URL in html
    # Raw token and signature segment must never be exposed.
    assert token not in html
    assert token.split(".")[2] not in html
    cf_access.reset_jwk_client()


@pytest.mark.django_db
def test_settings_session_invalid_token_with_password_session(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    team_domain = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = team_domain
    settings.NETRECON_CF_ACCESS_AUD = "expected-aud"
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _mock_cf_jwks(monkeypatch, private_key)
    token = _make_cf_token(
        private_key,
        claims={
            "email": "admin@example.com",
            "aud": "wrong-aud-value",
            "iss": team_domain,
            "exp": int(time.time()) + 300,
        },
    )

    client = Client()
    assert client.login(username="netadmin", password="secret")
    resp = client.get("/admin/settings/", headers={cf_access.HEADER_NAME: token})
    assert resp.status_code == 200
    html = resp.content.decode()
    assert "<td>Password</td>" in html
    assert "<strong>Invalid</strong> — aud mismatch" in html
    assert "<code>RS256</code>" in html
    assert "<code>kid-1</code>" in html
    assert "wrong-aud-value" in html
    assert cf_access.jwks_url(team_domain) in html
    assert cf_access.IDENTITY_URL in html
    assert token not in html
    assert token.split(".")[2] not in html
    cf_access.reset_jwk_client()


@pytest.mark.django_db
def test_settings_session_feature_off_with_header_and_xss_escaped(
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = ""
    settings.NETRECON_CF_ACCESS_AUD = ""
    User.objects.create_superuser(username="netadmin", email="admin@example.com", password="secret")

    def fail_if_called(*args: object, **kwargs: object) -> object:
        raise AssertionError("PyJWKClient should not be built when Cloudflare Access is disabled")

    monkeypatch.setattr(jwt, "PyJWKClient", fail_if_called)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = _make_cf_token(
        private_key,
        claims={
            "email": "admin@example.com",
            "exp": int(time.time()) + 300,
            "note": "<script>alert(1)</script>",
        },
    )

    client = Client()
    assert client.login(username="netadmin", password="secret")
    resp = client.get("/admin/settings/", headers={cf_access.HEADER_NAME: token})
    assert resp.status_code == 200
    html = resp.content.decode()
    assert "<strong>Not verified</strong> — Access login off" in html
    assert "<code>RS256</code>" in html
    assert "<code>kid-1</code>" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert cf_access.IDENTITY_URL in html
    assert token not in html
    assert token.split(".")[2] not in html
