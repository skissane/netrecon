import re
from typing import Any

import pytest
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api, check
from netrecon.core.cloudflare_views import Report
from netrecon.core.models import PublishedApp
from tests.cloudflare.fake_api import FIXTURES, TOKEN, FakeAPI, load_responses

ACCOUNT = "/accounts/0123456789abcdef0123456789abcdef"


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> FakeAPI:
    settings.NETRECON_CF_API_TOKEN = TOKEN
    fake = FakeAPI()

    def fetch(url: str, token: str, *, timeout: float) -> tuple[int, bytes]:
        assert 0 < timeout <= 20
        return fake(url, token)

    monkeypatch.setattr(api, "urllib_fetch", fetch)
    return fake


def test_page_without_token(admin_client: Client, settings: Settings) -> None:
    settings.NETRECON_CF_API_TOKEN = ""
    response = admin_client.get("/admin/cloudflare/")
    assert response.status_code == 200
    assert "No API token" in response.content.decode()
    assert admin_client.get("/admin/cloudflare/download/").status_code == 404
    # The top bar's Pages menu links it anyway, as the page says how to set a token.
    assert '<li><a href="/admin/cloudflare/">Cloudflare</a></li>' in admin_client.get("/admin/").content.decode()


def test_page_shows_dump(admin_client: Client, fake: FakeAPI) -> None:
    response = admin_client.get("/admin/cloudflare/")
    assert response.status_code == 200
    assert response.context["text"] == (FIXTURES / "dump.yaml").read_text()
    assert 'action="/admin/cloudflare/download/"' in response.content.decode()
    assert '<code id="cloudflare-yaml">' in response.content.decode()
    assert 'data-copy="cloudflare-yaml" hidden>Copy YAML</button>' in response.content.decode()
    assert "core/copy.js" in response.content.decode()
    assert "no-store" in response["Cache-Control"]


def test_page_shows_check(admin_client: Client, fake: FakeAPI, settings: Settings, django_user_model: Any) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_WEB_PORT = 8000
    django_user_model.objects.filter(username="admin").update(email="Owner@example.com")
    PublishedApp.objects.create(name="Other", hostname="other.example.com", port=8080, allowed_emails="x@example.com")
    PublishedApp.objects.create(name="Off", hostname="off.example.com", port=1, allowed_emails="x", enabled=False)
    response = admin_client.get("/admin/cloudflare/")
    assert response.status_code == 200
    assert response.context["check_error"] == ""
    own, other = response.context["reports"]
    assert (own.hostname, own.name, own.ok, own.summary) == ("netrecon.example.com", "", True, "All 5 checks passed")
    assert [result.name for result in own.results] == [
        check.ACCESS_APP,
        check.ACCESS_POLICIES,
        check.TUNNEL_INGRESS,
        check.TUNNEL_ACCESS,
        check.DNS,
    ]
    assert own.notes == ("install.py --cf-access-team=https://example.cloudflareaccess.com --cf-access-aud=aaaa",)
    assert (other.hostname, other.name, other.ok) == ("other.example.com", "Other", False)
    assert other.results[-1] == check.CheckResult(
        check.TUNNEL_INGRESS, check.FAILED, "no tunnel ingress rule for other.example.com"
    )
    assert other.summary == "2 of 3 checks failed"
    html = response.content.decode()
    assert "<h2>Check</h2>" in html
    assert "no tunnel ingress rule for other.example.com" in html
    assert "<code>install.py --cf-access-team=" in html
    assert "off.example.com" not in html
    # The dump is still shown, from the same requests.
    assert response.context["text"] == (FIXTURES / "dump.yaml").read_text()
    assert len(fake.requests) == len(set(fake.requests))


def test_check_without_emails(admin_client: Client, fake: FakeAPI, settings: Settings, django_user_model: Any) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    django_user_model.objects.update(email="")
    response = admin_client.get("/admin/cloudflare/")
    assert response.context["reports"] == [Report("netrecon.example.com", "", error="no email addresses")]
    assert not response.context["reports"][0].ok
    assert "<strong>Not checked</strong>: <code>no email addresses</code>" in response.content.decode()


def test_check_errors(admin_client: Client, fake: FakeAPI, settings: Settings) -> None:
    settings.NETRECON_PUBLIC_HOSTS = []
    response = admin_client.get("/admin/cloudflare/")
    assert response.context["check_error"] == "no public hostnames or published apps"
    PublishedApp.objects.create(name="Wiki", hostname="netrecon.example.com", port=1, allowed_emails="x@example.com")
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    response = admin_client.get("/admin/cloudflare/")
    error = "Wiki: netrecon.example.com is netrecon&#x27;s own hostname"
    assert f"<strong>Check failed</strong>: <code>{error}</code>" in response.content.decode()


@pytest.mark.parametrize("page", ["/admin/health/", "/admin/settings/"])
def test_linked_with_token(admin_client: Client, fake: FakeAPI, page: str) -> None:
    fake.responses.clear()
    assert 'href="/admin/cloudflare/"' in admin_client.get(page).content.decode()


def test_download(admin_client: Client, fake: FakeAPI) -> None:
    response = admin_client.get("/admin/cloudflare/download/")
    assert response.status_code == 200
    assert response.content.decode() == (FIXTURES / "dump.yaml").read_text()
    assert response["Content-Type"] == "application/yaml; charset=utf-8"
    disposition = response["Content-Disposition"]
    assert re.fullmatch(r'attachment; filename="cloudflare-dump-\d{8}T\d{6}Z\.yaml"', disposition)
    assert "no-store" in response["Cache-Control"]


@pytest.mark.parametrize("path", ["/admin/cloudflare/", "/admin/cloudflare/download/"])
def test_names_the_failed_request(admin_client: Client, fake: FakeAPI, path: str) -> None:
    fake.responses = load_responses()
    del fake.responses[f"{ACCOUNT}/access/identity_providers"]
    response = admin_client.get(path)
    assert response.status_code == 502
    assert response.context["error"] == f"GET {ACCOUNT}/access/identity_providers: 7003 Not found"
    assert "Download YAML" not in response.content.decode()


def test_requires_login(client: Client, settings: Settings) -> None:
    settings.NETRECON_CF_API_TOKEN = TOKEN
    for path in ("/admin/cloudflare/", "/admin/cloudflare/download/"):
        assert client.get(path).status_code == 302
