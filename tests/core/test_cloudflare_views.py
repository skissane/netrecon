import re

import pytest
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api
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
