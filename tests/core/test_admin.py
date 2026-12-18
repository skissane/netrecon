import re
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client
from pytest_django.fixtures import Settings

import netrecon
from netrecon.admin_site import build_site_header


def test_root_redirects_to_now(client: Client) -> None:
    response = client.get("/")
    assert response.status_code == 302
    assert response["Location"] == "/admin/now/"


@pytest.mark.django_db
def test_login_page_shows_commit_without_link(client: Client, settings: Settings) -> None:
    settings.NETRECON_COMMIT_ID = "0123456789abcdef"
    content = client.get("/admin/login/").content.decode()
    assert "0123456" in content
    assert "github.com" not in content


@pytest.mark.django_db
def test_index_links_commit_when_logged_in(client: Client, settings: Settings) -> None:
    settings.NETRECON_IMAGE = ""
    settings.NETRECON_COMMIT_ID = "0123456789abcdef"
    client.force_login(User.objects.create_superuser(username="admin", password="x"))
    content = client.get("/admin/").content.decode()
    assert 'href="https://github.com/skissane/netrecon/commit/0123456789abcdef"' in content

    sha = "fedcba9876543210fedcba9876543210fedcba98"
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha}"
    content = client.get("/admin/").content.decode()
    assert f'href="https://github.com/skissane/netrecon/commit/{sha}"' in content


def test_header_without_commit() -> None:
    assert build_site_header(commit_id="", commit_url_base="", link_commit=True) == "netrecon"


def test_breadcrumbs_use_admin_markup() -> None:
    # Django's admin styles <ol class="breadcrumbs"> inside its <nav>; a <div> renders unstyled.
    templates = Path(netrecon.__file__).parent / "templates"
    block = re.compile(r"\{% block breadcrumbs %\}(.*?)\{% endblock", re.S)
    found = 0
    for path in templates.rglob("*.html"):
        for body in block.findall(path.read_text()):
            found += 1
            assert body.strip().startswith('<ol class="breadcrumbs">'), path
    assert found
