import re

import pytest
from django.contrib.auth.models import Permission, User
from django.test import Client
from django.urls import reverse

from netrecon.core.templatetags.netrecon_menu import MENU


def _menu(client: Client, path: str) -> str:
    content = client.get(path).content.decode()
    match = re.search(r'<details class="pages-menu".*?</details>', content, re.DOTALL)
    assert match is not None
    return match.group(0)


@pytest.mark.django_db
def test_menu_lists_every_page_for_a_superuser(admin_client: Client) -> None:
    menu = _menu(admin_client, "/admin/")
    for _, items in MENU:
        for item in items:
            assert f'href="{reverse(item.url_name)}"' in menu
    assert 'href="/api/v1/docs"' in menu
    assert 'href="/admin/cloudflare/"' in menu
    assert 'href="/admin/upgrade/"' in menu
    assert "aria-current" not in menu


@pytest.mark.parametrize("label", [item.label for _, items in MENU for item in items])
@pytest.mark.django_db
def test_every_page_opens(admin_client: Client, label: str) -> None:
    item = next(item for _, items in MENU for item in items if item.label == label)
    response = admin_client.get(reverse(item.url_name))
    assert response.status_code == 200


@pytest.mark.django_db
def test_menu_marks_the_current_page(admin_client: Client) -> None:
    menu = _menu(admin_client, "/admin/events/")
    assert '<a href="/admin/events/" aria-current="page">Events</a>' in menu
    assert menu.count("aria-current") == 1


@pytest.mark.django_db
def test_menu_leaves_out_pages_a_staff_user_cannot_open(client: Client) -> None:
    user = User.objects.create_user(username="viewer", password="x", is_staff=True)
    user.user_permissions.add(Permission.objects.get(codename="view_device"))
    client.force_login(user)
    menu = _menu(client, "/admin/")
    assert ">Merge suggestions<" in menu
    assert ">Health<" in menu
    for label in ("API docs", "Export activities", "Upload activities", "Import school terms"):
        assert f">{label}<" not in menu
    assert "Data" not in menu


@pytest.mark.django_db
def test_menu_is_not_on_the_login_page(client: Client) -> None:
    assert "pages-menu" not in client.get("/admin/login/").content.decode().split("<body", 1)[1]
