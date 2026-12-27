"""Tests for published apps: the model and admin, the export command and the API endpoint."""

from io import StringIO

import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.cloudflare import published
from netrecon.core.models import PublishedApp

ADD = "/admin/core/publishedapp/add/"
URL = "/api/v1/published-apps"
FORM = {
    "name": "Wiki",
    "hostname": "Wiki.Example.com.",
    "port": "8082",
    "origin": "",
    "allowed_emails": "B@example.com\r\n\r\n a@example.com",
    "enabled": "on",
}

pytestmark = pytest.mark.django_db


def make_app(name: str = "Wiki", *, enabled: bool = True) -> PublishedApp:
    return PublishedApp.objects.create(
        name=name,
        hostname=f"{name.lower()}.example.com",
        port=8082,
        allowed_emails="a@example.com\nb@example.com",
        enabled=enabled,
    )


def test_admin_normalizes(admin_client: Client) -> None:
    assert admin_client.post(ADD, FORM).status_code == 302
    app = PublishedApp.objects.get()
    assert str(app) == "Wiki"
    assert app.hostname == "wiki.example.com"
    assert app.allowed_emails == "a@example.com\nb@example.com"
    assert b"a@example.com, b@example.com" in admin_client.get("/admin/core/publishedapp/").content
    response = admin_client.post(ADD, FORM | {"name": "Other"})
    assert response.context["errors"] == [["Published app with this Hostname already exists."]]


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"hostname": "netrecon.example.com"}, "netrecon&#x27;s own hostname"),
        ({"hostname": "wiki"}, "bad hostname: wiki"),
        ({"hostname": ""}, "This field is required."),
        ({"port": "0"}, "Ensure this value is greater than or equal to 1."),
        ({"port": "65536"}, "Ensure this value is less than or equal to 65535."),
        ({"origin": "http://web"}, "bad origin host: http://web"),
        ({"allowed_emails": "a@example.com, b@example.com"}, "bad email: a@example.com, b@example.com"),
    ],
)
def test_admin_rejects(admin_client: Client, settings: Settings, changes: dict[str, str], error: str) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    response = admin_client.post(ADD, FORM | changes)
    assert response.status_code == 200
    assert len(response.context["errors"]) == 1
    assert error in response.content.decode()
    assert not PublishedApp.objects.exists()


def test_export(settings: Settings) -> None:
    make_app("Wiki")
    make_app("Photos")
    make_app("Old", enabled=False)
    out = StringIO()
    call_command("export_published_apps", stdout=out)
    apps = published.parse_apps(out.getvalue().encode())
    assert [app.name for app in apps] == ["Photos", "Wiki"]
    assert apps[1] == published.App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki")

    settings.NETRECON_PUBLIC_HOSTS = ["wiki.example.com"]
    with pytest.raises(CommandError, match=r"^wiki\.example\.com is netrecon's own hostname$"):
        call_command("export_published_apps", stdout=out)


def test_api(client: Client) -> None:
    assert client.get(URL).status_code == 401
    make_app("Old", enabled=False)
    app = make_app()
    client.force_login(User.objects.create_superuser("netadmin"))
    response = client.get(URL)
    assert response.json() == {
        "apps": [
            {
                "name": "Wiki",
                "hostname": "wiki.example.com",
                "port": 8082,
                "origin": "",
                "emails": ["a@example.com", "b@example.com"],
            }
        ]
    }
    assert published.parse_apps(response.content) == [app.as_app()]
