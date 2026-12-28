"""Tests for published apps: the model and admin, the export command and the API endpoint."""

from io import StringIO

import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import Client
from pytest_django.fixtures import Settings

from netrecon.cloudflare import published
from netrecon.core import published_apps
from netrecon.core.models import PublishedApp, PublishedAppPath

ADD = "/admin/core/publishedapp/add/"
URL = "/api/v1/published-apps"
FORM = {
    "name": "Wiki",
    "hostname": "Wiki.Example.com.",
    "port": "8082",
    "origin": "",
    "allowed_emails": "B@example.com\r\n\r\n a@example.com",
    "service_token_names": "sync\r\nbackup\r\nsync",
    "enabled": "on",
}
WITH_PATH = {"token_paths": "api/worker/\r\n\r\n/api/admin"}

AUD = "0123456789abcdef" * 4

pytestmark = pytest.mark.django_db


def make_app(name: str = "Wiki", *, enabled: bool = True) -> PublishedApp:
    return PublishedApp.objects.create(
        name=name,
        hostname=f"{name.lower()}.example.com",
        port=8082,
        allowed_emails="a@example.com\nb@example.com",
        enabled=enabled,
    )


def test_admin_says_how_to_publish(admin_client: Client) -> None:
    assert "<code>uv run netrecon-cf apply --ssh HOST</code>" in admin_client.get(ADD).content.decode()


def test_admin_normalizes(admin_client: Client) -> None:
    assert admin_client.post(ADD, FORM).status_code == 302
    app = PublishedApp.objects.get()
    assert str(app) == "Wiki"
    assert app.hostname == "wiki.example.com"
    assert app.allowed_emails == "a@example.com\nb@example.com"
    assert app.as_app().service_tokens == ("backup", "sync")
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
        ({"service_token_names": "backup script"}, "bad service token name: backup script"),
        ({"aud": "not-hex"}, "bad AUD: not-hex"),
    ],
)
def test_admin_rejects(admin_client: Client, settings: Settings, changes: dict[str, str], error: str) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    response = admin_client.post(ADD, FORM | changes)
    assert response.status_code == 200
    assert len(response.context["errors"]) == 1
    assert error in response.content.decode()
    assert not PublishedApp.objects.exists()


def test_admin_service_token_paths(admin_client: Client) -> None:
    assert admin_client.post(ADD, FORM | WITH_PATH).status_code == 302
    app = PublishedApp.objects.get()
    assert app.as_app().paths == (published.TokenPath("/api/admin"), published.TokenPath("/api/worker"))
    PublishedAppPath.objects.filter(path="/api/worker").update(aud=AUD)
    change = f"/admin/core/publishedapp/{app.pk}/change/"
    page = admin_client.get(change).content.decode()
    assert "/api/admin\n/api/worker</textarea>" in page
    assert f"/api/admin -<br>/api/worker {AUD}" in page
    # A kept path keeps its AUD.
    assert admin_client.post(change, FORM | {"token_paths": "/api/worker\r\n/api/new"}).status_code == 302
    assert app.as_app().paths == (published.TokenPath("/api/new"), published.TokenPath("/api/worker", AUD))
    assert [str(path) for path in app.token_paths.all()] == ["/api/new", "/api/worker"]


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"service_token_names": ""}, "service token paths need service tokens"),
        ({"token_paths": "/api/../admin"}, "bad path: /api/../admin"),
        ({"token_paths": "/"}, "bad path: /"),
        ({"token_paths": "/api\r\napi/"}, "duplicate path: /api"),
    ],
)
def test_admin_rejects_service_token_paths(admin_client: Client, changes: dict[str, str], error: str) -> None:
    response = admin_client.post(ADD, FORM | WITH_PATH | changes)
    assert response.status_code == 200
    assert error in response.content.decode()
    assert not PublishedApp.objects.exists()


def test_export(settings: Settings) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com", "netrecon.example.net"]
    settings.NETRECON_WEB_PORT = 8080
    make_app("Wiki")
    make_app("Photos")
    make_app("Old", enabled=False)
    with pytest.raises(CommandError, match=r"^no active user has an email address$"):
        call_command("export_published_apps")

    User.objects.create_superuser("netadmin", "Owner@example.com")
    User.objects.create_user("no-email")
    User.objects.create_user("inactive", "inactive@example.com", is_active=False)
    out = StringIO()
    call_command("export_published_apps", stdout=out)
    export = published.parse_export(out.getvalue().encode())
    assert export.netrecon == tuple(
        published.App(host, 8080, ("owner@example.com",)) for host in settings.NETRECON_PUBLIC_HOSTS
    )
    assert [app.name for app in export.apps] == ["Photos", "Wiki"]
    assert export.apps[1] == published.App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki")
    wiki = PublishedApp.objects.get(name="Wiki")
    wiki.service_token_names = "worker"
    wiki.save()
    PublishedAppPath.objects.create(app=wiki, path="/api/worker", aud=AUD)
    PublishedAppPath.objects.create(app=wiki, path="/api/admin")
    out = StringIO()
    call_command("export_published_apps", stdout=out)
    paths = published.parse_export(out.getvalue().encode()).apps[1].paths
    assert paths == (published.TokenPath("/api/admin"), published.TokenPath("/api/worker", AUD))


def test_export_without_public_hosts() -> None:
    make_app()
    out = StringIO()
    call_command("export_published_apps", stdout=out)
    export = published.parse_export(out.getvalue().encode())
    assert (len(export.netrecon), len(export.apps)) == (0, 1)


def test_api(client: Client, settings: Settings) -> None:
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    assert client.get(URL).status_code == 401
    make_app("Old", enabled=False)
    wiki = make_app()
    wiki.service_token_names = "worker"
    wiki.save()
    PublishedAppPath.objects.create(app=wiki, path="/api/worker")
    client.force_login(User.objects.create_superuser("netadmin", "owner@example.com"))
    response = client.get(URL)
    own = {"hostname": "netrecon.example.com", "port": 8000, "origin": "", "emails": ["owner@example.com"]}
    app = {
        "name": "Wiki",
        "hostname": "wiki.example.com",
        "port": 8082,
        "origin": "",
        "emails": ["a@example.com", "b@example.com"],
        "service_tokens": ["worker"],
        "service_token_paths": [{"path": "/api/worker", "aud": ""}],
        "aud": "",
    }
    assert response.json() == {"netrecon": [own], "apps": [app]}
    assert published.parse_export(response.content) == published_apps.export()


def test_set_aud() -> None:
    make_app("Wiki")
    out = StringIO()
    call_command("set_published_app_aud", f"Wiki={AUD.upper()}", stdout=out)
    assert out.getvalue() == f"Wiki: AUD {AUD}\n"
    assert PublishedApp.objects.get().aud == AUD
    out = StringIO()
    call_command("set_published_app_aud", f"Wiki={AUD}", stdout=out)
    assert not out.getvalue()


@pytest.mark.parametrize(
    ("pair", "error"),
    [
        ("Wiki", "bad argument: Wiki"),
        (f"={AUD}", f"bad argument: ={AUD}"),
        ("Wiki=not-hex", "bad AUD: not-hex"),
        ("Wiki=", "Wiki: empty AUD"),
        (f"Photos={AUD}", "Photos: no such published app"),
        (f"Old={AUD}", "Old: AUD already set"),
    ],
)
def test_set_aud_rejects(pair: str, error: str) -> None:
    make_app("Wiki")
    old = make_app("Old")
    old.aud = "f" * 64
    old.save()
    with pytest.raises(CommandError, match=f"^{error}$"):
        call_command("set_published_app_aud", f"Wiki={AUD}", pair)
    # Nothing is saved if any fails.
    assert not PublishedApp.objects.get(name="Wiki").aud


def test_set_path_aud() -> None:
    wiki = make_app("Wiki")
    PublishedAppPath.objects.create(app=wiki, path="/api/worker")
    out = StringIO()
    call_command("set_published_app_aud", "--path-aud", "Wiki", "api/worker/", AUD, stdout=out)
    assert out.getvalue() == f"Wiki: /api/worker: AUD {AUD}\n"
    assert PublishedAppPath.objects.get().aud == AUD
    assert not PublishedApp.objects.get().aud
    out = StringIO()
    call_command("set_published_app_aud", "--path-aud", "Wiki", "/api/worker", AUD, stdout=out)
    assert not out.getvalue()


@pytest.mark.parametrize(
    ("args", "error"),
    [
        ((), "nothing to set"),
        (("--path-aud", "Wiki", "/api/other", AUD), "Wiki: no such service token path: /api/other"),
        (("--path-aud", "Photos", "/api/worker", AUD), "Photos: no such service token path: /api/worker"),
        (("--path-aud", "Wiki", "/", AUD), "Wiki: bad path: /"),
        (("--path-aud", "Wiki", "/api/worker", ""), "Wiki: empty AUD"),
        (("--path-aud", "Wiki", "/api/set", AUD), "Wiki: /api/set: AUD already set"),
    ],
)
def test_set_path_aud_rejects(args: tuple[str, ...], error: str) -> None:
    wiki = make_app("Wiki")
    PublishedAppPath.objects.create(app=wiki, path="/api/set", aud="f" * 64)
    with pytest.raises(CommandError, match=f"^{error}$"):
        call_command("set_published_app_aud", *args)
