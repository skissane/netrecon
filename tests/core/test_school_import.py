from datetime import date
from unittest.mock import patch

import pytest
from django.contrib.auth.models import Permission, User
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse

from netrecon.core.models import Jurisdiction, SchoolTerm
from netrecon.core.school_import import download_calendar
from tests.core.test_school_days import CALENDAR

LINK = "https://calendar.example.org/export?year=2026"


def test_upload(admin_client: Client) -> None:
    listing = reverse("admin:core_schoolterm_changelist")
    path = reverse("admin:core_schoolterm_import")
    assert path in admin_client.get(listing).content.decode()
    assert b'value="NSW" selected' in admin_client.get(path).content
    upload = SimpleUploadedFile("school.ics", CALENDAR.encode())
    response = admin_client.post(path, {"jurisdiction": "NSW", "calendar": upload})
    assert b"Tue 27 Jan 2026" in response.content
    assert b"Fri 16 Oct 2026" in response.content
    assert not SchoolTerm.objects.exists()
    token = response.context["token"]
    assert b"no longer current" in admin_client.post(path, {"confirm": "wrong"}).content
    result = admin_client.post(path, {"confirm": token, "jurisdiction": "VIC"})
    assert result.headers["Location"] == listing
    assert SchoolTerm.objects.filter(jurisdiction__code="NSW").count() == 4
    assert b"no longer current" in admin_client.post(path, {"confirm": token}).content


def test_link(admin_client: Client) -> None:
    path = reverse("admin:core_schoolterm_import")
    region = Jurisdiction.objects.create(code="VIC", name="Victoria")
    with patch("netrecon.core.school_import.download_calendar", return_value=CALENDAR.encode()) as fetch:
        result = admin_client.post(path, {"jurisdiction": "VIC", "url": LINK})
        assert b"Victoria" in result.content
        admin_client.post(path, {"confirm": result.context["token"]})
        fetch.assert_called_once_with(LINK)
    assert SchoolTerm.objects.get(jurisdiction=region, term=1).start_date == date(2026, 1, 27)


def test_deleted_region(admin_client: Client) -> None:
    path = reverse("admin:core_schoolterm_import")
    region = Jurisdiction.objects.create(code="VIC", name="Victoria")
    upload = SimpleUploadedFile("test.ics", CALENDAR.encode())
    response = admin_client.post(path, {"jurisdiction": "VIC", "calendar": upload})
    region.delete()
    assert b"no longer exists" in admin_client.post(path, {"confirm": response.context["token"]}).content


def test_bad_sources(admin_client: Client) -> None:
    path = reverse("admin:core_schoolterm_import")
    cases: list[tuple[dict[str, object], bytes]] = [
        ({}, b"either"),
        ({"url": LINK, "calendar": SimpleUploadedFile("a.ics", b"abc")}, b"either"),
        ({"calendar": SimpleUploadedFile("a.ics", b"broken")}, b"four complete terms"),
        ({"calendar": SimpleUploadedFile("a.ics", b"x" * 1048577)}, b"exceeds"),
        ({"url": "not a url"}, b"valid URL"),
    ]
    for fields, message in cases:
        result = admin_client.post(path, {"jurisdiction": "NSW", **fields})
        assert message in result.content
    assert not SchoolTerm.objects.exists()


@pytest.mark.parametrize("permission", [None, "add_schoolterm", "change_schoolterm"])
def test_staff_without_access(admin_client: Client, admin_user: User, permission: str | None) -> None:
    admin_user.is_superuser = False
    admin_user.save()
    admin_user.user_permissions.add(Permission.objects.get(codename="view_schoolterm"))
    if permission:
        admin_user.user_permissions.add(Permission.objects.get(codename=permission))
    listing = admin_client.get(reverse("admin:core_schoolterm_changelist"))
    assert listing.status_code == 200
    assert b"Import school terms" not in listing.content
    path = reverse("admin:core_schoolterm_import")
    assert admin_client.get(path).status_code == 403
    assert admin_client.post(path, {"confirm": "abc"}).status_code == 403


def test_download() -> None:
    with (
        patch("netrecon.core.school_import.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.1", 443))]),
        patch("ipaddress.IPv4Address.is_global", True),
        patch("netrecon.core.school_import.getproxies", return_value={}),
        patch("urllib3.PoolManager.request") as request,
    ):
        response = request.return_value.__enter__.return_value
        response.status = 200
        response.get_redirect_location.side_effect = ["/feed", False]
        response.read.return_value = CALENDAR.encode()
        assert download_calendar(LINK) == CALENDAR.encode()
        assert request.call_count == 2
        response.get_redirect_location.side_effect = None
        response.get_redirect_location.return_value = "/again"
        with pytest.raises(ValidationError, match="Too many"):
            download_calendar(LINK)
        response.get_redirect_location.return_value = False
        response.status = 404
        with pytest.raises(ValidationError, match="404"):
            download_calendar(LINK)
        request.side_effect = TimeoutError
        with pytest.raises(ValidationError, match="failed"):
            download_calendar(LINK)


@pytest.mark.parametrize(
    "url",
    ["https://user@calendar.example.org/feed", "file:///local.ics", "http://127.0.0.1/file", "https://[::1]/file"],
)
def test_invalid_destination(url: str) -> None:
    with pytest.raises(ValidationError, match="public"):
        download_calendar(url)


V4 = (2, 1, 6, "", ("192.0.2.1", 443))
V6 = (10, 1, 6, "", ("2001:db8::1", 443, 0, 0))


def test_address_fallback() -> None:
    with (
        patch("socket.getaddrinfo", return_value=[V6, V6, V4]),
        patch("ipaddress.IPv4Address.is_global", True),
        patch("ipaddress.IPv6Address.is_global", True),
        patch("netrecon.core.school_import.getproxies", return_value={}),
        patch("urllib3.PoolManager.request") as request,
    ):
        response = request.return_value.__enter__.return_value
        response.status = 200
        response.get_redirect_location.return_value = False
        response.read.return_value = CALENDAR.encode()
        request.side_effect = [OSError("unreachable"), request.return_value]
        assert download_calendar(LINK) == CALENDAR.encode()
        assert [call.args[1] for call in request.call_args_list] == [
            "https://[2001:db8::1]/export?year=2026",
            "https://192.0.2.1/export?year=2026",
        ]
        assert all(call.kwargs["headers"]["Host"] == "calendar.example.org" for call in request.call_args_list)
        request.reset_mock()
        request.side_effect = TimeoutError
        with pytest.raises(ValidationError, match="failed"):
            download_calendar(LINK)
        assert request.call_count == 2


def test_mixed_addresses() -> None:
    with (
        patch("socket.getaddrinfo", return_value=[V4, V6]),
        patch("ipaddress.IPv4Address.is_global", True),
        patch("urllib3.PoolManager.request") as request,
    ):
        with pytest.raises(ValidationError, match="public"):
            download_calendar(LINK)
        request.assert_not_called()


@pytest.mark.parametrize("bypass", [True, False])
def test_proxy_and_redirect(bypass: bool) -> None:
    proxy = "http://proxy.example.org:8080"
    with (
        patch("socket.getaddrinfo", side_effect=[[V4], [V6]]),
        patch("ipaddress.IPv4Address.is_global", True),
        patch("netrecon.core.school_import.getproxies", return_value={"https": proxy}),
        patch("netrecon.core.school_import.proxy_bypass", return_value=bypass),
        patch("urllib3.ProxyManager") as proxied,
        patch("urllib3.PoolManager.request") as direct,
    ):
        request = direct if bypass else proxied.return_value.request
        response = request.return_value.__enter__.return_value
        response.get_redirect_location.return_value = "https://other.example.org/feed"
        with pytest.raises(ValidationError, match="public"):
            download_calendar(LINK)
        request.assert_called_once()
        if bypass:
            proxied.assert_not_called()
        else:
            proxied.assert_called_once_with(proxy)
            assert request.call_args.args[1] == LINK
            direct.assert_not_called()
