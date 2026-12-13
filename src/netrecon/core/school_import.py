"""Preview one annual calendar before updating any school terms."""

import socket
from collections import deque
from datetime import date
from ipaddress import IPv4Address, IPv6Address, ip_address
from secrets import token_urlsafe
from time import monotonic
from typing import Any, override
from urllib.parse import urljoin
from urllib.request import getproxies, proxy_bypass

import urllib3
from django import forms
from django.core.exceptions import ValidationError
from django.http import HttpRequest
from urllib3.util import Url, parse_url

from netrecon.core.models import Jurisdiction
from netrecon.core.school_days import parse_terms, save_school_terms

_LIMIT = 1024 * 1024
_SESSION_KEY = "school_term_preview"


def _fetch(url: str) -> bytes | str:
    """Return calendar bytes or a redirect target, checking each destination separately."""
    parts = parse_url(url)
    host = parts.host
    if parts.scheme not in ("http", "https") or not host or parts.auth:
        raise ValidationError("Enter a public HTTP or HTTPS calendar URL without credentials.")
    hostname = host.strip("[]")
    addresses = socket.getaddrinfo(hostname, parts.port, type=socket.SOCK_STREAM)
    ips = [ip_address(str(item[4][0])) for item in addresses]
    if not ips or any(not ip.is_global or ip.is_multicast for ip in ips):
        raise ValidationError("Use a public calendar URL or upload the file.")
    proxy = getproxies().get(parts.scheme)
    authority = parts.netloc or host
    if proxy and not proxy_bypass(hostname):
        # A configured outbound proxy handles the connection and DNS itself.
        return _request(urllib3.ProxyManager(proxy), url, authority, 10)

    return _fetch_direct(parts, hostname, authority, ips)


def _fetch_direct(parts: Url, hostname: str, authority: str, ips: list[IPv4Address | IPv6Address]) -> bytes | str:
    # Keep DNS order and share one connection budget across all direct attempts.
    deadline = monotonic() + 10
    targets = deque(dict.fromkeys(ips))
    while True:
        remaining = len(targets)
        ip = targets.popleft()
        pinned = parts._replace(host=f"[{ip}]" if ip.version == 6 else str(ip)).url
        manager = urllib3.PoolManager(server_hostname=hostname) if parts.scheme == "https" else urllib3.PoolManager()
        try:
            return _request(manager, pinned, authority, max(0.01, (deadline - monotonic()) / remaining))
        except OSError, urllib3.exceptions.ConnectTimeoutError, urllib3.exceptions.MaxRetryError:
            if remaining == 1 or monotonic() >= deadline:
                raise


def _request(manager: urllib3.PoolManager, url: str, authority: str, connect_timeout: float) -> bytes | str:
    with (
        manager,
        manager.request(
            "GET",
            url,
            headers={"Host": authority, "Accept-Encoding": "identity"},
            timeout=urllib3.Timeout(connect=connect_timeout, read=10),
            redirect=False,
            retries=False,
            preload_content=False,
        ) as response,
    ):
        location = response.get_redirect_location()
        if location:
            return location
        if response.status != 200:
            raise ValidationError(f"Calendar download returned HTTP {response.status}. Try uploading the file.")
        return response.read(_LIMIT + 1)


def download_calendar(url: str) -> bytes:
    try:
        for _ in range(4):
            result = _fetch(url)
            if isinstance(result, bytes):
                return result
            url = urljoin(url, result)
    except (OSError, urllib3.exceptions.HTTPError, ValueError) as exc:
        raise ValidationError("Calendar download failed. Check the URL or upload the file.") from exc
    raise ValidationError("Too many redirects. Try a direct link or upload the file.")


class ImportForm(forms.Form):
    jurisdiction = forms.ModelChoiceField(
        queryset=Jurisdiction.objects.all().order_by("code"), to_field_name="code", initial="NSW"
    )
    url = forms.URLField(
        label="Calendar URL",
        required=False,
        widget=forms.URLInput(attrs={"class": "vURLField"}),
        help_text="Public HTTP or HTTPS link to an ICS calendar in the NSW Education format.",
    )
    calendar = forms.FileField(
        label="Or upload an ICS file",
        required=False,
        widget=forms.FileInput(attrs={"accept": ".ics,text/calendar"}),
        help_text="Maximum size for either source is 1 MiB.",
    )

    @override
    def clean(self) -> dict[str, Any]:
        data = super().clean() or {}
        if self.errors:
            return data
        url, upload = data["url"], data["calendar"]
        if bool(url) == bool(upload):
            raise ValidationError("Provide either a calendar URL or a file.")
        raw = download_calendar(url) if url else upload.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValidationError("The calendar exceeds 1 MiB.")
        try:
            data["terms"] = parse_terms(raw)
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
            raise ValidationError("Use a valid NSW Education calendar with four complete terms for one year.") from exc
        return data


def preview(request: HttpRequest, region: Jurisdiction, terms: dict[int, tuple[date, date]]) -> str:
    token = token_urlsafe()
    request.session[_SESSION_KEY] = {
        "token": token,
        "region": region.code,
        "terms": [[n, start.isoformat(), end.isoformat()] for n, (start, end) in terms.items()],
    }
    return token


def confirm(request: HttpRequest) -> tuple[str, int]:
    pending = request.session.get(_SESSION_KEY)
    if not pending or pending["token"] != request.POST["confirm"]:
        raise ValidationError("This preview is no longer current. Preview the calendar again.")
    del request.session[_SESSION_KEY]
    terms = {n: (date.fromisoformat(start), date.fromisoformat(end)) for n, start, end in pending["terms"]}
    code = pending["region"]
    try:
        return code, save_school_terms(terms, code)
    except Jurisdiction.DoesNotExist as exc:
        raise ValidationError("The jurisdiction no longer exists. Choose another jurisdiction.") from exc
