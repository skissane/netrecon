from typing import TYPE_CHECKING, Any, override

from django.conf import settings
from django.contrib import admin
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.utils.html import format_html
from django.utils.safestring import SafeString

from netrecon.core import cf_access, version

if TYPE_CHECKING:
    from django.utils.functional import _StrOrPromise

# Git's default abbreviated object name length, also what GitHub displays.
_SHORT_COMMIT_ID_LENGTH = 7

SITE_NAME = "netrecon"

# The admin's own header colour, so the commit ID matches the site name in both
# the light and dark themes.
_TEXT_STYLE = "color: var(--header-branding-color);"


def build_site_header(*, commit_id: str, commit_url_base: str, link_commit: bool) -> SafeString:
    """The site name, followed by the commit the image was built from, if known
    (as a link to it on GitHub when ``link_commit``)."""
    if not commit_id:
        return format_html("{}", SITE_NAME)
    short = commit_id[:_SHORT_COMMIT_ID_LENGTH]
    if link_commit:
        return format_html(
            '{} <code style="{}"><a href="{}{}" target="_blank" rel="noopener noreferrer" title="{}" style="{}">'
            "{}</a></code>",
            SITE_NAME,
            _TEXT_STYLE,
            commit_url_base,
            commit_id,
            commit_id,
            _TEXT_STYLE,
            short,
        )
    return format_html('{} <code style="{}" title="{}">{}</code>', SITE_NAME, _TEXT_STYLE, commit_id, short)


class NetreconAdminSite(admin.AdminSite):
    """The admin site, installed as admin.site by NetreconAdminConfig. Its header
    depends on whether the visitor is logged in, so it's built per request rather
    than set once on the shared site object."""

    site_title: _StrOrPromise = SITE_NAME
    index_title: _StrOrPromise = "Network"

    @override
    def each_context(self, request: HttpRequest) -> dict[str, Any]:
        context = super().each_context(request)
        context["site_header"] = build_site_header(
            commit_id=version.running_sha(),
            commit_url_base=settings.NETRECON_COMMIT_URL_BASE,
            link_commit=request.user.is_authenticated,
        )
        return context

    @override
    def logout(self, request: HttpRequest, extra_context: dict[str, Any] | None = None) -> HttpResponse:  # type: ignore[override]
        response = super().logout(request, extra_context=extra_context)
        if request.method == "POST" and cf_access.is_enabled() and request.headers.get(cf_access.HEADER_NAME):
            return redirect(cf_access.LOGOUT_URL)
        return response
