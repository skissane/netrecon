"""The admin's Cloudflare page: the live ``netrecon-cf dump``, to view and download.

Read-only, like the Health page's drift check: it never writes to Cloudflare or
saves the dump, and ``admin_view`` marks both responses never to be cached.
"""

from datetime import UTC, datetime

from django.conf import settings
from django.contrib import admin
from django.http import Http404, HttpRequest, HttpResponse
from django.template.response import TemplateResponse

from netrecon.cloudflare import api, dump

# Within gunicorn's 30 s worker timeout; the dump takes a request per app, tunnel and zone.
BUDGET_SECONDS = 20


def fetch_yaml() -> str:
    """The dump, as ``netrecon-cf dump`` writes it."""
    client = api.Client(settings.NETRECON_CF_API_TOKEN, fetch=api.budgeted_fetch(BUDGET_SECONDS))
    return dump.to_yaml(dump.normalize(dump.fetch(client)))


def _page(request: HttpRequest, *, text: str = "", error: str = "", status: int = 200) -> HttpResponse:
    context = {
        **admin.site.each_context(request),
        "title": "Cloudflare",
        "token_set": bool(settings.NETRECON_CF_API_TOKEN),
        "text": text,
        "error": error,
    }
    return TemplateResponse(request, "admin/cloudflare.html", context, status=status)


def cloudflare_page(request: HttpRequest) -> HttpResponse:
    if not settings.NETRECON_CF_API_TOKEN:
        return _page(request)
    try:
        text = fetch_yaml()
    except (api.CloudflareError, OSError) as e:
        return _page(request, error=str(e), status=502)
    return _page(request, text=text)


def cloudflare_download(request: HttpRequest) -> HttpResponse:
    if not settings.NETRECON_CF_API_TOKEN:
        raise Http404
    try:
        text = fetch_yaml()
    except (api.CloudflareError, OSError) as e:
        return _page(request, error=str(e), status=502)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    response = HttpResponse(text, content_type="application/yaml; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="cloudflare-dump-{stamp}.yaml"'
    return response
