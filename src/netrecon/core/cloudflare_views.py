"""The admin's Cloudflare page: the live ``netrecon-cf check`` and ``netrecon-cf dump``, to view and download.

Read-only, like the Health page's drift check: it never writes to Cloudflare or
saves the dump, and ``admin_view`` marks both responses never to be cached.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from django.conf import settings
from django.contrib import admin
from django.http import Http404, HttpRequest, HttpResponse
from django.template.response import TemplateResponse

from netrecon.cloudflare import api, check, dump, published
from netrecon.core import published_apps

# Within gunicorn's 30 s worker timeout; the dump takes a request per app, tunnel and zone.
BUDGET_SECONDS = 20


@dataclass(frozen=True)
class Report:
    """``netrecon-cf check``'s report on one hostname."""

    hostname: str
    # Blank for netrecon itself.
    name: str
    results: tuple[check.CheckResult, ...] = ()
    notes: tuple[str, ...] = ()
    summary: str = ""
    # Why the hostname couldn't be checked.
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and all(result.status == check.OK for result in self.results)


def fetch_raw() -> api.JSONObject:
    client = api.Client(settings.NETRECON_CF_API_TOKEN, fetch=api.budgeted_fetch(BUDGET_SECONDS))
    return dump.fetch(client)


def fetch_yaml() -> str:
    """The dump, as ``netrecon-cf dump`` writes it."""
    return dump.to_yaml(dump.normalize(fetch_raw()))


def _report(raw: api.JSONObject, target: published.App) -> Report:
    try:
        report = check.check_target(raw, target)
    except ValueError as e:
        return Report(target.hostname, target.name, error=str(e))
    return Report(
        target.hostname,
        target.name,
        results=report.results,
        notes=tuple(check.report_notes(report, install_flags=not target.name)),
        summary=check.report_summary(report),
    )


def reports(raw: api.JSONObject) -> tuple[list[Report], str]:
    """A report on each of netrecon's hostnames and enabled published apps, as ``netrecon-cf check --ssh`` makes.

    Or an error, if the apps can't be checked together.
    """
    try:
        targets = published_apps.export().targets()
    except published.AppError as e:
        return [], str(e)
    if not targets:
        return [], "no public hostnames or published apps"
    return [_report(raw, target) for target in targets], ""


def _page(
    request: HttpRequest, *, raw: api.JSONObject | None = None, error: str = "", status: int = 200
) -> HttpResponse:
    found, check_error = reports(raw) if raw is not None else ([], "")
    context = {
        **admin.site.each_context(request),
        "title": "Cloudflare",
        "token_set": bool(settings.NETRECON_CF_API_TOKEN),
        "text": dump.to_yaml(dump.normalize(raw)) if raw is not None else "",
        "reports": found,
        "check_error": check_error,
        "error": error,
    }
    return TemplateResponse(request, "admin/cloudflare.html", context, status=status)


def cloudflare_page(request: HttpRequest) -> HttpResponse:
    if not settings.NETRECON_CF_API_TOKEN:
        return _page(request)
    try:
        raw = fetch_raw()
    except (api.CloudflareError, OSError) as e:
        return _page(request, error=str(e), status=502)
    return _page(request, raw=raw)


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
