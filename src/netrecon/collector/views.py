"""The admin's Health page, showing the health checks (health.py)."""

from django.contrib import admin
from django.http import HttpRequest, HttpResponse
from django.template.response import TemplateResponse

from netrecon.collector import health


def health_page(request: HttpRequest) -> HttpResponse:
    checks = health.run_checks()
    context = {
        **admin.site.each_context(request),
        "title": "Health",
        "checks": checks,
        "overall": health.overall(checks),
    }
    return TemplateResponse(request, "admin/health.html", context)
