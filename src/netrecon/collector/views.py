"""The admin's Health page, showing source schedules, "Run now" controls, and health checks."""

from django.contrib import admin, messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from netrecon.collector import health
from netrecon.inventory.models import ScanRequest, SourceSchedule, heartbeat_is_fresh


def health_page(request: HttpRequest) -> HttpResponse:
    checks = health.run_checks()
    db_failed = any(c.name == "Database" and c.status != health.Status.OK for c in checks)
    if db_failed:
        source_rows: list[health.SourceStatusRow] = []
        collector_alive = False
    else:
        now = timezone.now()
        source_rows = health.source_schedule_rows(now)
        collector_alive = heartbeat_is_fresh(now)
    context = {
        **admin.site.each_context(request),
        "title": "Health",
        "checks": checks,
        "overall": health.overall(checks),
        "source_rows": source_rows,
        "can_run_any": any(row.can_run_now for row in source_rows),
        "collector_alive": collector_alive,
    }
    return TemplateResponse(request, "admin/health.html", context)


@require_POST
def run_source_now(request: HttpRequest, source: str) -> HttpResponse:
    schedule = SourceSchedule.objects.filter(source=source).first()
    if schedule is None:
        messages.warning(request, f"Unknown source {source}.")
        return redirect(reverse("health"))
    if schedule.continuous:
        messages.warning(request, f"Cannot trigger continuous source {source}.")
    elif schedule.running:
        messages.info(request, f"Source {source} is already running.")
    elif ScanRequest.objects.filter(source=source, target="", handled__isnull=True).exists():
        messages.info(request, f"Source {source} is already queued to run.")
    else:
        ScanRequest.objects.create(
            source=source,
            target="",
            requested_by=request.user.get_username(),
            created=timezone.now(),
        )
        messages.success(request, f"Queued {source} to run now.")
    return redirect(reverse("health"))


@require_POST
def run_all_sources_now(request: HttpRequest) -> HttpResponse:
    already_queued = set(ScanRequest.objects.filter(handled__isnull=True, target="").values_list("source", flat=True))
    eligible = list(
        SourceSchedule.objects.filter(continuous=False, running=False)
        .exclude(source__in=already_queued)
        .order_by("source")
        .values_list("source", flat=True)
    )
    if not eligible:
        messages.info(request, "All sources are already running or queued.")
    else:
        now = timezone.now()
        username = request.user.get_username()
        ScanRequest.objects.bulk_create(
            [ScanRequest(source=source, target="", requested_by=username, created=now) for source in eligible]
        )
        noun = "source" if len(eligible) == 1 else "sources"
        messages.success(request, f"Queued {len(eligible)} {noun} to run now.")
    return redirect(reverse("health"))
