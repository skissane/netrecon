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
    source_rows: list[health.SourceStatusRow] = []
    if not db_failed:
        now = timezone.now()
        source_rows = health.source_schedule_rows(now, collector_alive=heartbeat_is_fresh(now))
    context = {
        **admin.site.each_context(request),
        "title": "Health",
        "checks": checks,
        "overall": health.overall(checks),
        "source_rows": source_rows,
        "can_run_any": any(row.can_run_now for row in source_rows),
    }
    return TemplateResponse(request, "admin/health.html", context)


def _queue(request: HttpRequest, sources: list[str]) -> None:
    now = timezone.now()
    username = request.user.get_username()
    ScanRequest.objects.bulk_create(
        [ScanRequest(source=source, target="", requested_by=username, created=now) for source in sources]
    )


@require_POST
def run_source_now(request: HttpRequest, source: str) -> HttpResponse:
    schedule = SourceSchedule.objects.filter(source=source).first()
    if schedule is None:
        messages.warning(request, f"unknown source: {source}")
    elif not heartbeat_is_fresh():
        messages.warning(request, "collector down")
    elif schedule.continuous:
        messages.warning(request, f"continuous source: {source}")
    elif schedule.running:
        messages.info(request, f"already running: {source}")
    elif ScanRequest.objects.filter(source=source, target="", handled__isnull=True).exists():
        messages.info(request, f"already queued: {source}")
    else:
        _queue(request, [source])
        messages.success(request, f"queued {source}")
    return redirect(reverse("health"))


@require_POST
def run_all_sources_now(request: HttpRequest) -> HttpResponse:
    if not heartbeat_is_fresh():
        messages.warning(request, "collector down")
        return redirect(reverse("health"))
    already_queued = set(ScanRequest.objects.filter(handled__isnull=True, target="").values_list("source", flat=True))
    eligible = list(
        SourceSchedule.objects.filter(continuous=False, running=False)
        .exclude(source__in=already_queued)
        .order_by("source")
        .values_list("source", flat=True)
    )
    if not eligible:
        messages.info(request, "nothing to queue")
    else:
        _queue(request, eligible)
        messages.success(request, f"queued {len(eligible)} {'source' if len(eligible) == 1 else 'sources'}")
    return redirect(reverse("health"))
