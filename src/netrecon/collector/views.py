"""The admin's Health page, showing source schedules, "Run now" controls, and health checks."""

from dataclasses import dataclass
from datetime import datetime

from django.conf import settings
from django.contrib import admin, messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from netrecon.collector import health
from netrecon.core import upgrade, version
from netrecon.core.durations import format_duration
from netrecon.inventory.models import ScanRequest, SourceSchedule, UpdateCheckState, heartbeat_is_fresh


@dataclass(frozen=True)
class UpdateBanner:
    running_sha: str
    running_short: str
    target_sha: str
    target_short: str
    ahead_by: int
    compare_url: str
    checked_ago: str


def update_banner(now: datetime) -> UpdateBanner | None:
    """Return update details for the Health page banner when a newer published image is ready."""
    current_sha = version.running_sha().strip().lower()
    if not current_sha:
        return None
    state = UpdateCheckState.objects.filter(pk=1, running_sha=current_sha).first()
    if (
        state is None
        or state.checked_at is None
        or state.status != UpdateCheckState.Status.UPDATE_AVAILABLE
        or not state.image_available
        or state.ahead_by <= 0
        or not state.target_sha
        or state.target_sha == current_sha
    ):
        return None
    return UpdateBanner(
        running_sha=current_sha,
        running_short=version.short_sha(current_sha),
        target_sha=state.target_sha,
        target_short=version.short_sha(state.target_sha),
        ahead_by=state.ahead_by,
        compare_url=version.compare_url(settings.NETRECON_GITHUB_REPO, current_sha, state.target_sha),
        checked_ago=f"{format_duration(now - state.checked_at, whole_seconds=True)} ago",
    )


def health_page(request: HttpRequest) -> HttpResponse:
    checks = health.run_checks()
    db_failed = any(c.name == "Database" and c.status != health.Status.OK for c in checks)
    source_rows: list[health.SourceStatusRow] = []
    banner: UpdateBanner | None = None
    can_upgrade = False
    upgrade_active = False
    preflight_reason = ""
    if not db_failed:
        now = timezone.now()
        source_rows = health.source_schedule_rows(now, collector_alive=heartbeat_is_fresh(now))
        banner = update_banner(now)
        upgrade_dir = settings.NETRECON_UPGRADE_DIR
        snapshot = upgrade.load_snapshot(upgrade_dir, now=now, include_log=False)
        availability = upgrade.upgrade_availability(upgrade_dir, has_update=banner is not None, snapshot=snapshot)
        can_upgrade = availability.can_upgrade
        upgrade_active = availability.active
        preflight_reason = availability.reason
    context = {
        **admin.site.each_context(request),
        "title": "Health",
        "checks": checks,
        "overall": health.overall(checks),
        "source_rows": source_rows,
        "can_run_any": any(row.can_run_now for row in source_rows),
        "update_banner": banner,
        "can_upgrade": can_upgrade,
        "upgrade_active": upgrade_active,
        "preflight_reason": preflight_reason,
    }
    return TemplateResponse(request, "admin/health.html", context)


def _queue(request: HttpRequest, sources: list[str]) -> None:
    now = timezone.now()
    username = request.user.get_username()
    ScanRequest.objects.bulk_create(
        [ScanRequest(source=source, target="", requested_by=username, created=now) for source in sources]
    )


def _redirect_back(request: HttpRequest) -> HttpResponse:
    """Redirect to the form's `next` page if it is local, otherwise to the Health page."""
    target = request.POST.get("next", "")
    if target and url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return redirect(target)
    return redirect(reverse("health"))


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
    return _redirect_back(request)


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
