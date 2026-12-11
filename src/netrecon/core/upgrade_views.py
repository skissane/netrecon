"""Admin views for triggering and monitoring host upgrades."""

from django.conf import settings
from django.contrib import admin, messages
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.cache import add_never_cache_headers, patch_vary_headers
from django.views.decorators.http import require_POST

from netrecon.collector.views import update_banner
from netrecon.core import upgrade


def upgrade_page(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    upgrade_dir = settings.NETRECON_UPGRADE_DIR
    snapshot = upgrade.load_snapshot(upgrade_dir, now=now, include_log=True)
    banner = update_banner(now)
    availability = upgrade.upgrade_availability(upgrade_dir, has_update=banner is not None, snapshot=snapshot)
    context = {
        **admin.site.each_context(request),
        "title": "Upgrade",
        "snapshot": snapshot,
        "update_banner": banner,
        "can_upgrade": availability.can_upgrade,
        "preflight_reason": availability.reason,
        "down_timeout_seconds": upgrade.current_down_timeout_seconds(),
        "poll_interval_seconds": upgrade.POLL_INTERVAL_SECONDS,
        "healthz_url": reverse("healthz"),
    }
    return TemplateResponse(request, "admin/upgrade.html", context)


def upgrade_status_partial(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    snapshot = upgrade.load_snapshot(settings.NETRECON_UPGRADE_DIR, now=now, include_log=True)
    context = {
        "snapshot": snapshot,
        "poll_interval_seconds": upgrade.POLL_INTERVAL_SECONDS,
    }
    response = TemplateResponse(request, "admin/_upgrade_status.html", context)
    add_never_cache_headers(response)
    patch_vary_headers(response, ("HX-Request",))
    return response


@require_POST
def start_upgrade(request: HttpRequest) -> HttpResponse:
    now = timezone.now()
    upgrade_dir = settings.NETRECON_UPGRADE_DIR
    snapshot = upgrade.load_snapshot(upgrade_dir, now=now, include_log=False)
    if snapshot.is_active:
        messages.info(request, "upgrade already running")
        return redirect("upgrade")
    if upgrade_dir is None:
        messages.error(request, "upgrade dir not configured")
        return redirect("health")
    banner = update_banner(now)
    if banner is None:
        messages.warning(request, "no update available")
        return redirect("health")
    if snapshot.status_error:
        messages.error(request, snapshot.status_error)
        return redirect("health")
    if snapshot.preflight is None or not snapshot.preflight.ok:
        reason = (snapshot.preflight.reason if snapshot.preflight else None) or "preflight failed"
        messages.error(request, f"preflight failed: {reason}")
        return redirect("health")
    try:
        upgrade.write_request(
            upgrade_dir,
            from_sha=banner.running_sha,
            target_sha=banner.target_sha,
            requested_by=request.user.get_username(),
            requested_at=now,
        )
    except OSError as error:
        messages.error(request, f"could not request upgrade: {error.strerror or error}")
        return redirect("health")
    messages.success(request, "upgrade requested")
    return redirect("upgrade")
