from django.contrib import admin
from django.urls import path
from django.views.generic import RedirectView

from netrecon.api.main import api
from netrecon.collector.views import health_page, run_all_sources_now, run_source_now
from netrecon.core.cloudflare_views import cloudflare_download, cloudflare_page
from netrecon.core.deploy_views import deploy_status_view, start_deploy_view
from netrecon.core.health import healthz
from netrecon.core.htmx import htmx_admin_view
from netrecon.core.upgrade_views import start_upgrade, upgrade_page, upgrade_status_partial
from netrecon.core.views import set_deploy_mode, set_fingerbank_api_key, settings_page
from netrecon.inventory.adb_views import adb_page, adb_request_partial, remove_adb_target, request_adb
from netrecon.inventory.ai_usage_views import ai_usage_page, set_limit_hidden
from netrecon.inventory.shared_views import mark_shared_page, unmark_shared_view
from netrecon.inventory.views import (
    acknowledge_all_events,
    acknowledge_event,
    cast_page,
    device_detail_page,
    device_scans_partial,
    events_page,
    now_page,
    request_device_scan,
)

urlpatterns = [
    # The "Now" page is the home page. Temporary (302) redirect to /admin/now/.
    path("", RedirectView.as_view(pattern_name="now"), name="root"),
    # Ahead of the admin's own URLs, which would take them for an app's.
    path("admin/now/", htmx_admin_view(now_page), name="now"),
    path("admin/cast/", htmx_admin_view(cast_page), name="cast"),
    path("admin/ai-usage/", admin.site.admin_view(ai_usage_page), name="ai_usage"),
    path(
        "admin/ai-usage/limit-hidden/",
        admin.site.admin_view(set_limit_hidden),
        name="ai_usage_limit_hidden",
    ),
    path("admin/adb/", admin.site.admin_view(adb_page), name="adb"),
    path("admin/adb/request/", admin.site.admin_view(request_adb), name="adb_request"),
    path("admin/adb/status/", htmx_admin_view(adb_request_partial), name="adb_status"),
    path("admin/adb/<int:target_id>/remove/", admin.site.admin_view(remove_adb_target), name="adb_remove"),
    path("admin/events/", admin.site.admin_view(events_page), name="events"),
    path(
        "admin/events/<int:event_id>/acknowledge/",
        admin.site.admin_view(acknowledge_event),
        name="event_acknowledge",
    ),
    path(
        "admin/events/acknowledge-all/",
        admin.site.admin_view(acknowledge_all_events),
        name="events_acknowledge_all",
    ),
    path("admin/devices/<int:device_id>/", admin.site.admin_view(device_detail_page), name="device_detail"),
    path("admin/devices/<int:device_id>/scan/", admin.site.admin_view(request_device_scan), name="device_scan"),
    path("admin/devices/<int:device_id>/scans/", htmx_admin_view(device_scans_partial), name="device_scans"),
    path("admin/interfaces/<int:interface_id>/share/", admin.site.admin_view(mark_shared_page), name="interface_share"),
    path(
        "admin/shared-macs/<int:shared_id>/unmark/",
        admin.site.admin_view(unmark_shared_view),
        name="shared_mac_unmark",
    ),
    path("admin/health/", admin.site.admin_view(health_page), name="health"),
    path("admin/health/run-all/", admin.site.admin_view(run_all_sources_now), name="health_run_all"),
    path("admin/health/run/<str:source>/", admin.site.admin_view(run_source_now), name="health_run_source"),
    path("admin/upgrade/", admin.site.admin_view(upgrade_page), name="upgrade"),
    path("admin/upgrade/status/", htmx_admin_view(upgrade_status_partial), name="upgrade_status"),
    path("admin/upgrade/start/", admin.site.admin_view(start_upgrade), name="upgrade_start"),
    path("admin/settings/", admin.site.admin_view(settings_page), name="settings"),
    path("admin/cloudflare/", admin.site.admin_view(cloudflare_page), name="cloudflare"),
    path("admin/cloudflare/download/", admin.site.admin_view(cloudflare_download), name="cloudflare_download"),
    path(
        "admin/settings/fingerbank-key/",
        admin.site.admin_view(set_fingerbank_api_key),
        name="settings_fingerbank_key",
    ),
    path("admin/settings/deploy-mode/", admin.site.admin_view(set_deploy_mode), name="settings_deploy_mode"),
    path("admin/", admin.site.urls),
    # For CI's service token only, ahead of the API's own URLs (see core/deploy_views.py).
    path("api/v1/deploy/", start_deploy_view, name="deploy"),
    path("api/v1/deploy/status/", deploy_status_view, name="deploy_status"),
    path("api/v1/", api.urls),
    # Unauthenticated, for the container health check (see core/health.py).
    path("healthz/", healthz, name="healthz"),
]
