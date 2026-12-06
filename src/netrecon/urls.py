from django.contrib import admin
from django.urls import path
from django.views.generic import RedirectView

from netrecon.collector.views import health_page
from netrecon.core.health import healthz
from netrecon.core.views import settings_page
from netrecon.inventory.views import device_detail_page, now_page

urlpatterns = [
    # The "Now" page is the home page. Temporary (302) redirect to /admin/now/.
    path("", RedirectView.as_view(pattern_name="now"), name="root"),
    # Ahead of the admin's own URLs, which would take them for an app's.
    path("admin/now/", admin.site.admin_view(now_page), name="now"),
    path("admin/devices/<int:device_id>/", admin.site.admin_view(device_detail_page), name="device_detail"),
    path("admin/health/", admin.site.admin_view(health_page), name="health"),
    path("admin/settings/", admin.site.admin_view(settings_page), name="settings"),
    path("admin/", admin.site.urls),
    # Unauthenticated, for the container health check (see core/health.py).
    path("healthz/", healthz, name="healthz"),
]
