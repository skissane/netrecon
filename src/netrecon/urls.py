from django.contrib import admin
from django.urls import path
from django.views.generic import RedirectView

from netrecon.core.health import healthz

urlpatterns = [
    # The admin is the UI, so send the root URL to it. Temporary (302), so
    # browsers don't cache it once there's a dashboard of its own.
    path("", RedirectView.as_view(pattern_name="admin:index"), name="root"),
    path("admin/", admin.site.urls),
    # Unauthenticated, for the container health check (see core/health.py).
    path("healthz/", healthz, name="healthz"),
]
