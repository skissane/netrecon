"""Shared htmx helpers for custom admin views."""

from collections.abc import Callable
from functools import wraps
from typing import Concatenate
from urllib.parse import urlencode

from django.contrib import admin
from django.http import HttpRequest, HttpResponse
from django.urls import reverse
from django.utils.cache import add_never_cache_headers


def htmx_admin_view[**P](
    view: Callable[Concatenate[HttpRequest, P], HttpResponse],
) -> Callable[Concatenate[HttpRequest, P], HttpResponse]:
    """Wrap an admin view so unauthenticated htmx polls get ``HX-Redirect``."""
    admin_wrapped = admin.site.admin_view(view)

    @wraps(view)
    def inner(request: HttpRequest, /, *args: P.args, **kwargs: P.kwargs) -> HttpResponse:
        if request.headers.get("HX-Request") == "true" and not admin.site.has_permission(request):
            login_url = f"{reverse('admin:login')}?{urlencode({'next': request.get_full_path()}, safe='/')}"
            response = HttpResponse(status=204, headers={"HX-Redirect": login_url})
            add_never_cache_headers(response)
            return response
        return admin_wrapped(request, *args, **kwargs)

    return inner
