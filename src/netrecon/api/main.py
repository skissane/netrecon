"""The Ninja API, with each app's router, served at ``/api/v1/``.

Its OpenAPI schema is at ``/api/v1/openapi.json`` and Swagger UI at
``/api/v1/docs`` (Ninja's bundled copy, from static files), both for logged-in
superusers only, like the API itself.
"""

from django.contrib.auth.decorators import user_passes_test
from django.urls import reverse_lazy
from ninja import NinjaAPI

from netrecon.core.api import router as core_router
from netrecon.core.api_tokens import API_AUTH
from netrecon.inventory.api import router as inventory_router

api = NinjaAPI(
    title="netrecon API",
    version="1",
    description=(
        "Read-only. Authenticate with an API token as `Authorization: Bearer <token>`,"
        " or through Cloudflare Access with a service token that netrecon trusts."
    ),
    auth=API_AUTH,
    urls_namespace="api",
    docs_decorator=user_passes_test(
        lambda user: user.is_active and user.is_superuser, login_url=reverse_lazy("admin:login")
    ),
)
api.add_router("/", core_router)
api.add_router("/", inventory_router)
