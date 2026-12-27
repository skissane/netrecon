"""The top bar's Pages menu: netrecon's own pages, the ones that belong to no
model's list and need no parameter."""

from dataclasses import dataclass

from django import template
from django.http import HttpRequest
from django.urls import reverse

register = template.Library()


@dataclass(frozen=True)
class MenuItem:
    label: str
    url_name: str
    # The permissions the page needs, beyond being staff.
    perms: tuple[str, ...] = ()
    superuser: bool = False


MENU: tuple[tuple[str, tuple[MenuItem, ...]], ...] = (
    (
        "Network",
        (
            MenuItem("Now", "now"),
            MenuItem("Cast", "cast"),
            MenuItem("AI usage", "ai_usage"),
            MenuItem("Android", "adb"),
            MenuItem("Events", "events"),
            MenuItem("Merge suggestions", "admin:inventory_device_merge_suggestions", ("inventory.view_device",)),
        ),
    ),
    (
        "Data",
        (
            MenuItem("Export activities", "admin:inventory_activity_export", ("inventory.view_activity",)),
            MenuItem("Upload activities", "admin:inventory_activity_upload", ("inventory.change_activity",)),
            MenuItem(
                "Import school terms", "admin:core_schoolterm_import", ("core.add_schoolterm", "core.change_schoolterm")
            ),
        ),
    ),
    (
        "System",
        (
            MenuItem("Health", "health"),
            MenuItem("Upgrade", "upgrade"),
            MenuItem("Settings", "settings"),
            MenuItem("Cloudflare", "cloudflare"),
            MenuItem("API docs", "api:openapi-view", superuser=True),
        ),
    ),
)


def _allowed(request: HttpRequest, item: MenuItem) -> bool:
    if item.superuser and not request.user.is_superuser:
        return False
    return request.user.has_perms(item.perms)


@register.inclusion_tag("admin/core/pages_menu.html", takes_context=True)
def pages_menu(context: template.Context) -> dict[str, object]:
    request: HttpRequest = context["request"]
    groups = []
    for heading, items in MENU:
        links = [
            {"label": item.label, "url": url, "current": url == request.path}
            for item in items
            if _allowed(request, item)
            for url in [reverse(item.url_name)]
        ]
        if links:
            groups.append({"heading": heading, "links": links})
    return {"groups": groups}
