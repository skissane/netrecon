"""Pages for shared MACs (#315): mark one as shared, with a preview of how its
history splits between devices, and unmark it."""

import dataclasses
from datetime import datetime

from django.contrib import admin, messages
from django.core.exceptions import PermissionDenied
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.template.response import TemplateResponse
from django.urls import reverse
from django.views.decorators.http import require_POST

from netrecon.inventory.identity import describe, is_strong
from netrecon.inventory.models import Interface, SharedMac
from netrecon.inventory.shared import can_mark_shared, can_unmark, unmark_shared
from netrecon.inventory.shared_repair import mark_shared, plan_sharing
from netrecon.inventory.views import format_utc_iso

_PERMISSIONS = ("inventory.change_device", "inventory.add_device", "inventory.delete_device")


@dataclasses.dataclass(frozen=True)
class SessionRow:
    number: int
    start: datetime
    start_iso: str
    end: datetime
    end_iso: str
    addresses: tuple[str, ...]
    evidence: tuple[str, ...]
    choice: str


def _check(request: HttpRequest) -> None:
    if not request.user.has_perms(_PERMISSIONS):
        raise PermissionDenied


def mark_shared_page(request: HttpRequest, interface_id: int) -> HttpResponse:
    _check(request)
    interface = get_object_or_404(Interface.objects.select_related("device"), pk=interface_id)
    device_url = interface.device.get_absolute_url()
    if not can_mark_shared(interface):
        messages.warning(request, f"cannot mark {interface.mac} as shared")
        return HttpResponseRedirect(device_url)
    plan = plan_sharing(interface)
    if request.method == "POST":
        choices = [request.POST.get(f"session-{number}", "") for number in range(len(plan.sessions))]
        try:
            result = mark_shared(
                interface,
                choices,
                session_keys=request.POST.getlist("session-key"),
                actor=request.user.get_username(),
            )
        except ValueError as exc:
            messages.warning(request, str(exc))
            return HttpResponseRedirect(reverse("interface_share", args=[interface.pk]))
        messages.success(
            request,
            f"marked {interface.mac} as shared: {result.sessions} session{'s' if result.sessions != 1 else ''}, "
            f"{len(result.devices)} device{'s' if len(result.devices) != 1 else ''}",
        )
        return HttpResponseRedirect(result.shared.home_device.get_absolute_url())

    rows = [
        SessionRow(
            number=number,
            start=session.start,
            start_iso=format_utc_iso(session.start),
            end=session.end,
            end_iso=format_utc_iso(session.end),
            addresses=session.addresses,
            evidence=tuple(describe(t) for t in sorted(session.evidence, key=lambda t: (not is_strong(t), t))),
            choice=choice,
        )
        for number, (session, choice) in enumerate(zip(plan.sessions, plan.defaults, strict=True))
    ]
    context = {
        **admin.site.each_context(request),
        "title": f"Mark {interface.mac} as shared",
        "interface": interface,
        "device": interface.device,
        "reuse_device_as_home": plan.reuse_device_as_home,
        "rows": rows,
        "choices": plan.choices,
        "session_keys": plan.session_keys(),
    }
    return TemplateResponse(request, "admin/inventory/interface/share.html", context)


@require_POST
def unmark_shared_view(request: HttpRequest, shared_id: int) -> HttpResponse:
    _check(request)
    shared = get_object_or_404(SharedMac, pk=shared_id)
    if not can_unmark(shared):
        messages.warning(request, f"cannot unmark {shared.mac}: on more than one device besides its home device")
        return HttpResponseRedirect(shared.home_device.get_absolute_url())
    keep = unmark_shared(shared, actor=request.user.get_username())
    messages.success(request, f"unmarked {keep.mac} as shared")
    return HttpResponseRedirect(keep.device.get_absolute_url())
