"""The admin for the inventory: the working UI (PLAN.md section 7).

Owners, devices and ActivityWatch targets are the things edited here. Interfaces, sightings, facts, scan runs,
events and the heartbeat are what the collector found, so they're read-only.
"""

import secrets
from collections.abc import Iterable, Sequence
from datetime import date, datetime
from typing import Any, cast, override

from django import forms
from django.conf import settings
from django.contrib import admin, messages
from django.contrib.admin.helpers import ACTION_CHECKBOX_NAME
from django.core.exceptions import PermissionDenied
from django.core.files.uploadedfile import UploadedFile
from django.db import transaction
from django.db.models import Case, Count, DurationField, ExpressionWrapper, F, Model, Prefetch, QuerySet, Value, When
from django.db.models.functions import Concat
from django.forms.renderers import BaseRenderer
from django.forms.widgets import TextInput
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBase,
    HttpResponseNotAllowed,
    HttpResponseRedirect,
    StreamingHttpResponse,
)
from django.shortcuts import get_object_or_404
from django.template.response import TemplateResponse
from django.urls import URLPattern, path, reverse
from django.utils import timezone
from django.utils.html import format_html, format_html_join
from django.utils.safestring import SafeString, mark_safe

from netrecon.core.upgrade import phase_summary as upgrade_phase_summary
from netrecon.inventory.activity_export import (
    ActivityExportFilter,
    AttributionFilter,
    default_date_range,
    export_filename,
    iter_activity_jsonl,
)
from netrecon.inventory.activity_import import (
    MAX_UPLOAD_BYTES,
    AttributionImportError,
    ImportPlan,
    apply_attribution_import,
    deserialize_parsed_rows,
    format_result_message,
    parse_attribution_jsonl,
    plan_attribution_import,
    serialize_parsed_rows,
)
from netrecon.inventory.activity_rules import apply_owner_rules, format_rule_result_message
from netrecon.inventory.addresses import address_sort_key
from netrecon.inventory.merge import (
    MergeSuggestion,
    can_split,
    merge_devices,
    order_devices_for_merge,
    split_interface,
    suggest_merges,
)
from netrecon.inventory.models import (
    SUGGESTED_CATEGORIES,
    Activity,
    ActivityWatchTarget,
    AdbTarget,
    AddressSighting,
    AiUsageLimit,
    AiUsageLimitPreference,
    AiUsageSample,
    AiUsageTarget,
    CastStatus,
    CollectorHeartbeat,
    Device,
    Event,
    Fact,
    Interface,
    MergeDismissal,
    Owner,
    ScanRequest,
    ScanRun,
    SnmpCredentials,
    SourceSchedule,
    UpdateCheckState,
    UpgradeRun,
    heartbeat_is_fresh,
    online_devices_q,
)
from netrecon.inventory.shared import can_mark_shared, is_home_appearance
from netrecon.inventory.shared_hints import shared_mac_hints

# How many address sightings and facts the device page shows.
DEVICE_PAGE_ROWS = 50


class DatalistTextInput(TextInput):
    """A text input that suggests ``options`` (with an HTML datalist), but
    accepts anything."""

    def __init__(self, options: Iterable[str], attrs: dict[str, Any] | None = None) -> None:
        super().__init__(attrs)
        self.options = list(options)

    @staticmethod
    def _datalist_id(name: str) -> str:
        return f"{name}_suggestions"

    @override
    def get_context(self, name: str, value: Any, attrs: dict[str, Any] | None) -> dict[str, Any]:
        context = super().get_context(name, value, attrs)
        context["widget"]["attrs"]["list"] = self._datalist_id(name)
        return context

    @override
    def render(
        self, name: str, value: Any, attrs: dict[str, Any] | None = None, renderer: BaseRenderer | None = None
    ) -> SafeString:
        options = format_html_join("", '<option value="{}">', ((option,) for option in self.options))
        return format_html(
            '{}<datalist id="{}">{}</datalist>',
            super().render(name, value, attrs, renderer),
            self._datalist_id(name),
            options,
        )


def _values_in_use(field: str) -> list[str]:
    values = Device.objects.exclude(**{field: ""}).order_by(field).values_list(field, flat=True).distinct()
    return list(values)


def _category_suggestions() -> list[str]:
    in_use = _values_in_use("category")
    lowered = {value.lower() for value in in_use}
    return sorted([*in_use, *(c for c in SUGGESTED_CATEGORIES if c.lower() not in lowered)], key=str.lower)


def _format_time(value: datetime) -> str:
    return f"{timezone.localtime(value):%Y-%m-%d %H:%M:%S}"


def _table(headings: Sequence[str], rows: Iterable[Sequence[str]]) -> SafeString:
    body = format_html_join(
        "", "<tr>{}</tr>", ((format_html_join("", "<td>{}</td>", ((cell,) for cell in row)),) for row in rows)
    )
    if not body:
        return format_html("{}", "None yet.")
    head = format_html_join("", "<th>{}</th>", ((heading,) for heading in headings))
    return format_html("<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>", head, body)


class OnlineFilter(admin.SimpleListFilter):
    title = "online now"
    parameter_name = "online"

    @override
    def lookups(self, request: HttpRequest, model_admin: admin.ModelAdmin[Any]) -> list[tuple[str, str]]:
        return [("yes", "Yes"), ("no", "No")]

    @override
    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        if self.value() == "yes":
            return queryset.filter(online_devices_q())
        if self.value() == "no":
            return queryset.exclude(online_devices_q())
        return queryset


def _parse_device_ids(raw: str) -> list[int]:
    ids: list[int] = []
    seen: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            pk = int(token)
        except ValueError:
            continue
        if pk > 0 and pk not in seen:
            seen.add(pk)
            ids.append(pk)
    return ids


def _device_row(device: Device) -> dict[str, Any]:
    interfaces = list(device.interfaces.all())
    macs = sorted(interface.mac for interface in interfaces)
    vendors = sorted({interface.vendor for interface in interfaces if interface.vendor})
    return {
        "device": device,
        "macs": macs,
        "vendors": vendors,
        "last_seen": _format_time(device.last_seen),
    }


class MergeDevicesForm(forms.Form):
    device_ids = forms.CharField(widget=forms.HiddenInput)

    def __init__(self, *args: Any, devices: Sequence[Device], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fields["target"] = forms.TypedChoiceField(
            choices=[(device.pk, str(device)) for device in devices],
            coerce=int,
            widget=forms.RadioSelect,
            label="Keep device",
        )


class InterfaceInline(admin.TabularInline[Interface, Device]):
    model = Interface
    extra = 0
    can_delete = False
    show_change_link = True
    fields = ("mac", "vendor", "locally_administered", "is_self", "first_seen", "last_seen", "split_action")
    readonly_fields = fields

    @override
    def get_queryset(self, request: HttpRequest) -> QuerySet[Interface]:
        return super().get_queryset(request).annotate(device_interface_count=Count("device__interfaces"))

    @override
    def has_add_permission(self, request: HttpRequest, obj: Device | None = None) -> bool:
        return False

    @admin.display(description="split")
    def split_action(self, interface: Interface) -> str:
        count: int | None = getattr(interface, "device_interface_count", None)
        if count is None:
            count = interface.device.interfaces.count()
        if count <= 1 or not can_split(interface):
            return ""
        return format_html('<a href="{}">Split</a>', reverse("admin:inventory_device_split", args=[interface.pk]))


class OwnerAdminForm(forms.ModelForm[Owner]):
    class Meta:
        model = Owner
        fields = ("name", "kind", "school", "usual_people", "notes")

    def clean_name(self) -> str:
        name: str = self.cleaned_data["name"].strip()
        if not name:
            raise forms.ValidationError("Name cannot be blank.")
        return name

    @override
    def clean(self) -> dict[str, Any]:
        cleaned = super().clean() or {}
        kind = cleaned.get("kind")
        usual_people = cleaned.get("usual_people")
        if kind != Owner.Kind.ROOM and usual_people:
            self.add_error("usual_people", "Usual people can only be set on room owners.")
        if kind != Owner.Kind.PERSON and self.instance.pk and self.instance.usual_rooms.exists():
            self.add_error("kind", "Remove this person from rooms' usual people before changing kind.")
        if kind == Owner.Kind.ROOM and self.instance.pk and self.instance.attributed_activities.exists():
            self.add_error("kind", "Clear activities attributed to this owner before changing kind to room.")
        if kind != Owner.Kind.PERSON and self.instance.pk and self.instance.activitywatch_targets.exists():
            self.add_error("kind", "Clear this person from ActivityWatch targets before changing kind.")
        return cleaned


@admin.register(Owner)
class OwnerAdmin(admin.ModelAdmin[Owner]):
    form = OwnerAdminForm
    list_display = ("name", "kind", "school", "device_count", "usual_people_display")
    list_filter = ("kind", "school")
    list_select_related = ("school__jurisdiction",)
    search_fields = ("name", "notes")
    fields = ("name", "kind", "school", "usual_people", "notes")
    filter_horizontal = ("usual_people",)

    class Media:
        css = {"all": ("inventory/owner.css",)}

    @override
    def get_queryset(self, request: HttpRequest) -> QuerySet[Owner]:
        return (
            super()
            .get_queryset(request)
            .annotate(_device_count=Count("devices", distinct=True))
            .prefetch_related("usual_people")
        )

    @admin.display(description="devices", ordering="_device_count")
    def device_count(self, owner: Owner) -> int:
        count: int | None = getattr(owner, "_device_count", None)
        return owner.devices.count() if count is None else count

    @admin.display(description="usual people")
    def usual_people_display(self, owner: Owner) -> str:
        names = [person.name for person in owner.usual_people.all()]
        return ", ".join(names) if names else "—"


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin[Device]):
    actions = ("merge_devices_action",)
    list_display = (
        "name",
        "friendly_name",
        "owner",
        "category",
        "vendors",
        "addresses",
        "last_seen",
        "online",
    )
    # The name links to the detail page, which links to the change form.
    list_display_links = None
    list_editable = ("friendly_name", "owner", "category")
    list_filter = (
        OnlineFilter,
        "owner",
        "category",
        "interfaces__vendor",
        ("interfaces__locally_administered", admin.BooleanFieldListFilter),
        "ignored",
    )
    search_fields = (
        "friendly_name",
        "owner__name",
        "category",
        "notes",
        "interfaces__mac",
        "interfaces__vendor",
        "interfaces__address_sightings__address",
        "interfaces__facts__value",
    )
    fields = (
        "friendly_name",
        "owner",
        "category",
        "notes",
        "ignored",
        "first_seen",
        "last_seen",
        "recent_addresses",
        "recent_facts",
    )
    readonly_fields = ("first_seen", "last_seen", "recent_addresses", "recent_facts")
    inlines = (InterfaceInline,)

    @override
    def get_queryset(self, request: HttpRequest) -> QuerySet[Device]:
        # For the list's columns: each device's interfaces, with the addresses
        # seen during each interface's latest online period.
        latest_sightings = AddressSighting.objects.filter(
            last_seen__gte=F("interface__last_seen") - settings.NETRECON_ONLINE_WINDOW
        ).order_by()
        interfaces = Interface.objects.prefetch_related(
            Prefetch("address_sightings", queryset=latest_sightings, to_attr="latest_sightings")
        )
        queryset = (
            super()
            .get_queryset(request)
            .select_related("owner")
            .prefetch_related(Prefetch("interfaces", queryset=interfaces))
        )
        if settings.NETRECON_HOST_MACS:
            queryset = queryset.annotate(_heartbeat_fresh=Value(heartbeat_is_fresh()))
        return queryset

    @override
    def get_changelist_form(self, request: HttpRequest, **kwargs: Any) -> type[forms.ModelForm[Device]]:
        base = super().get_changelist_form(request, **kwargs)
        owner_choices: list[Any] | None = None

        class ChangelistForm(base):  # type: ignore[valid-type,misc]
            """Shares one owner query between the rows' selects."""

            def __init__(self, *args: Any, **form_kwargs: Any) -> None:
                nonlocal owner_choices
                super().__init__(*args, **form_kwargs)
                field = self.fields["owner"]
                if owner_choices is None:
                    owner_choices = list(field.widget.choices)
                field.widget.choices = owner_choices

        return ChangelistForm

    @override
    def get_form(
        self, request: HttpRequest, obj: Device | None = None, change: bool = False, **kwargs: Any
    ) -> type[forms.ModelForm[Device]]:
        kwargs["widgets"] = {
            "category": DatalistTextInput(_category_suggestions()),
        }
        return super().get_form(request, obj, change, **kwargs)

    @override
    def save_model(self, request: HttpRequest, obj: Device, form: Any, change: bool) -> None:
        super().save_model(request, obj, form, change)
        if "owner" in form.changed_data:
            apply_owner_rules(device_ids=[obj.pk])

    @admin.display(description="device", ordering="friendly_name")
    def name(self, device: Device) -> SafeString:
        if device.is_host():
            label = f"{device.friendly_name} (this machine)" if device.friendly_name else "This machine"
        elif device.friendly_name:
            label = device.friendly_name
        else:
            macs = [interface.mac for interface in device.interfaces.all()]
            label = f"(unnamed) {', '.join(macs)}" if macs else str(device)
        return format_html('<a href="{}">{}</a>', device.get_absolute_url(), label)

    @admin.display(description="vendor")
    def vendors(self, device: Device) -> str:
        return ", ".join(sorted({interface.vendor for interface in device.interfaces.all() if interface.vendor}))

    @admin.display(description="last addresses")
    def addresses(self, device: Device) -> SafeString:
        found = {
            sighting.address
            for interface in device.interfaces.all()
            for sighting in getattr(interface, "latest_sightings", ())
        }
        if not found and device.is_host() and settings.NETRECON_HOST_IPS:
            found = {str(ip) for ip in settings.NETRECON_HOST_IPS}
        return format_html_join(
            mark_safe("<br>"), "{}", ((address,) for address in sorted(found, key=address_sort_key))
        )

    @admin.display(description="online", boolean=True)
    def online(self, device: Device) -> bool:
        heartbeat_fresh: bool | None = getattr(device, "_heartbeat_fresh", None)
        return device.is_online(heartbeat_fresh=heartbeat_fresh)

    @admin.display(description="recent addresses")
    def recent_addresses(self, device: Device) -> SafeString:
        sightings = (
            AddressSighting.objects.filter(interface__device=device)
            .select_related("interface")
            .order_by("-last_seen", "pk")[:DEVICE_PAGE_ROWS]
        )
        rows = (
            (
                s.address,
                s.get_scope_display(),
                s.interface.mac,
                ", ".join(s.sources),
                _format_time(s.first_seen),
                _format_time(s.last_seen),
            )
            for s in sightings
        )
        return _table(("Address", "Scope", "MAC", "Sources", "First seen", "Last seen"), rows)

    @override
    def get_urls(self) -> list[URLPattern]:
        custom = [
            path("merge/", self.admin_site.admin_view(self.merge_view), name="inventory_device_merge"),
            path(
                "split/<int:interface_id>/",
                self.admin_site.admin_view(self.split_view),
                name="inventory_device_split",
            ),
            path(
                "merge-suggestions/",
                self.admin_site.admin_view(self.merge_suggestions_view),
                name="inventory_device_merge_suggestions",
            ),
        ]
        return custom + super().get_urls()

    @override
    def changelist_view(self, request: HttpRequest, extra_context: dict[str, Any] | None = None) -> HttpResponse:
        context = dict(extra_context or {})
        if self.has_change_permission(request) and self.has_delete_permission(request):
            # Dismissed suggestions keep the link so they can be restored.
            suggestions = suggest_merges(include_dismissed=True)
            hints = shared_mac_hints()
            context["show_merge_suggestions"] = bool(suggestions or hints)
            context["merge_suggestion_count"] = sum(not s.dismissed_at for s in suggestions) + len(hints)
        return super().changelist_view(request, extra_context=context)

    @admin.action(description="Merge selected devices into one")
    def merge_devices_action(self, request: HttpRequest, queryset: QuerySet[Device]) -> HttpResponse | None:
        if not (self.has_change_permission(request) and self.has_delete_permission(request)):
            raise PermissionDenied
        ids = list(queryset.order_by("pk").values_list("pk", flat=True))
        if len(ids) < 2:
            self.message_user(request, "Select at least two devices to merge.", level=messages.WARNING)
            return None
        url = f"{reverse('admin:inventory_device_merge')}?ids={','.join(str(pk) for pk in ids)}"
        return HttpResponseRedirect(url)

    def merge_view(self, request: HttpRequest) -> HttpResponse:
        if not (self.has_change_permission(request) and self.has_delete_permission(request)):
            raise PermissionDenied
        raw_ids = request.POST.get("device_ids", "") if request.method == "POST" else request.GET.get("ids", "")
        ids = _parse_device_ids(raw_ids)
        devices = order_devices_for_merge(
            list(Device.objects.filter(pk__in=ids).select_related("owner").prefetch_related("interfaces"))
        )
        if len(devices) < 2:
            self.message_user(request, "Select at least two existing devices to merge.", level=messages.WARNING)
            return HttpResponseRedirect(reverse("admin:inventory_device_changelist"))

        if request.method == "POST":
            form = MergeDevicesForm(request.POST, devices=devices)
            if form.is_valid():
                target_id: int = form.cleaned_data["target"]
                target = next(device for device in devices if device.pk == target_id)
                sources = [device for device in devices if device.pk != target_id]
                source_qs = Device.objects.filter(pk__in=[device.pk for device in sources])
                try:
                    with transaction.atomic():
                        self.log_deletions(request, source_qs)
                        result = merge_devices(target, sources, actor=request.user.get_username())
                        merged_list = ", ".join(str(pk) for pk in result.merged_device_ids)
                        self.log_change(request, result.target, f"Merged devices {merged_list}.")
                except (Device.DoesNotExist, ValueError) as exc:
                    self.message_user(request, str(exc), level=messages.WARNING)
                    return HttpResponseRedirect(reverse("admin:inventory_device_changelist"))
                self.message_user(
                    request,
                    f"Merged {len(result.merged_device_ids)} device(s) into {result.target}.",
                    level=messages.SUCCESS,
                )
                return HttpResponseRedirect(result.target.get_absolute_url())
            raw_target = request.POST.get("target", "")
            selected_target_id = int(raw_target) if raw_target.isdigit() else devices[0].pk
        else:
            form = MergeDevicesForm(
                devices=devices,
                initial={
                    "device_ids": ",".join(str(device.pk) for device in devices),
                    "target": devices[0].pk,
                },
            )
            selected_target_id = devices[0].pk

        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Merge devices",
            "form": form,
            "device_rows": [_device_row(device) for device in devices],
            "selected_target_id": selected_target_id,
        }
        return TemplateResponse(request, "admin/inventory/device/merge.html", context)

    def split_view(self, request: HttpRequest, interface_id: int) -> HttpResponse:
        if not (self.has_change_permission(request) and self.has_add_permission(request)):
            raise PermissionDenied
        interface = get_object_or_404(Interface.objects.select_related("device"), pk=interface_id)
        source_device = interface.device
        interface_count = source_device.interfaces.count()
        if interface_count <= 1:
            self.message_user(
                request,
                f"Cannot split {interface.mac}: it is the only interface on {source_device}.",
                level=messages.WARNING,
            )
            return HttpResponseRedirect(source_device.get_absolute_url())

        if request.method == "POST":
            try:
                result = split_interface(interface, actor=request.user.get_username())
            except (Interface.DoesNotExist, ValueError) as exc:
                self.message_user(request, str(exc), level=messages.WARNING)
                return HttpResponseRedirect(source_device.get_absolute_url())
            self.log_change(
                request,
                result.source_device,
                f"Split interface {result.interface.mac} into Device {result.new_device.pk}.",
            )
            self.log_addition(
                request,
                result.new_device,
                f"Split interface {result.interface.mac} from Device {result.source_device.pk}.",
            )
            self.message_user(
                request,
                f"Split {result.interface.mac} into {result.new_device}.",
                level=messages.SUCCESS,
            )
            return HttpResponseRedirect(result.new_device.get_absolute_url())

        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Split interface",
            "interface": interface,
            "source_device": source_device,
            "interface_first_seen": _format_time(interface.first_seen),
            "interface_last_seen": _format_time(interface.last_seen),
            "remaining_count": interface_count - 1,
        }
        return TemplateResponse(request, "admin/inventory/device/split.html", context)

    def merge_suggestions_view(self, request: HttpRequest) -> HttpResponse:
        if not self.has_view_permission(request):
            raise PermissionDenied
        suggestions = suggest_merges(include_dismissed=True)
        can_merge = self.has_change_permission(request) and self.has_delete_permission(request)
        if request.method == "POST":
            if not can_merge:
                raise PermissionDenied
            self._dismiss_or_restore(request, suggestions)
            return HttpResponseRedirect(reverse("admin:inventory_device_merge_suggestions"))
        suggestion_rows = [
            {
                "hostname": suggestion.hostname,
                "digest": suggestion.digest,
                "dismissed_at": suggestion.dismissed_at and _format_time(suggestion.dismissed_at),
                "device_rows": [
                    {**_device_row(device), "evidence": suggestion.evidence[device.pk]} for device in suggestion.devices
                ],
                "suggested_target": suggestion.suggested_target,
                "merge_url": (
                    f"{reverse('admin:inventory_device_merge')}?ids="
                    f"{','.join(str(device.pk) for device in suggestion.devices)}"
                ),
            }
            for suggestion in suggestions
        ]
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Merge suggestions",
            "suggestions": [row for row in suggestion_rows if not row["dismissed_at"]],
            "dismissed": [row for row in suggestion_rows if row["dismissed_at"]],
            "shared_hints": shared_mac_hints(),
            "can_merge": can_merge,
        }
        return TemplateResponse(request, "admin/inventory/device/merge_suggestions.html", context)

    def _dismiss_or_restore(self, request: HttpRequest, suggestions: list[MergeSuggestion]) -> None:
        """Dismiss or restore a current suggestion; a stale or unknown digest does nothing."""
        dismiss = request.POST.get("dismiss")
        restore = request.POST.get("restore")
        for suggestion in suggestions:
            if dismiss and suggestion.digest == dismiss:
                MergeDismissal.objects.get_or_create(digest=dismiss)
                self.message_user(request, f"Dismissed {suggestion.hostname}.")
            elif restore and suggestion.digest == restore:
                MergeDismissal.objects.filter(digest=restore).delete()
                self.message_user(request, f"Restored {suggestion.hostname}.")

    @admin.display(description="recent facts")
    def recent_facts(self, device: Device) -> SafeString:
        facts = (
            Fact.objects.filter(interface__device=device)
            .select_related("interface")
            .order_by("-last_seen", "pk")[:DEVICE_PAGE_ROWS]
        )
        rows = (
            (f.source, f.key, f.value, f.interface.mac, _format_time(f.first_seen), _format_time(f.last_seen))
            for f in facts
        )
        return _table(("Source", "Key", "Value", "MAC", "First seen", "Last seen"), rows)


# An entry of a ModelAdmin's fields, as django-stubs types it.
type _FieldGroup = str | list[str] | tuple[str, ...] | tuple[()]


def _new_tab_link(url: str, text: str) -> SafeString:
    return format_html('<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>', url, text)


class ReadOnlyAdmin[M: Model](admin.ModelAdmin[M]):
    """What the collector found or did: for looking at, not editing."""

    @override
    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    @override
    def has_change_permission(self, request: HttpRequest, obj: M | None = None) -> bool:
        return False

    @override
    def has_delete_permission(self, request: HttpRequest, obj: M | None = None) -> bool:
        return False


class AddressSightingInline(admin.TabularInline[AddressSighting, Interface]):
    model = AddressSighting
    fields = ("address", "family", "scope", "first_seen", "last_seen", "sources")
    readonly_fields = fields
    extra = 0
    can_delete = False
    ordering = ("-last_seen",)


class FactInline(admin.TabularInline[Fact, Interface]):
    model = Fact
    fields = ("source", "key", "value", "first_seen", "last_seen")
    readonly_fields = fields
    extra = 0
    can_delete = False


@admin.register(Interface)
class InterfaceAdmin(ReadOnlyAdmin[Interface]):
    list_display = ("mac", "device", "vendor", "locally_administered", "is_self", "first_seen", "last_seen")
    list_filter = ("locally_administered", "is_self", "vendor")
    list_select_related = ("device",)
    search_fields = ("mac", "vendor", "device__friendly_name", "address_sightings__address")
    readonly_fields = ("split_action", "share_action")
    inlines = (AddressSightingInline, FactInline)

    @admin.display(description="shared")
    def share_action(self, interface: Interface) -> str:
        if interface.shared_mac_id is not None:
            role = "home device" if is_home_appearance(interface) else "shared"
            return f"yes ({role})"
        if not can_mark_shared(interface):
            return "—"
        return format_html('<a href="{}">Mark as shared</a>', reverse("interface_share", args=[interface.pk]))

    @admin.display(description="split")
    def split_action(self, interface: Interface) -> str:
        if interface.device.interfaces.count() <= 1 or not can_split(interface):
            return "—"
        return format_html(
            '<a href="{}">Split into new device</a>',
            reverse("admin:inventory_device_split", args=[interface.pk]),
        )


@admin.register(AddressSighting)
class AddressSightingAdmin(ReadOnlyAdmin[AddressSighting]):
    list_display = ("address", "interface", "family", "scope", "first_seen", "last_seen", "sources")
    list_filter = ("family", "scope")
    list_select_related = ("interface",)
    search_fields = ("address", "interface__mac")
    date_hierarchy = "last_seen"


@admin.register(Fact)
class FactAdmin(ReadOnlyAdmin[Fact]):
    list_display = ("interface", "source", "key", "value", "first_seen", "last_seen")
    list_filter = ("source", "key")
    list_select_related = ("interface",)
    search_fields = ("value", "interface__mac")


@admin.register(ScanRun)
class ScanRunAdmin(ReadOnlyAdmin[ScanRun]):
    list_display = (
        "source",
        "started",
        "finished",
        "duration_display",
        "status",
        "observation_count",
        "new_interface_count",
    )
    list_filter = ("source", "status")
    date_hierarchy = "started"
    exclude = ("raw_output", "interfaces")
    readonly_fields = ("duration_display", "raw_output_display")

    @override
    def get_queryset(self, request: HttpRequest) -> QuerySet[ScanRun]:
        now = timezone.now()
        duration_expr = Case(
            When(
                finished__isnull=False,
                then=ExpressionWrapper(F("finished") - F("started"), output_field=DurationField()),
            ),
            When(
                status=ScanRun.Status.RUNNING,
                then=ExpressionWrapper(Value(now) - F("started"), output_field=DurationField()),
            ),
            default=Value(None),
            output_field=DurationField(),
        )
        return super().get_queryset(request).annotate(_duration=duration_expr)

    @admin.display(description="duration", ordering="_duration")
    def duration_display(self, run: ScanRun) -> str:
        return run.duration_label()

    @admin.display(description="raw output")
    def raw_output_display(self, run: ScanRun) -> SafeString:
        text = run.get_raw_output()
        return format_html("<pre>{}</pre>", text) if text else format_html("{}", "Not kept.")


@admin.register(SourceSchedule)
class SourceScheduleAdmin(ReadOnlyAdmin[SourceSchedule]):
    list_display = (
        "source",
        "interval",
        "continuous",
        "running",
        "next_due",
        "consecutive_failures",
        "backoff_seconds",
        "last_run",
        "updated_at",
    )
    list_filter = ("continuous", "running")
    list_select_related = ("last_run",)


@admin.register(ScanRequest)
class ScanRequestAdmin(ReadOnlyAdmin[ScanRequest]):
    list_display = (
        "source",
        "target",
        "profile",
        "device",
        "status",
        "requested_by",
        "created",
        "started",
        "finished",
        "outcome",
        "scan_run",
    )
    list_filter = ("source", "status", "profile", "outcome")
    list_select_related = ("device", "interface", "scan_run")
    date_hierarchy = "created"


@admin.register(Event)
class EventAdmin(ReadOnlyAdmin[Event]):
    list_display = ("created", "kind", "interface", "device", "detail", "acknowledged")
    list_filter = ("kind", "acknowledged")
    list_select_related = ("interface", "device")


@admin.register(CollectorHeartbeat)
class CollectorHeartbeatAdmin(ReadOnlyAdmin[CollectorHeartbeat]):
    list_display = ("last_alive", "started")


@admin.register(UpdateCheckState)
class UpdateCheckStateAdmin(ReadOnlyAdmin[UpdateCheckState]):
    list_display = (
        "status",
        "running_sha",
        "target_sha",
        "ahead_by",
        "image_available",
        "checked_at",
        "attempted_at",
        "last_error",
    )


@admin.register(UpgradeRun)
class UpgradeRunAdmin(ReadOnlyAdmin[UpgradeRun]):
    list_display = (
        "started_at",
        "finished_at",
        "duration_seconds",
        "status",
        "from_sha",
        "to_sha",
        "exit_code",
        "phase_times",
    )
    list_filter = ("status",)
    date_hierarchy = "started_at"

    @admin.display(description="phases")
    def phase_times(self, obj: UpgradeRun) -> str:
        return upgrade_phase_summary(obj.phases)


@admin.register(CastStatus)
class CastStatusAdmin(ReadOnlyAdmin[CastStatus]):
    list_display = ("interface", "reachable", "app_name", "player_state", "title", "polled_at")
    list_filter = ("reachable", "player_state")
    list_select_related = ("interface", "interface__device")
    search_fields = ("interface__mac", "interface__device__friendly_name", "app_name", "title", "content_id")


class ActivityStateFilter(admin.SimpleListFilter):
    title = "state"
    parameter_name = "state"
    _CAST = (CastStatus.PlayerState.PLAYING, CastStatus.PlayerState.PAUSED, CastStatus.PlayerState.BUFFERING)
    _AFK = ("not-afk", "afk")

    @override
    def lookups(self, request: HttpRequest, model_admin: admin.ModelAdmin[Any]) -> list[tuple[str, str]]:
        return [(state.value, str(state.label)) for state in self._CAST] + [(status, status) for status in self._AFK]

    @override
    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        value = self.value()
        if value in CastStatus.PlayerState.values:
            return queryset.filter(source=Activity.Source.CAST, data__player_state=value)
        if value in self._AFK:
            return queryset.filter(source=Activity.Source.AW, data__status=value)
        return queryset


class ActivityAttributionFilter(admin.SimpleListFilter):
    title = "attribution"
    parameter_name = "attribution"

    @override
    def lookups(self, request: HttpRequest, model_admin: admin.ModelAdmin[Any]) -> list[tuple[str, str]]:
        return [
            ("attributed", "Attributed"),
            ("unattributed", "Unattributed"),
            (Activity.Attribution.OWNER, "Owner"),
            (Activity.Attribution.UNKNOWN, "Unknown"),
        ]

    @override
    def queryset(self, request: HttpRequest, queryset: QuerySet[Any]) -> QuerySet[Any]:
        value = self.value()
        if value == "attributed":
            return queryset.filter(attribution__isnull=False)
        if value == "unattributed":
            return queryset.filter(attribution__isnull=True)
        if value in Activity.Attribution.values:
            return queryset.filter(attribution=value)
        return queryset


class AttributeActivitiesForm(forms.Form):
    target = forms.ChoiceField(label="Attribute to")
    reason = forms.CharField(required=False, max_length=500, help_text="Blank clears the note.")

    def __init__(self, *args: Any, owners: Sequence[Owner], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.owners = {str(owner.pk): owner for owner in owners}
        target_field = self.fields["target"]
        assert isinstance(target_field, forms.ChoiceField)
        target_field.choices = [
            *((pk, f"{owner.name} ({owner.get_kind_display()})") for pk, owner in self.owners.items()),
            ("unknown", "Unknown"),
            ("clear", "Clear attribution"),
        ]

    def clean_target(self) -> Owner | str:
        """The chosen owner, or "unknown" or "clear"."""
        value: str = self.cleaned_data["target"]
        return self.owners.get(value, value)


class ActivityExportForm(forms.Form):
    attribution = forms.ChoiceField(
        choices=[
            ("unattributed", "Unattributed"),
            ("attributed", "Attributed"),
            ("both", "Both"),
        ],
        initial="unattributed",
    )
    start_date = forms.DateField(
        required=False,
        widget=forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"}),
        label="From date",
    )
    end_date = forms.DateField(
        required=False,
        widget=forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"}),
        label="To date",
    )
    source = forms.ChoiceField(
        required=False,
        choices=[("", "All sources"), *Activity.Source.choices],
    )

    @override
    def clean(self) -> dict[str, Any]:
        cleaned = super().clean() or {}
        start_date: date | None = cleaned.get("start_date")
        end_date: date | None = cleaned.get("end_date")
        if start_date is not None and end_date is not None and start_date > end_date:
            raise forms.ValidationError("from date after to date")
        return cleaned

    def to_filter(self) -> ActivityExportFilter:
        attribution: AttributionFilter = self.cleaned_data["attribution"]
        return ActivityExportFilter(
            attribution=attribution,
            start_date=self.cleaned_data["start_date"],
            end_date=self.cleaned_data["end_date"],
            source=self.cleaned_data["source"],
        )


class ActivityUploadForm(forms.Form):
    file = forms.FileField(label="JSONL file")

    def clean_file(self) -> str:
        uploaded: UploadedFile[Any] = self.cleaned_data["file"]
        limit_mb = MAX_UPLOAD_BYTES // (1024 * 1024)
        if uploaded.size is not None and uploaded.size > MAX_UPLOAD_BYTES:
            raise forms.ValidationError(f"file too large (max {limit_mb} MiB)")
        raw = bytes(uploaded.read())
        if len(raw) > MAX_UPLOAD_BYTES:
            raise forms.ValidationError(f"file too large (max {limit_mb} MiB)")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise forms.ValidationError("file not valid UTF-8") from exc


# Maximum number of selected activities shown in the attribution preview table.
_ATTRIBUTE_PREVIEW_LIMIT = 50


@admin.register(Activity)
class ActivityAdmin(ReadOnlyAdmin[Activity]):
    _UPLOAD_SESSION_KEY = "inventory_activity_upload"
    actions = ("attribute_activities_action",)
    list_display = (
        "start",
        "device_link",
        "source",
        "subject",
        "state_display",
        "detail_display",
        "attribution_display",
        "end",
        "duration_display",
    )
    list_display_links = ("start",)
    list_filter = ("source", ActivityStateFilter, ActivityAttributionFilter, "attributed_to", "attributed_by")
    list_select_related = ("device", "attributed_to")
    # data__title and data__app are what the detail column shows.
    search_fields = ("device__friendly_name", "subject", "attributed_to__name", "data__title", "data__app")
    date_hierarchy = "start"
    ordering = ("-start", "-pk")

    def has_attribute_permission(self, request: HttpRequest) -> bool:
        return request.user.has_perm("inventory.change_activity")

    @override
    def get_urls(self) -> list[URLPattern]:
        custom = [
            path("export/", self.admin_site.admin_view(self.export_view), name="inventory_activity_export"),
            path("upload/", self.admin_site.admin_view(self.upload_view), name="inventory_activity_upload"),
            path(
                "apply-rules/",
                self.admin_site.admin_view(self.apply_rules_view),
                name="inventory_activity_apply_rules",
            ),
        ]
        return custom + super().get_urls()

    def apply_rules_view(self, request: HttpRequest) -> HttpResponse:
        if not self.has_attribute_permission(request):
            raise PermissionDenied
        if request.method != "POST":
            return HttpResponseNotAllowed(["POST"])
        result = apply_owner_rules()
        self.message_user(request, format_rule_result_message(result), level=messages.SUCCESS)
        return HttpResponseRedirect(reverse("admin:inventory_activity_changelist"))

    @override
    def changelist_view(self, request: HttpRequest, extra_context: dict[str, Any] | None = None) -> HttpResponse:
        context = dict(extra_context or {})
        context["can_upload_attribution"] = self.has_attribute_permission(request)
        return super().changelist_view(request, extra_context=context)

    def _render_upload(
        self,
        request: HttpRequest,
        *,
        form: ActivityUploadForm,
        plan: ImportPlan | None = None,
        token: str = "",
    ) -> TemplateResponse:
        preview_updates = plan.updates[:_ATTRIBUTE_PREVIEW_LIMIT] if plan is not None else []
        remaining_updates = max(0, plan.updated_count - len(preview_updates)) if plan is not None else 0
        preview_errors = plan.errors[:_ATTRIBUTE_PREVIEW_LIMIT] if plan is not None else []
        remaining_errors = max(0, plan.error_count - len(preview_errors)) if plan is not None else 0
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Upload attribution (JSONL)",
            "form": form,
            "plan": plan,
            "token": token,
            "preview_updates": preview_updates,
            "remaining_updates": remaining_updates,
            "preview_errors": preview_errors,
            "remaining_errors": remaining_errors,
        }
        return TemplateResponse(request, "admin/inventory/activity/upload.html", context)

    def upload_view(self, request: HttpRequest) -> HttpResponse:
        if not self.has_attribute_permission(request):
            raise PermissionDenied

        if request.method == "POST" and "apply" in request.POST:
            payload = request.session.pop(self._UPLOAD_SESSION_KEY, None)
            submitted_token = request.POST.get("token", "")
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("token"), str)
                or not isinstance(payload.get("rows"), list)
                or not secrets.compare_digest(payload["token"], submitted_token)
            ):
                self.message_user(request, "preview expired; upload again", level=messages.WARNING)
                return HttpResponseRedirect(reverse("admin:inventory_activity_upload"))

            rows = deserialize_parsed_rows(payload["rows"])
            try:
                result = apply_attribution_import(rows)
            except AttributionImportError:
                plan = plan_attribution_import(rows)
                self.message_user(request, "upload has errors", level=messages.ERROR)
                return self._render_upload(request, form=ActivityUploadForm(), plan=plan)

            self.message_user(request, format_result_message(result), level=messages.SUCCESS)
            return HttpResponseRedirect(reverse("admin:inventory_activity_changelist"))

        if request.method == "POST":
            form = ActivityUploadForm(request.POST, request.FILES)
            if form.is_valid():
                text: str = form.cleaned_data["file"]
                rows, parse_errors = parse_attribution_jsonl(text)
                plan = plan_attribution_import(rows, parse_errors)
                token = ""
                if plan.can_apply:
                    token = secrets.token_urlsafe(16)
                    request.session[self._UPLOAD_SESSION_KEY] = {
                        "token": token,
                        "rows": serialize_parsed_rows(rows),
                    }
                else:
                    request.session.pop(self._UPLOAD_SESSION_KEY, None)
                return self._render_upload(request, form=form, plan=plan, token=token)
            request.session.pop(self._UPLOAD_SESSION_KEY, None)
            return self._render_upload(request, form=form)

        return self._render_upload(request, form=ActivityUploadForm())

    def export_view(self, request: HttpRequest) -> HttpResponseBase:
        if not self.has_view_permission(request):
            raise PermissionDenied
        if "download" in request.GET:
            form = ActivityExportForm(request.GET)
            if form.is_valid():
                export_filter = form.to_filter()
                response = StreamingHttpResponse(
                    iter_activity_jsonl(export_filter),
                    content_type="application/x-ndjson; charset=utf-8",
                )
                response["Content-Disposition"] = f'attachment; filename="{export_filename(export_filter)}"'
                response["Cache-Control"] = "no-store"
                return response
        else:
            start_date, end_date = default_date_range()
            form = ActivityExportForm(
                initial={
                    "attribution": "unattributed",
                    "start_date": start_date,
                    "end_date": end_date,
                    "source": "",
                }
            )
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Download activities (JSONL)",
            "form": form,
            "time_zone": timezone.get_current_timezone_name(),
        }
        return TemplateResponse(request, "admin/inventory/activity/export.html", context)

    @admin.display(description="device", ordering="device__friendly_name")
    def device_link(self, activity: Activity) -> str:
        return format_html('<a href="{}">{}</a>', activity.device.get_absolute_url(), activity.device)

    @admin.display(description="state")
    def state_display(self, activity: Activity) -> str:
        return activity.state_label()

    @override
    def get_readonly_fields(self, request: HttpRequest, obj: Activity | None = None) -> tuple[str, ...]:
        fields = tuple(super().get_readonly_fields(request, obj))
        if obj is not None and obj.youtube_url() is not None:
            fields += ("youtube_link",)
        return fields

    # The YouTube link goes after the data it comes from, not at the end.
    @override
    def get_fields(self, request: HttpRequest, obj: Activity | None = None) -> list[_FieldGroup]:
        fields: list[_FieldGroup] = list(super().get_fields(request, obj))
        if "youtube_link" in fields and "data" in fields:
            fields.remove("youtube_link")
            fields.insert(fields.index("data") + 1, "youtube_link")
        return fields

    @admin.display(description="detail")
    def detail_display(self, activity: Activity) -> str:
        url = activity.youtube_url()
        if url is None:
            return activity.detail()
        return _new_tab_link(url, activity.detail() or url)

    @admin.display(description="YouTube video")
    def youtube_link(self, activity: Activity) -> str:
        url = activity.youtube_url()
        return _new_tab_link(url, url) if url is not None else "—"

    # Unattributed first, then owners by name, then unknown.
    @admin.display(description="attribution", ordering=Concat("attribution", "attributed_to__name"))
    def attribution_display(self, activity: Activity) -> str:
        if activity.attribution is None:
            return "—"
        method = activity.get_attributed_by_display()
        if activity.attribution == Activity.Attribution.OWNER and activity.attributed_to is not None:
            return f"{activity.attributed_to.name} ({method})"
        if activity.attribution == Activity.Attribution.UNKNOWN:
            return f"Unknown ({method})"
        return "—"

    @admin.display(description="duration")
    def duration_display(self, activity: Activity) -> str:
        return activity.duration_label()

    @admin.action(description="Attribute selected activities", permissions=["attribute"])
    def attribute_activities_action(self, request: HttpRequest, queryset: QuerySet[Activity]) -> HttpResponse | None:
        owners = Owner.objects.filter(kind__in=[Owner.Kind.PERSON, Owner.Kind.HOUSEHOLD]).order_by("name")
        form = AttributeActivitiesForm(request.POST if "apply" in request.POST else None, owners=list(owners))
        if form.is_valid():
            target: Owner | str = form.cleaned_data["target"]
            reason: str = form.cleaned_data["reason"].strip()
            fields: dict[str, Any] = {
                "attributed_to": None,
                "attribution": None,
                "attributed_by": None,
                "attributed_at": None,
                "attribution_note": None,
            }
            if target != "clear":
                fields |= {
                    "attribution": Activity.Attribution.UNKNOWN,
                    "attributed_by": Activity.AttributedBy.HUMAN,
                    "attributed_at": timezone.now(),
                    "attribution_note": {"reason": reason} if reason else None,
                }
            if isinstance(target, Owner):
                fields |= {"attributed_to": target, "attribution": Activity.Attribution.OWNER}
            updated = queryset.update(**fields)
            noun = "activity" if updated == 1 else "activities"
            if isinstance(target, Owner):
                message = f"attributed {updated} {noun} to {target.name}"
            elif target == "unknown":
                message = f"marked {updated} {noun} unknown"
            else:
                message = f"cleared attribution on {updated} {noun}"
            self.message_user(request, message, level=messages.SUCCESS)
            return None

        total_count = queryset.count()
        preview_activities = list(queryset.select_related("device", "attributed_to")[:_ATTRIBUTE_PREVIEW_LIMIT])
        remaining_count = max(0, total_count - len(preview_activities))
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Attribute activities",
            "form": form,
            "activities": preview_activities,
            "total_count": total_count,
            "remaining_count": remaining_count,
            "selected_ids": request.POST.getlist(ACTION_CHECKBOX_NAME),
            "select_across": request.POST.get("select_across", "0"),
            "action_index": request.POST.get("index", "0"),
        }
        return TemplateResponse(request, "admin/inventory/activity/attribute.html", context)


class ActivityWatchTargetForm(forms.ModelForm[ActivityWatchTarget]):
    class Meta:
        model = ActivityWatchTarget
        fields = ("device", "os_user", "owner", "port", "ssh_user", "api_key", "enabled")
        widgets = {"api_key": forms.PasswordInput(render_value=True, attrs={"autocomplete": "off"})}


@admin.register(ActivityWatchTarget)
class ActivityWatchTargetAdmin(admin.ModelAdmin[ActivityWatchTarget]):
    form = ActivityWatchTargetForm
    list_display = ("os_user", "owner", "device", "port", "enabled", "last_success_at", "last_error")
    list_filter = ("enabled", "owner")
    list_select_related = ("device", "owner")
    autocomplete_fields = ("device",)
    readonly_fields = ("last_attempt_at", "last_success_at", "last_error", "last_window_at", "last_titled_window_at")

    @override
    def save_model(self, request: HttpRequest, obj: ActivityWatchTarget, form: Any, change: bool) -> None:
        super().save_model(request, obj, form, change)
        if {"device", "os_user", "owner", "enabled"} & set(form.changed_data):
            old_device = form.initial.get("device")
            apply_owner_rules(device_ids={obj.device_id, old_device} - {None})

    @override
    def delete_model(self, request: HttpRequest, obj: ActivityWatchTarget) -> None:
        device_id = obj.device_id
        super().delete_model(request, obj)
        apply_owner_rules(device_ids=[device_id])


@admin.register(AiUsageTarget)
class AiUsageTargetAdmin(admin.ModelAdmin[AiUsageTarget]):
    fields = ("device", "os_user", "tool", "enabled", "last_attempt_at", "last_success_at", "last_error")
    list_display = ("tool", "os_user", "device", "enabled", "last_success_at", "last_error")
    list_filter = ("tool", "enabled")
    list_select_related = ("device",)
    autocomplete_fields = ("device",)
    readonly_fields = ("last_attempt_at", "last_success_at", "last_error")


@admin.register(AdbTarget)
class AdbTargetAdmin(admin.ModelAdmin[AdbTarget]):
    fields = (
        "device",
        "transport",
        "serial",
        "enabled",
        "last_attempt_at",
        "last_success_at",
        "last_error",
        "consecutive_failures",
    )
    list_display = ("device", "transport", "serial", "enabled", "last_success_at", "last_error")
    list_filter = ("transport", "enabled")
    list_select_related = ("device",)
    autocomplete_fields = ("device",)
    readonly_fields = ("last_attempt_at", "last_success_at", "last_error", "consecutive_failures")


class AiUsageLimitInline(admin.TabularInline[AiUsageLimit, AiUsageSample]):
    model = AiUsageLimit
    fields = ("key", "group", "name", "used_percent", "resets_at")
    readonly_fields = fields
    extra = 0
    can_delete = False

    @override
    def has_add_permission(self, request: HttpRequest, obj: AiUsageSample | None = None) -> bool:
        return False

    @admin.display(description="used")
    def used_percent(self, limit: AiUsageLimit) -> str:
        return f"{limit.used_fraction:.1%}"


@admin.register(AiUsageLimitPreference)
class AiUsageLimitPreferenceAdmin(admin.ModelAdmin[AiUsageLimitPreference]):
    list_display = ("key", "tool", "hidden")
    list_filter = ("tool", "hidden")


@admin.register(AiUsageSample)
class AiUsageSampleAdmin(ReadOnlyAdmin[AiUsageSample]):
    list_display = ("taken_at", "target", "cli_version", "email", "plan", "limits_summary")
    list_filter = ("target__tool", "target")
    list_select_related = ("target", "target__device")
    date_hierarchy = "taken_at"
    inlines = (AiUsageLimitInline,)

    @override
    def get_queryset(self, request: HttpRequest) -> QuerySet[AiUsageSample]:
        return super().get_queryset(request).prefetch_related("limits")

    @admin.display(description="limits")
    def limits_summary(self, sample: AiUsageSample) -> str:
        return ", ".join(f"{limit.key} {limit.used_fraction:.1%}" for limit in sample.limits.all())


PASSPHRASES = ("auth_passphrase", "priv_passphrase")


class SnmpCredentialsForm(forms.ModelForm[SnmpCredentials]):
    class Meta:
        model = SnmpCredentials
        fields = ("user", "auth_passphrase", "priv_passphrase")
        widgets = {name: forms.PasswordInput(render_value=True, attrs={"autocomplete": "off"}) for name in PASSPHRASES}

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Stripping would change the passphrase, rather than say why it can't be used.
        for name in PASSPHRASES:
            cast("forms.CharField", self.fields[name]).strip = False


@admin.register(SnmpCredentials)
class SnmpCredentialsAdmin(admin.ModelAdmin[SnmpCredentials]):
    """The one row, edited in place: the list goes straight to it, or to the add page."""

    form = SnmpCredentialsForm
    readonly_fields = ("updated_at",)

    @override
    def changelist_view(self, request: HttpRequest, extra_context: dict[str, Any] | None = None) -> HttpResponse:
        saved = SnmpCredentials.objects.first()
        if saved is None:
            return HttpResponseRedirect(reverse("admin:inventory_snmpcredentials_add"))
        return HttpResponseRedirect(reverse("admin:inventory_snmpcredentials_change", args=[saved.pk]))

    @override
    def add_view(
        self, request: HttpRequest, form_url: str = "", extra_context: dict[str, Any] | None = None
    ) -> HttpResponse:
        # Not in has_add_permission, which every admin page's sidebar calls.
        saved = SnmpCredentials.objects.first()
        if saved is not None:
            return HttpResponseRedirect(reverse("admin:inventory_snmpcredentials_change", args=[saved.pk]))
        return super().add_view(request, form_url, extra_context)

    @override
    def changeform_view(
        self,
        request: HttpRequest,
        object_id: str | None = None,
        form_url: str = "",
        extra_context: dict[str, Any] | None = None,
    ) -> HttpResponse:
        context = {**(extra_context or {}), "show_save_and_add_another": False}
        return super().changeform_view(request, object_id, form_url, context)
