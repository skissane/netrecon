"""The admin for the inventory: the working UI (PLAN.md section 7).

Devices are the one thing edited here. Interfaces, sightings, facts, scan runs,
events and the heartbeat are what the collector found, so they're read-only.
"""

from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any, override

from django import forms
from django.conf import settings
from django.contrib import admin
from django.db.models import F, Model, Prefetch, QuerySet
from django.forms.renderers import BaseRenderer
from django.forms.widgets import TextInput
from django.http import HttpRequest
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html, format_html_join
from django.utils.safestring import SafeString, mark_safe

from netrecon.inventory.addresses import address_sort_key
from netrecon.inventory.models import (
    SUGGESTED_CATEGORIES,
    AddressSighting,
    CollectorHeartbeat,
    Device,
    Event,
    Fact,
    Interface,
    ScanRun,
    online_since,
)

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
        since = online_since()
        if self.value() == "yes":
            return queryset.filter(last_seen__gte=since)
        if self.value() == "no":
            return queryset.exclude(last_seen__gte=since)
        return queryset


class InterfaceInline(admin.TabularInline[Interface, Device]):
    model = Interface
    extra = 0
    can_delete = False
    show_change_link = True
    fields = ("mac", "vendor", "locally_administered", "is_self", "first_seen", "last_seen")
    readonly_fields = fields

    @override
    def has_add_permission(self, request: HttpRequest, obj: Device | None = None) -> bool:
        return False


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin[Device]):
    list_display = (
        "name",
        "detail_link",
        "friendly_name",
        "owner",
        "category",
        "vendors",
        "addresses",
        "last_seen",
        "online",
    )
    list_display_links = ("name",)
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
        "owner",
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
        return super().get_queryset(request).prefetch_related(Prefetch("interfaces", queryset=interfaces))

    @override
    def get_form(
        self, request: HttpRequest, obj: Device | None = None, change: bool = False, **kwargs: Any
    ) -> type[forms.ModelForm[Device]]:
        kwargs["widgets"] = {
            "owner": DatalistTextInput(_values_in_use("owner")),
            "category": DatalistTextInput(_category_suggestions()),
        }
        return super().get_form(request, obj, change, **kwargs)

    @admin.display(description="device", ordering="friendly_name")
    def name(self, device: Device) -> str:
        if device.friendly_name:
            return device.friendly_name
        macs = [interface.mac for interface in device.interfaces.all()]
        return f"(unnamed) {', '.join(macs)}" if macs else str(device)

    @admin.display(description="detail")
    def detail_link(self, device: Device) -> SafeString:
        return format_html('<a href="{}">Detail</a>', reverse("device_detail", args=[device.pk]))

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
        return format_html_join(
            mark_safe("<br>"), "{}", ((address,) for address in sorted(found, key=address_sort_key))
        )

    @admin.display(description="online", boolean=True)
    def online(self, device: Device) -> bool:
        return device.is_online()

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
    inlines = (AddressSightingInline, FactInline)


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
    list_display = ("source", "started", "finished", "status", "observation_count", "new_interface_count")
    list_filter = ("source", "status")
    date_hierarchy = "started"
    exclude = ("raw_output", "interfaces")
    readonly_fields = ("raw_output_display",)

    @admin.display(description="raw output")
    def raw_output_display(self, run: ScanRun) -> SafeString:
        text = run.get_raw_output()
        return format_html("<pre>{}</pre>", text) if text else format_html("{}", "Not kept.")


@admin.register(Event)
class EventAdmin(ReadOnlyAdmin[Event]):
    list_display = ("created", "kind", "interface", "device", "detail", "acknowledged")
    list_filter = ("kind", "acknowledged")
    list_select_related = ("interface", "device")


@admin.register(CollectorHeartbeat)
class CollectorHeartbeatAdmin(ReadOnlyAdmin[CollectorHeartbeat]):
    list_display = ("last_alive", "started")
