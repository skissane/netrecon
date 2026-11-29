"""A first, plain admin for the inventory, so devices can be seen and named.
Issue #15 tracks the full device list (online flag, filters, search across
addresses and facts)."""

from django.contrib import admin

from netrecon.inventory.models import AddressSighting, Device, Event, Fact, Interface, ScanRun

# Inline rows are read-only: the collector owns these.
_INTERFACE_FIELDS = ("mac", "vendor", "locally_administered", "is_self", "first_seen", "last_seen")
_SIGHTING_FIELDS = ("address", "family", "scope", "first_seen", "last_seen", "sources")
_FACT_FIELDS = ("source", "key", "value", "first_seen", "last_seen")


class InterfaceInline(admin.TabularInline[Interface, Device]):
    model = Interface
    fields = _INTERFACE_FIELDS
    readonly_fields = _INTERFACE_FIELDS
    extra = 0
    show_change_link = True
    can_delete = False


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin[Device]):
    list_display = ["__str__", "owner", "category", "first_seen", "last_seen", "ignored"]
    list_editable = ["owner", "category"]
    list_filter = ["ignored"]
    search_fields = ["friendly_name", "owner", "interfaces__mac", "interfaces__address_sightings__address"]
    readonly_fields = ["first_seen", "last_seen"]
    inlines = [InterfaceInline]


class AddressSightingInline(admin.TabularInline[AddressSighting, Interface]):
    model = AddressSighting
    fields = _SIGHTING_FIELDS
    readonly_fields = _SIGHTING_FIELDS
    extra = 0
    can_delete = False
    ordering = ["-last_seen"]


class FactInline(admin.TabularInline[Fact, Interface]):
    model = Fact
    fields = _FACT_FIELDS
    readonly_fields = _FACT_FIELDS
    extra = 0
    can_delete = False


@admin.register(Interface)
class InterfaceAdmin(admin.ModelAdmin[Interface]):
    list_display = ["mac", "device", "vendor", "locally_administered", "is_self", "last_seen"]
    list_filter = ["locally_administered", "is_self"]
    search_fields = ["mac", "address_sightings__address"]
    readonly_fields = ["mac", "first_seen", "last_seen"]
    inlines = [AddressSightingInline, FactInline]


@admin.register(ScanRun)
class ScanRunAdmin(admin.ModelAdmin[ScanRun]):
    list_display = ["source", "started", "finished", "status", "observation_count", "new_interface_count"]
    list_filter = ["source", "status"]
    exclude = ["raw_output"]


@admin.register(Event)
class EventAdmin(admin.ModelAdmin[Event]):
    list_display = ["kind", "created", "interface", "device", "acknowledged"]
    list_filter = ["kind", "acknowledged"]
