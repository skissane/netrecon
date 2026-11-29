"""The inventory's models (PLAN.md section 5).

A ``Device`` is one real-world thing, which has one or more ``Interface``s,
each identified by its MAC. What's been seen of an interface is kept as
intervals: ``AddressSighting``s for its IP addresses and ``Fact``s for names
and other attributes, each from ``first_seen`` to ``last_seen``. ``ScanRun``,
``Event`` and ``CollectorHeartbeat`` record what the collector did and found.

Source names (``"arp_scan"``, ``"neigh"``, ``"mdns"``, ...) are plain strings
rather than choices, so adding a source needs no migration.
"""

import zlib
from datetime import datetime
from typing import Any, Self, override

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import Max, Min, Q
from django.utils import timezone

from netrecon.inventory.addresses import Scope, address_family, address_scope, is_locally_administered, normalize_mac

# Suggestions for Device.category, offered alongside the values already in use.
SUGGESTED_CATEGORIES = ("phone", "tablet", "computer", "TV", "speaker", "IoT", "infrastructure")


def validate_mac(value: str) -> None:
    try:
        normalize_mac(value)
    except ValueError as e:
        raise ValidationError("Enter a MAC address, such as 02:00:5e:00:00:01.", code="invalid") from e


def _seen_constraint(model_name: str) -> models.CheckConstraint:
    return models.CheckConstraint(
        condition=Q(last_seen__gte=models.F("first_seen")),
        name=f"{model_name}_last_seen_not_before_first_seen",
    )


def online_since(now: datetime | None = None) -> datetime:
    """The earliest ``last_seen`` that still counts as online at ``now``."""
    return (now or timezone.now()) - settings.NETRECON_ONLINE_WINDOW


class DeviceQuerySet(models.QuerySet["Device"]):
    def online(self, now: datetime | None = None) -> Self:
        return self.filter(last_seen__gte=online_since(now))

    def offline(self, now: datetime | None = None) -> Self:
        return self.exclude(last_seen__gte=online_since(now))


class Device(models.Model):
    """One real-world thing, with one or more interfaces. Ingest creates one
    for each new MAC; merging and splitting (in the admin) fix up devices with
    several interfaces or randomised MACs."""

    friendly_name = models.CharField(max_length=200, blank=True)
    # Free text for now (PLAN.md section 14, question 5); the admin suggests
    # the values already in use.
    owner = models.CharField(max_length=100, blank=True, help_text="Who the device belongs to.")
    category = models.CharField(max_length=100, blank=True, help_text="Phone, TV, IoT and so on.")
    notes = models.TextField(blank=True)
    ignored = models.BooleanField(default=False, help_text="Leave this device out of the dashboard and alerts.")
    # Cached from the device's interfaces (see refresh_seen); empty only while
    # a device has no interfaces.
    first_seen = models.DateTimeField(null=True, editable=False)
    last_seen = models.DateTimeField(null=True, editable=False)

    objects = DeviceQuerySet.as_manager()

    class Meta:
        ordering = ("-last_seen", "pk")
        indexes = (models.Index(fields=("last_seen",), name="device_last_seen"),)

    @override
    def __str__(self) -> str:
        return self.friendly_name or f"Device {self.pk}"

    def is_online(self, now: datetime | None = None) -> bool:
        return self.last_seen is not None and self.last_seen >= online_since(now)

    def refresh_seen(self) -> None:
        """Set first_seen and last_seen from the device's interfaces, and save them."""
        seen = self.interfaces.aggregate(first=Min("first_seen"), last=Max("last_seen"))
        self.first_seen = seen["first"]
        self.last_seen = seen["last"]
        self.save(update_fields=("first_seen", "last_seen"))


class Interface(models.Model):
    """A network interface, identified by its MAC."""

    # Stored normalised (see addresses.normalize_mac).
    mac = models.CharField("MAC", max_length=17, unique=True, validators=[validate_mac])
    # PROTECT: merging moves a device's interfaces away before deleting it.
    device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="interfaces")
    vendor = models.CharField(max_length=200, blank=True, help_text="From the MAC's OUI.")
    # Set from the MAC on save. Such MACs are probably randomised.
    locally_administered = models.BooleanField(default=False, editable=False)
    # The collector's own interface or one of the host's: kept out of alerts.
    is_self = models.BooleanField("this machine", default=False)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ("mac",)
        constraints = (_seen_constraint("interface"),)
        indexes = (models.Index(fields=("last_seen",), name="interface_last_seen"),)

    @override
    def __str__(self) -> str:
        return self.mac

    @override
    def save(self, *args: Any, **kwargs: Any) -> None:
        self.mac = normalize_mac(self.mac)
        self.locally_administered = is_locally_administered(self.mac)
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and "mac" in update_fields:
            kwargs["update_fields"] = {*update_fields, "locally_administered"}
        super().save(*args, **kwargs)

    def is_online(self, now: datetime | None = None) -> bool:
        return self.last_seen >= online_since(now)


class AddressSighting(models.Model):
    """An interval during which an interface was seen with an IP address.

    Ingest extends the open interval when an observation comes within a gap of
    its last_seen, and otherwise starts a new one.
    """

    class Family(models.IntegerChoices):
        IPV4 = 4, "IPv4"
        IPV6 = 6, "IPv6"

    class ScopeChoice(models.TextChoices):
        GLOBAL = Scope.GLOBAL, "global"
        LINK_LOCAL = Scope.LINK_LOCAL, "link-local"
        ULA = Scope.ULA, "unique local"

    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, related_name="sightings")
    # Set from the address on save.
    family = models.PositiveSmallIntegerField(choices=Family.choices, editable=False)
    address = models.GenericIPAddressField()
    # Set from the address on save.
    scope = models.CharField(max_length=10, choices=ScopeChoice.choices, editable=False)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    # The names of the sources that saw it during the interval, sorted.
    sources = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ("-last_seen", "pk")
        constraints = (
            _seen_constraint("addresssighting"),
            models.CheckConstraint(condition=Q(family__in=(4, 6)), name="addresssighting_family_4_or_6"),
        )
        indexes = (
            models.Index(fields=("last_seen",), name="sighting_last_seen"),
            models.Index(fields=("interface", "family", "last_seen"), name="sighting_interface_family"),
            models.Index(fields=("address", "last_seen"), name="sighting_address"),
        )

    @override
    def __str__(self) -> str:
        return f"{self.address} on {self.interface_id}"

    @override
    def save(self, *args: Any, **kwargs: Any) -> None:
        self.family = address_family(self.address)
        self.scope = address_scope(self.address)
        update_fields = kwargs.get("update_fields")
        if update_fields is not None and "address" in update_fields:
            kwargs["update_fields"] = {*update_fields, "family", "scope"}
        super().save(*args, **kwargs)

    def add_source(self, source: str) -> None:
        """Record that ``source`` saw the address (doesn't save)."""
        if source not in self.sources:
            self.sources = sorted([*self.sources, source])


class Fact(models.Model):
    """An interval during which a source reported something about an
    interface: a hostname, model, service, OS and so on. One generic table for
    every kind of name or attribute."""

    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, related_name="facts")
    source = models.CharField(max_length=50, help_text="mdns, dhcp, netbios, ...")
    key = models.CharField(max_length=100, help_text="hostname, model, service, ...")
    value = models.TextField()
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ("source", "key", "-last_seen", "pk")
        constraints = (_seen_constraint("fact"),)
        indexes = (
            models.Index(fields=("interface", "source", "key", "last_seen"), name="fact_interface_key"),
            models.Index(fields=("last_seen",), name="fact_last_seen"),
        )

    @override
    def __str__(self) -> str:
        return f"{self.source} {self.key}={self.value}"


class ScanRun(models.Model):
    """One run of one discovery source."""

    class Status(models.TextChoices):
        RUNNING = "running"
        OK = "ok"
        FAILED = "failed"
        TIMED_OUT = "timed_out", "timed out"

    source = models.CharField(max_length=50)
    started = models.DateTimeField()
    finished = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.RUNNING)
    error = models.TextField(blank=True)
    # Whatever the source counts, such as {"observations": 12, "new_interfaces": 1}.
    counts = models.JSONField(default=dict, blank=True)
    # The tool's output, zlib-compressed (see raw_output_text), kept for a
    # while for debugging and re-parsing.
    raw_output = models.BinaryField(null=True, blank=True)

    class Meta:
        ordering = ("-started", "pk")
        indexes = (
            models.Index(fields=("started",), name="scanrun_started"),
            models.Index(fields=("source", "started"), name="scanrun_source_started"),
        )

    @override
    def __str__(self) -> str:
        return f"{self.source} at {self.started:%Y-%m-%d %H:%M:%S}"

    @property
    def raw_output_text(self) -> str | None:
        if self.raw_output is None:
            return None
        return zlib.decompress(self.raw_output).decode("utf-8", errors="replace")

    @raw_output_text.setter
    def raw_output_text(self, text: str | None) -> None:
        self.raw_output = None if text is None else zlib.compress(text.encode("utf-8"))


class Event(models.Model):
    """Something to tell the owner about, such as a new device."""

    class Kind(models.TextChoices):
        NEW_INTERFACE = "new_interface", "new interface"
        IPV6_ONLY = "ipv6_only", "IPv6-only interface"
        PREFIX_MISMATCH = "prefix_mismatch", "IPv6 prefix mismatch"
        COLLECTOR_ERROR = "collector_error", "collector error"

    kind = models.CharField(max_length=20, choices=Kind.choices)
    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, null=True, blank=True, related_name="events")
    # SET_NULL: merging deletes devices, but their events stay.
    device = models.ForeignKey(Device, on_delete=models.SET_NULL, null=True, blank=True, related_name="events")
    message = models.TextField(blank=True)
    created = models.DateTimeField(default=timezone.now)
    acknowledged_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created", "pk")
        indexes = (models.Index(fields=("acknowledged_at", "created"), name="event_unacknowledged"),)

    @override
    def __str__(self) -> str:
        return f"{self.get_kind_display()} at {self.created:%Y-%m-%d %H:%M:%S}"

    @property
    def acknowledged(self) -> bool:
        return self.acknowledged_at is not None


class CollectorHeartbeat(models.Model):
    """A single row the collector updates every loop, so the UI can show when
    it was last alive."""

    # The one row's primary key.
    ID = 1

    id = models.PositiveSmallIntegerField(primary_key=True, default=ID, editable=False)
    started = models.DateTimeField(help_text="When the collector process started.")
    last_alive = models.DateTimeField()
    commit_id = models.CharField(max_length=40, blank=True, help_text="The commit the collector was built from.")

    class Meta:
        constraints = (models.CheckConstraint(condition=Q(id=1), name="collectorheartbeat_single_row"),)

    @override
    def __str__(self) -> str:
        return f"Collector last alive at {self.last_alive:%Y-%m-%d %H:%M:%S}"

    @classmethod
    def beat(cls, *, started: datetime, now: datetime | None = None) -> CollectorHeartbeat:
        """Record that the collector that started at ``started`` is alive now."""
        heartbeat, _ = cls.objects.update_or_create(
            id=cls.ID,
            defaults={
                "started": started,
                "last_alive": now or timezone.now(),
                "commit_id": settings.NETRECON_COMMIT_ID,
            },
        )
        return heartbeat

    @classmethod
    def current(cls) -> CollectorHeartbeat | None:
        return cls.objects.filter(id=cls.ID).first()
