"""The inventory's models, as PLAN.md section 5 describes.

A Device is one real-world thing; it has one or more Interfaces (MACs). Address
sightings and facts hang off an Interface and are intervals: ingest extends
the open interval while observations keep arriving within a gap of its
``last_seen``, and starts a new row otherwise. All times are UTC.
"""

import re
import zlib
from datetime import datetime, timedelta
from typing import Any, override

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.urls import reverse
from django.utils import timezone

from netrecon.core.durations import format_duration
from netrecon.inventory.addresses import Scope
from netrecon.snmp import setup as snmp_setup

# Suggestions for Device.category in the admin, alongside the values in use.
SUGGESTED_CATEGORIES = ("phone", "tablet", "computer", "TV", "speaker", "IoT", "infrastructure")

# The collector updates its heartbeat at least every MAX_SLEEP (30s) seconds.
HEARTBEAT_MAX_AGE = timedelta(minutes=2)


def online_since(now: datetime | None = None) -> datetime:
    """The earliest ``last_seen`` that still counts as online at ``now``."""
    return (now or timezone.now()) - settings.NETRECON_ONLINE_WINDOW


def heartbeat_is_fresh(now: datetime | None = None) -> bool:
    """Whether the collector's heartbeat exists and is within ``HEARTBEAT_MAX_AGE``."""
    heartbeat = CollectorHeartbeat.objects.filter(pk=1).first()
    return heartbeat is not None and heartbeat.is_fresh(now)


def online_devices_q(now: datetime | None = None, *, heartbeat_fresh: bool | None = None) -> models.Q:
    """Query filter matching devices that are online at ``now``."""
    since = online_since(now)
    host_macs = settings.NETRECON_HOST_MACS
    if not host_macs:
        return models.Q(last_seen__gte=since)
    host_exists = models.Q(models.Exists(Interface.objects.filter(device=models.OuterRef("pk"), mac__in=host_macs)))
    fresh = heartbeat_is_fresh(now) if heartbeat_fresh is None else heartbeat_fresh
    if fresh:
        return models.Q(last_seen__gte=since) | host_exists
    return models.Q(last_seen__gte=since) & ~host_exists


class Owner(models.Model):
    """A person, room or household that owns devices and can be attributed activity."""

    class Kind(models.TextChoices):
        PERSON = "person", "Person"
        ROOM = "room", "Room"
        HOUSEHOLD = "household", "Household"

    name = models.CharField(max_length=200, unique=True)
    kind = models.CharField(max_length=20, choices=Kind, default=Kind.PERSON)
    notes = models.TextField(blank=True)
    school = models.ForeignKey("core.School", on_delete=models.SET_NULL, null=True, blank=True, related_name="students")
    usual_people = models.ManyToManyField(
        "self",
        symmetrical=False,
        blank=True,
        related_name="usual_rooms",
        limit_choices_to={"kind": Kind.PERSON},
        help_text="For rooms: people who usually use devices here.",
    )

    class Meta:
        ordering = ["name"]
        constraints = [
            models.CheckConstraint(
                condition=models.Q(school__isnull=True) | models.Q(kind="person"), name="only_person_can_have_school"
            )
        ]

    @override
    def clean(self) -> None:
        super().clean()
        if self.school_id is not None and self.kind != self.Kind.PERSON:
            raise ValidationError({"school": "Only a person can attend a school."})

    @override
    def __str__(self) -> str:
        return self.name


class Device(models.Model):
    """One real-world thing, which may have several interfaces (or several
    randomised MACs, once they're merged)."""

    friendly_name = models.CharField(max_length=200, blank=True)
    owner = models.ForeignKey(
        Owner,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="devices",
    )
    category = models.CharField(max_length=100, blank=True)
    notes = models.TextField(blank=True)
    ignored = models.BooleanField(default=False)
    # Cached from the device's interfaces.
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)

    @override
    def __str__(self) -> str:
        return self.friendly_name or f"Device {self.pk}"

    def is_host(self) -> bool:
        """Whether this device owns one of the host's configured MACs."""
        host_macs = settings.NETRECON_HOST_MACS
        if not host_macs:
            return False
        return any(interface.mac in host_macs for interface in self.interfaces.all())

    def is_online(self, now: datetime | None = None, *, heartbeat_fresh: bool | None = None) -> bool:
        if self.is_host():
            return heartbeat_is_fresh(now) if heartbeat_fresh is None else heartbeat_fresh
        return self.last_seen >= online_since(now)

    def get_absolute_url(self) -> str:
        return reverse("device_detail", args=[self.pk])


class Interface(models.Model):
    """A MAC address. Every new MAC gets a Device of its own.

    A shared MAC (``SharedMac``) has one row, an appearance, on each device
    it has been seen with, and one on its home device."""

    # Six lowercase, colon-separated octets (see addresses.normalize_mac).
    mac = models.CharField(max_length=17, db_index=True)
    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="interfaces")
    shared_mac = models.ForeignKey(
        "SharedMac", on_delete=models.PROTECT, null=True, blank=True, related_name="appearances"
    )
    vendor = models.CharField(max_length=200, blank=True)
    # Set means the MAC is probably randomised.
    locally_administered = models.BooleanField(default=False)
    # The collector's own interface, or one of the host's.
    is_self = models.BooleanField(default=False)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["mac"], condition=models.Q(shared_mac__isnull=True), name="unique_unshared_interface_mac"
            ),
            models.UniqueConstraint(fields=["mac", "device"], name="unique_interface_mac_per_device"),
        ]

    @override
    def __str__(self) -> str:
        return self.mac


class SharedMac(models.Model):
    """A MAC that moves between devices, such as a USB-Ethernet dongle's.

    Ingest splits its observations into sessions and puts each session on the
    appearance of the device it identifies, or on the home device's until
    evidence arrives. ``active`` is the current session's appearance."""

    mac = models.CharField(max_length=17, unique=True)
    home_device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="home_of_shared_macs")
    active = models.ForeignKey(Interface, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    session_start = models.DateTimeField(null=True, blank=True)
    session_last_seen = models.DateTimeField(null=True, blank=True)
    # The identity evidence seen in the current session, as [kind, value] pairs.
    session_evidence = models.JSONField(default=list, blank=True)
    marked_at = models.DateTimeField()

    class Meta:
        verbose_name = "shared MAC"

    @override
    def __str__(self) -> str:
        return self.mac


class AddressSighting(models.Model):
    """An interval during which an interface had an address."""

    class Family(models.IntegerChoices):
        IPV4 = 4, "IPv4"
        IPV6 = 6, "IPv6"

    class AddressScope(models.TextChoices):
        GLOBAL = Scope.GLOBAL, "Global"
        LINK_LOCAL = Scope.LINK_LOCAL, "Link-local"
        ULA = Scope.ULA, "Unique local"

    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, related_name="address_sightings")
    family = models.PositiveSmallIntegerField(choices=Family)
    address = models.GenericIPAddressField()
    scope = models.CharField(max_length=10, choices=AddressScope)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)
    # The names of the sources that saw it during the interval, sorted.
    sources = models.JSONField(default=list)

    class Meta:
        indexes = [
            models.Index(fields=["interface", "family"]),
            models.Index(fields=["interface", "address", "last_seen"]),
        ]

    @override
    def __str__(self) -> str:
        return self.address


class Fact(models.Model):
    """An interval during which a source reported an attribute of an interface,
    such as a hostname or a model."""

    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, related_name="facts")
    source = models.CharField(max_length=50)
    key = models.CharField(max_length=100)
    value = models.TextField()
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)

    class Meta:
        indexes = [models.Index(fields=["interface", "source", "key"])]

    @override
    def __str__(self) -> str:
        return f"{self.key}={self.value}"


class ScanRun(models.Model):
    """One run of one discovery source."""

    class Status(models.TextChoices):
        RUNNING = "running"
        OK = "ok"
        FAILED = "failed"

    source = models.CharField(max_length=50)
    started = models.DateTimeField(db_index=True)
    finished = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status, default=Status.RUNNING)
    error = models.TextField(blank=True)
    observation_count = models.PositiveIntegerField(default=0)
    new_interface_count = models.PositiveIntegerField(default=0)
    interfaces = models.ManyToManyField(Interface, blank=True, related_name="scan_runs")
    # zlib-compressed UTF-8, kept for debugging and re-parsing.
    raw_output = models.BinaryField(blank=True, default=b"")

    @override
    def __str__(self) -> str:
        return f"{self.source} at {self.started:%Y-%m-%d %H:%M:%S}"

    def set_raw_output(self, text: str) -> None:
        self.raw_output = zlib.compress(text.encode()) if text else b""

    def get_raw_output(self) -> str:
        return zlib.decompress(bytes(self.raw_output)).decode() if self.raw_output else ""

    def duration(self, now: datetime | None = None) -> timedelta | None:
        """How long the run took, or elapsed time while running; None if unfinished and not running."""
        if self.finished is not None:
            return max(timedelta(0), self.finished - self.started)
        if self.status == self.Status.RUNNING:
            return max(timedelta(0), (now or timezone.now()) - self.started)
        return None

    def duration_label(self, now: datetime | None = None) -> str:
        """The duration for display, marked while the run is still going."""
        delta = self.duration(now)
        if delta is None:
            return "—"
        if self.finished is None and self.status == self.Status.RUNNING:
            return f"{format_duration(delta)} (running)"
        return format_duration(delta)


class SourceSchedule(models.Model):
    """The collector's current schedule state for one discovery source."""

    source = models.CharField(max_length=50, unique=True)
    interval = models.DurationField()
    continuous = models.BooleanField(default=False)
    running = models.BooleanField(default=False)
    started_at = models.DateTimeField(null=True, blank=True)
    next_due = models.DateTimeField(null=True, blank=True)
    consecutive_failures = models.PositiveIntegerField(default=0)
    backoff_seconds = models.FloatField(default=0.0)
    last_run = models.ForeignKey(ScanRun, on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    updated_at = models.DateTimeField()

    @override
    def __str__(self) -> str:
        state = "running" if self.running else "idle"
        return f"{self.source} ({state})"


class ScanRequest(models.Model):
    """A request from the web UI for the collector to run a source (or targeted scan) now."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        OK = "ok", "OK"
        FAILED = "failed", "Failed"
        IGNORED = "ignored", "Ignored"

    class Profile(models.TextChoices):
        STANDARD = "standard", "Standard (top ports, services & OS)"

    class Outcome(models.TextChoices):
        TRIGGERED = "triggered", "Triggered"
        IGNORED = "ignored", "Ignored"

    source = models.CharField(max_length=50, db_index=True)
    target = models.CharField(max_length=200, blank=True, default="")
    profile = models.CharField(max_length=32, choices=Profile, blank=True, default="")
    device = models.ForeignKey(Device, on_delete=models.CASCADE, null=True, blank=True, related_name="scan_requests")
    interface = models.ForeignKey(
        Interface, on_delete=models.SET_NULL, null=True, blank=True, related_name="scan_requests"
    )
    status = models.CharField(max_length=20, choices=Status, default=Status.PENDING, db_index=True)
    requested_by = models.CharField(max_length=150, blank=True, default="")
    created = models.DateTimeField(db_index=True)
    handled = models.DateTimeField(null=True, blank=True, db_index=True)
    started = models.DateTimeField(null=True, blank=True)
    finished = models.DateTimeField(null=True, blank=True)
    outcome = models.CharField(max_length=20, choices=Outcome, blank=True, default="")
    scan_run = models.ForeignKey(
        ScanRun, on_delete=models.SET_NULL, null=True, blank=True, related_name="scan_requests"
    )
    result_summary = models.TextField(blank=True, default="")

    class Meta:
        indexes = [
            models.Index(fields=["handled", "source"]),
            models.Index(fields=["source", "status", "created"]),
            models.Index(fields=["device", "created"]),
        ]

    @override
    def __str__(self) -> str:
        state = self.status if self.status != self.Status.PENDING else (self.outcome or self.status)
        target = f" ({self.target})" if self.target else ""
        return f"{self.source}{target}: {state}"

    def duration(self, now: datetime | None = None) -> timedelta | None:
        """How long the scan took, or elapsed time while running; None if not started."""
        if self.started is None:
            return None
        if self.finished is not None:
            return max(timedelta(0), self.finished - self.started)
        if self.status == self.Status.RUNNING:
            return max(timedelta(0), (now or timezone.now()) - self.started)
        return None

    def duration_label(self, now: datetime | None = None) -> str:
        """The duration for display, marked while the scan is still going."""
        delta = self.duration(now)
        if delta is None:
            return "—"
        if self.finished is None and self.status == self.Status.RUNNING:
            return f"{format_duration(delta)} (running)"
        return format_duration(delta)


class Event(models.Model):
    """Something to tell the user about, until they acknowledge it."""

    class Kind(models.TextChoices):
        NEW_INTERFACE = "new_interface", "New interface"
        AUTO_MERGED = "auto_merged", "Automatically merged"
        IPV6_ONLY = "ipv6_only", "IPv6-only interface"
        PREFIX_MISMATCH = "prefix_mismatch", "IPv6 prefix mismatch"
        COLLECTOR_ERROR = "collector_error", "Collector error"

    kind = models.CharField(max_length=20, choices=Kind)
    interface = models.ForeignKey(Interface, on_delete=models.CASCADE, null=True, blank=True, related_name="events")
    device = models.ForeignKey(Device, on_delete=models.CASCADE, null=True, blank=True, related_name="events")
    detail = models.TextField(blank=True)
    created = models.DateTimeField(db_index=True)
    acknowledged = models.BooleanField(default=False)

    @override
    def __str__(self) -> str:
        return f"{self.get_kind_display()} at {self.created:%Y-%m-%d %H:%M:%S}"


class CollectorHeartbeat(models.Model):
    """A single row (pk 1) the collector updates on every pass."""

    last_alive = models.DateTimeField()
    # When the running collector started, so the health checks can tell a
    # source that hasn't had time to run yet from one that has stopped.
    started = models.DateTimeField(null=True, blank=True)

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(pk=1), name="single_collector_heartbeat")]

    @override
    def __str__(self) -> str:
        return f"Collector last alive at {self.last_alive:%Y-%m-%d %H:%M:%S}"

    def is_fresh(self, now: datetime | None = None) -> bool:
        return (now or timezone.now()) - self.last_alive <= HEARTBEAT_MAX_AGE


class FingerbankCache(models.Model):
    """Cached Fingerbank API lookup for a unique (dhcp_fingerprint, vendor_class) pair."""

    class Status(models.TextChoices):
        OK = "ok", "OK"
        NOT_FOUND = "not_found", "Not found"
        ERROR = "error", "Error"

    dhcp_fingerprint = models.TextField()
    vendor_class = models.TextField(blank=True, default="")
    status = models.CharField(max_length=16, choices=Status)
    device_name = models.CharField(max_length=255, blank=True, default="")
    device_parents = models.JSONField(default=list, blank=True)
    os_name = models.CharField(max_length=255, blank=True, default="")
    version = models.CharField(max_length=100, blank=True, default="")
    score = models.PositiveSmallIntegerField(null=True, blank=True)
    fetched_at = models.DateTimeField(db_index=True)
    next_retry_at = models.DateTimeField(null=True, blank=True, db_index=True)
    consecutive_errors = models.PositiveSmallIntegerField(default=0)
    last_error = models.TextField(blank=True, default="")

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["dhcp_fingerprint", "vendor_class"],
                name="unique_fingerbank_combination",
            )
        ]

    @override
    def __str__(self) -> str:
        return self.device_name or f"{self.dhcp_fingerprint} ({self.status})"


class FingerbankState(models.Model):
    """A single row (pk 1) tracking Fingerbank API rate limits and last lookup status."""

    class Status(models.TextChoices):
        OK = "ok", "OK"
        RATE_LIMITED = "rate_limited", "Rate limited"
        AUTH_ERROR = "auth_error", "Auth error"
        ERROR = "error", "Error"

    hour_window_start = models.DateTimeField(null=True, blank=True)
    hour_request_count = models.PositiveIntegerField(default=0)
    rate_limited_until = models.DateTimeField(null=True, blank=True)
    last_lookup_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=16, choices=Status, blank=True, default="")
    last_error = models.TextField(blank=True, default="")

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(pk=1), name="single_fingerbank_state")]

    @override
    def __str__(self) -> str:
        return f"Fingerbank state ({self.last_status or 'idle'})"


class UpdateCheckState(models.Model):
    """A single row (pk 1) recording the latest GitHub/GHCR version check.

    ``status`` and the fields after it up to ``checked_at`` are the last good
    result for ``running_sha``; ``last_error`` is set when the latest attempt
    (``attempted_at``) failed.
    """

    class Status(models.TextChoices):
        UP_TO_DATE = "up_to_date", "Up to date"
        UPDATE_AVAILABLE = "update_available", "Update available"
        IMAGE_PENDING = "image_pending", "Image pending"
        DIVERGED = "diverged", "Not on master"

    status = models.CharField(max_length=24, choices=Status, blank=True, default="")
    running_sha = models.CharField(max_length=40, blank=True, default="")
    target_sha = models.CharField(max_length=40, blank=True, default="")
    ahead_by = models.PositiveIntegerField(default=0)
    image_available = models.BooleanField(default=False)
    checked_at = models.DateTimeField(null=True, blank=True)
    attempted_at = models.DateTimeField(null=True, blank=True)
    rate_limited_until = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True, default="")

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(pk=1), name="single_update_check_state")]

    @override
    def __str__(self) -> str:
        return f"Update check state ({self.status or 'idle'})"


class CastStatus(models.Model):
    """Current playback status of a Google Cast interface, overwritten on each poll.

    Titles, subtitles and content IDs are cleared whenever playback stops or the device
    becomes unreachable; viewing history is kept separately in ``Activity``.
    """

    class PlayerState(models.TextChoices):
        PLAYING = "PLAYING", "Playing"
        PAUSED = "PAUSED", "Paused"
        BUFFERING = "BUFFERING", "Buffering"
        IDLE = "IDLE", "Idle"
        UNKNOWN = "UNKNOWN", "Unknown"

    interface = models.OneToOneField(Interface, on_delete=models.CASCADE, related_name="cast_status")
    reachable = models.BooleanField(default=True)
    app_id = models.CharField(max_length=100, blank=True, default="")
    app_name = models.CharField(max_length=200, blank=True, default="")
    player_state = models.CharField(max_length=20, choices=PlayerState, default=PlayerState.UNKNOWN)
    # The media's content ID (for YouTube, the video ID), when the app reports one.
    content_id = models.CharField(max_length=500, blank=True, default="")
    title = models.CharField(max_length=500, blank=True, default="")
    subtitle = models.CharField(max_length=500, blank=True, default="")
    polled_at = models.DateTimeField(db_index=True)
    last_reachable_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=300, blank=True, default="")

    # Google Cast's built-in Backdrop / Ambient Mode screensaver app ID.
    BACKDROP_APP_ID = "E8C28D3C"
    _QUIET_APP_NAMES = frozenset({"", "backdrop", "ambient mode"})
    _ACTIVE_PLAYER_STATES = frozenset({PlayerState.PLAYING, PlayerState.PAUSED, PlayerState.BUFFERING})

    class Meta:
        verbose_name_plural = "cast statuses"

    @staticmethod
    def is_quiet(app_id: str, app_name: str, player_state: str) -> bool:
        """Whether a Cast status is idle or showing a screensaver rather than active playback."""
        if app_id.strip().upper() == CastStatus.BACKDROP_APP_ID:
            return True
        if app_name.strip().casefold() in CastStatus._QUIET_APP_NAMES:
            return True
        return player_state.strip().upper() not in CastStatus._ACTIVE_PLAYER_STATES

    @override
    def __str__(self) -> str:
        if not self.reachable:
            return f"{self.interface} (unreachable)"
        state = self.get_player_state_display()
        app = self.app_name or "idle"
        return f"{self.interface}: {app} ({state})"


class Activity(models.Model):
    """An interval of activity on a device (Cast playback, ActivityWatch, etc.)."""

    class Source(models.TextChoices):
        CAST = "cast", "Cast"
        AW = "aw", "ActivityWatch"

    class Attribution(models.TextChoices):
        OWNER = "owner", "Owner"
        UNKNOWN = "unknown", "Unknown"

    class AttributedBy(models.TextChoices):
        HUMAN = "human", "Human"
        AI = "ai", "AI"
        RULE = "rule", "Rule"

    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="activities")
    source = models.CharField(max_length=20, choices=Source)
    # Cast app name (or app_id fallback); OS user + bucket for ActivityWatch.
    subject = models.CharField(max_length=200, blank=True, default="")
    start = models.DateTimeField()
    end = models.DateTimeField(null=True, blank=True)
    data = models.JSONField(default=dict, blank=True)
    # Optional upsert key from the source (e.g. ActivityWatch event id); NULL for Cast.
    source_key = models.CharField(max_length=200, null=True, blank=True)
    attributed_to = models.ForeignKey(
        Owner,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="attributed_activities",
        limit_choices_to={"kind__in": [Owner.Kind.PERSON, Owner.Kind.HOUSEHOLD]},
    )
    attribution = models.CharField(max_length=16, choices=Attribution, null=True, blank=True, default=None)
    attributed_by = models.CharField(max_length=16, choices=AttributedBy, null=True, blank=True, default=None)
    attributed_at = models.DateTimeField(null=True, blank=True)
    attribution_note = models.JSONField(null=True, blank=True, default=None)

    class Meta:
        verbose_name_plural = "activities"
        indexes = [
            models.Index(fields=["device", "start"]),
            models.Index(fields=["source", "subject", "start"]),
            models.Index(fields=["attribution", "start"]),
            models.Index(fields=["attributed_to", "start"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["device", "source", "subject", "source_key"],
                condition=models.Q(source_key__isnull=False),
                name="unique_activity_source_key",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(
                        attribution__isnull=True,
                        attributed_to__isnull=True,
                        attributed_by__isnull=True,
                        attributed_at__isnull=True,
                        attribution_note__isnull=True,
                    )
                    | models.Q(
                        attribution__isnull=False,
                        attribution="owner",
                        attributed_to__isnull=False,
                        attributed_by__isnull=False,
                        attributed_by__in=["human", "ai", "rule"],
                        attributed_at__isnull=False,
                    )
                    | models.Q(
                        attribution__isnull=False,
                        attribution="unknown",
                        attributed_to__isnull=True,
                        attributed_by__isnull=False,
                        attributed_by__in=["human", "ai", "rule"],
                        attributed_at__isnull=False,
                    )
                ),
                name="activity_attribution_consistent",
            ),
        ]

    @override
    def clean(self) -> None:
        super().clean()
        errors: dict[str, str] = {}
        any_set = any(
            value is not None
            for value in (
                self.attribution,
                self.attributed_to_id,
                self.attributed_by,
                self.attributed_at,
                self.attribution_note,
            )
        )
        if not any_set:
            return
        if self.attribution not in self.Attribution.values:
            errors["attribution"] = "required with attribution fields"
        if self.attributed_by not in self.AttributedBy.values:
            errors["attributed_by"] = "required with attribution fields"
        if self.attributed_at is None:
            errors["attributed_at"] = "required with attribution fields"
        if self.attribution == self.Attribution.OWNER:
            if self.attributed_to_id is None:
                errors["attributed_to"] = "required when attribution is owner"
        elif self.attribution == self.Attribution.UNKNOWN and self.attributed_to_id is not None:
            errors["attributed_to"] = "must be empty when attribution is unknown"
        if self.attributed_to_id is not None:
            owner = self.attributed_to
            if owner is not None and owner.kind not in (Owner.Kind.PERSON, Owner.Kind.HOUSEHOLD):
                errors["attributed_to"] = "must be a person or household"
        if errors:
            raise ValidationError(errors)

    def attribute_to(
        self,
        owner: Owner | None,
        *,
        by: str,
        at: datetime | None = None,
        note: dict[str, Any] | None = None,
    ) -> None:
        """Populate attribution fields for ``owner`` (or ``unknown`` when ``owner`` is ``None``)."""
        if by not in self.AttributedBy.values:
            raise ValidationError({"attributed_by": f"invalid attribution method: {by!r}"})
        if owner is not None and owner.kind not in (Owner.Kind.PERSON, Owner.Kind.HOUSEHOLD):
            raise ValidationError({"attributed_to": "must be a person or household"})
        self.attributed_to = owner
        self.attribution = self.Attribution.OWNER if owner is not None else self.Attribution.UNKNOWN
        self.attributed_by = by
        self.attributed_at = at if at is not None else timezone.now()
        self.attribution_note = note

    def clear_attribution(self) -> None:
        """Reset all attribution fields to ``None``."""
        self.attributed_to = None
        self.attribution = None
        self.attributed_by = None
        self.attributed_at = None
        self.attribution_note = None

    def duration(self, now: datetime | None = None) -> timedelta:
        """How long the interval lasted, or elapsed time while still open."""
        end = self.end if self.end is not None else (now or timezone.now())
        return max(timedelta(0), end - self.start)

    def duration_label(self, now: datetime | None = None) -> str:
        """The duration for display, marked while the interval is still open."""
        label = format_duration(self.duration(now), whole_seconds=True)
        if self.end is None:
            return f"{label} (ongoing)"
        return label

    def _data_str(self, key: str) -> str:
        value = self.data.get(key) if isinstance(self.data, dict) else None
        return value.strip() if isinstance(value, str) else ""

    @property
    def state(self) -> str:
        """Cast player state (``PLAYING``, ``PAUSED``, ...) or ActivityWatch AFK status; else empty."""
        return self._data_str("player_state" if self.source == self.Source.CAST else "status")

    def state_label(self) -> str:
        state = self.state
        if self.source == self.Source.CAST and state in CastStatus.PlayerState.values:
            return str(CastStatus.PlayerState(state).label)
        return state

    def detail(self) -> str:
        """Cast title, or ActivityWatch "app: title"."""
        title = self._data_str("title")
        if self.source == self.Source.CAST:
            return title
        app = self._data_str("app")
        return f"{app}: {title}" if app and title else title or app

    # YouTube's own app and SmartTube, a third-party YouTube player for Android TV.
    _YOUTUBE_APP_NAMES = ("youtube", "smarttube")
    _YOUTUBE_VIDEO_ID = re.compile(r"[A-Za-z0-9_-]{11}")

    def youtube_url(self) -> str | None:
        """The YouTube video a Cast activity played, when a YouTube player reported its video ID."""
        if self.source != self.Source.CAST:
            return None
        app_name = self._data_str("app_name").casefold()
        content_id = self._data_str("content_id")
        if not any(name in app_name for name in self._YOUTUBE_APP_NAMES):
            return None
        if not self._YOUTUBE_VIDEO_ID.fullmatch(content_id):
            return None
        return f"https://www.youtube.com/watch?v={content_id}"

    @override
    def __str__(self) -> str:
        subject = f" {self.subject}" if self.subject else ""
        return f"{self.device} [{self.source}]{subject} at {self.start:%Y-%m-%d %H:%M:%S}"


class ActivityWatchTarget(models.Model):
    """An ActivityWatch server on a desktop, pulled over SSH (``sources/activitywatch.py``).

    One per OS user: ActivityWatch bucket ids carry the hostname but no user, so
    each user's server has a port of its own. The collector writes the ``last_*``
    fields after each pull.
    """

    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="activitywatch_targets")
    os_user = models.CharField("OS user", max_length=100)
    owner = models.ForeignKey(
        Owner,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="activitywatch_targets",
        limit_choices_to={"kind": Owner.Kind.PERSON},
        help_text="Person who uses this OS account; their ActivityWatch activities are attributed to them.",
    )
    port = models.PositiveIntegerField(
        default=5601, validators=[MinValueValidator(1), MaxValueValidator(65535)], help_text="On 127.0.0.1."
    )
    ssh_user = models.CharField("SSH user", max_length=32, default="netrecon-aw")
    api_key = models.CharField("API key", max_length=200, help_text="Printed by aw_setup.py.")
    enabled = models.BooleanField(default=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=300, blank=True, default="")
    # Ends of the newest window event, and of the newest one with a title.
    last_window_at = models.DateTimeField(null=True, blank=True)
    last_titled_window_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "ActivityWatch target"

    @override
    def clean(self) -> None:
        super().clean()
        if self.owner is not None and self.owner.kind != Owner.Kind.PERSON:
            raise ValidationError({"owner": "must be a person"})

    @override
    def __str__(self) -> str:
        return f"{self.os_user}@{self.device} (port {self.port})"


class UpgradeRun(models.Model):
    """Completed host upgrade runs recorded from ``status.json``, used to derive the down timeout."""

    class Status(models.TextChoices):
        OK = "ok", "OK"
        FAILED = "failed", "Failed"

    started_at = models.DateTimeField(unique=True)
    finished_at = models.DateTimeField()
    duration_seconds = models.FloatField()
    status = models.CharField(max_length=16, choices=Status.choices)
    from_sha = models.CharField(max_length=40, blank=True, default="")
    to_sha = models.CharField(max_length=40, blank=True, default="")
    exit_code = models.IntegerField(null=True, blank=True)
    # The run's phases in order, as [{"name": ..., "seconds": ...}], seconds null if the run was cut short.
    phases = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at"]
        indexes = [models.Index(fields=["-started_at"])]

    @override
    def __str__(self) -> str:
        return f"{self.status} at {self.started_at:%Y-%m-%d %H:%M:%S} ({self.duration_seconds:.1f}s)"


class AiUsageTarget(models.Model):
    """An AI coding CLI signed in as an OS user on a device, polled over SSH (``sources/ai_usage.py``).

    netrecon's key runs ``netrecon-ai-usage`` as ``os_user`` (``install/ai_usage_setup.py``).
    The collector writes the ``last_*`` fields after each poll.
    """

    class Tool(models.TextChoices):
        CLAUDE = "claude", "Claude Code"
        AGY = "agy", "Antigravity"
        CODEX = "codex", "Codex"

    device = models.ForeignKey(Device, on_delete=models.CASCADE, related_name="ai_usage_targets")
    os_user = models.CharField("OS user", max_length=32, help_text="Also the SSH user.")
    tool = models.CharField(max_length=20, choices=Tool)
    enabled = models.BooleanField(default=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=300, blank=True, default="")

    class Meta:
        verbose_name = "AI usage target"
        constraints = [
            models.UniqueConstraint(fields=["device", "os_user", "tool"], name="unique_ai_usage_target"),
        ]

    @override
    def __str__(self) -> str:
        return f"{self.get_tool_display()} {self.os_user}@{self.device}"


class AiUsageSample(models.Model):
    """One successful poll of an ``AiUsageTarget``: the CLI's version and login, with its limits."""

    target = models.ForeignKey(AiUsageTarget, on_delete=models.CASCADE, related_name="samples")
    taken_at = models.DateTimeField()
    cli_version = models.CharField("CLI version", max_length=100, blank=True, default="")
    lifetime_tokens = models.PositiveBigIntegerField(null=True, blank=True)
    email = models.CharField(max_length=254, blank=True, default="")
    org_id = models.CharField("org id", max_length=100, blank=True, default="")
    org_name = models.CharField("org name", max_length=200, blank=True, default="")
    plan = models.CharField(max_length=100, blank=True, default="")
    login_expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "AI usage sample"
        ordering = ["-taken_at", "-pk"]
        indexes = [models.Index(fields=["target", "-taken_at"])]

    @override
    def __str__(self) -> str:
        return f"{self.target} at {self.taken_at:%Y-%m-%d %H:%M:%S}"


class AiUsageLimit(models.Model):
    """One usage limit in a sample, such as Claude's ``five_hour`` or Antigravity's ``gemini-weekly``."""

    sample = models.ForeignKey(AiUsageSample, on_delete=models.CASCADE, related_name="limits")
    key = models.CharField(max_length=100)
    group = models.CharField(max_length=200, blank=True, default="")
    name = models.CharField(max_length=200, blank=True, default="")
    # 0 to 1, or more once a limit is exceeded.
    used_fraction = models.FloatField()
    # As the tool reported it (Claude's jitters by fractions of a second between polls).
    resets_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "AI usage limit"
        ordering = ["sample", "key"]
        constraints = [models.UniqueConstraint(fields=["sample", "key"], name="unique_ai_usage_limit")]

    @override
    def __str__(self) -> str:
        return f"{self.key}: {self.used_fraction:.1%}"


class AiUsageLimitPreference(models.Model):
    """How the AI usage page shows one limit of a tool, for every target of that tool."""

    tool = models.CharField(max_length=20, choices=AiUsageTarget.Tool)
    key = models.CharField(max_length=100, help_text="The limit's key, such as gemini-weekly.")
    hidden = models.BooleanField(default=False)

    class Meta:
        verbose_name = "AI usage limit preference"
        ordering = ["tool", "key"]
        constraints = [models.UniqueConstraint(fields=["tool", "key"], name="unique_ai_usage_limit_preference")]

    @override
    def __str__(self) -> str:
        return f"{self.get_tool_display()} {self.key}"


class AdbTarget(models.Model):
    """An Android device that lets netrecon's adb key in, checked by ``sources/adb.py``.

    The collector writes ``serial``, if it's blank, and the fields after ``enabled``.
    """

    class Transport(models.TextChoices):
        TLS = "tls", "Wireless debugging (Android 11+)"
        TCP = "tcp", "Network debugging (port 5555)"

    device = models.OneToOneField(Device, on_delete=models.CASCADE, related_name="adb_target")
    transport = models.CharField(max_length=10, choices=Transport)
    serial = models.CharField(
        max_length=200, blank=True, default="", help_text="Filled in by the first check; later checks must match it."
    )
    enabled = models.BooleanField(default=True)
    last_attempt_at = models.DateTimeField(null=True, blank=True)
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_error = models.CharField(max_length=300, blank=True, default="")
    consecutive_failures = models.PositiveIntegerField(default=0)

    class Meta:
        verbose_name = "adb target"

    @override
    def __str__(self) -> str:
        return f"{self.device} ({self.transport})"


class AdbRequest(models.Model):
    """What the Android page asks the collector to do over adb (see ``sources/adb_pair.py``).

    Only the latest is kept: making a new one deletes those that have finished.
    """

    class Kind(models.TextChoices):
        FIND = "find", "Find devices"
        PAIR = "pair", "Pair"
        CONNECT = "connect", "Connect"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        OK = "ok", "OK"
        FAILED = "failed", "Failed"

    ACTIVE = (Status.PENDING, Status.RUNNING)

    kind = models.CharField(max_length=10, choices=Kind)
    address = models.GenericIPAddressField(null=True, blank=True)
    # Where the device listens for the pairing code.
    port = models.PositiveIntegerField(null=True, blank=True)
    # Cleared as soon as the collector picks the request up.
    code = models.CharField(max_length=6, blank=True, default="")
    status = models.CharField(max_length=10, choices=Status, default=Status.PENDING)
    message = models.CharField(max_length=300, blank=True, default="")
    # The ``[address, port]`` pairs that FIND found showing a pairing code.
    found = models.JSONField(default=list, blank=True)
    requested_by = models.CharField(max_length=150, blank=True, default="")
    created = models.DateTimeField(default=timezone.now)
    finished = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "adb request"

    @override
    def __str__(self) -> str:
        return f"{self.kind}: {self.status}"

    @property
    def is_active(self) -> bool:
        return self.status in self.ACTIVE


class MergeDismissal(models.Model):
    """Digest of sorted device IDs and their shared identifying values."""

    digest = models.CharField(max_length=64, primary_key=True)
    dismissed_at = models.DateTimeField(default=timezone.now)


def _validate_snmp_user(value: str) -> None:
    if problem := snmp_setup.user_problem(value):
        raise ValidationError(f"The user name {problem}.")


def _validate_snmp_passphrase(value: str) -> None:
    if problem := snmp_setup.passphrase_problem(value):
        raise ValidationError(f"The passphrase {problem}.")


class SnmpCredentials(models.Model):
    """A single row (pk 1): the SNMPv3 user that ``netrecon-snmp setup`` creates on machines.

    ``netrecon-snmp`` fetches it with ``manage.py snmp_credentials`` when it isn't
    given the passphrases.
    """

    user = models.CharField(max_length=32, default="netrecon", validators=[_validate_snmp_user])
    auth_passphrase = models.CharField(
        "authentication passphrase",
        max_length=200,
        validators=[_validate_snmp_passphrase],
        help_text="For SHA authentication.",
    )
    priv_passphrase = models.CharField(
        "privacy passphrase", max_length=200, validators=[_validate_snmp_passphrase], help_text="For AES privacy."
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = verbose_name_plural = "SNMPv3 credentials"
        constraints = [models.CheckConstraint(condition=models.Q(pk=1), name="single_snmp_credentials")]

    @override
    def save(self, *args: Any, **kwargs: Any) -> None:
        self.pk = 1
        super().save(*args, **kwargs)

    @override
    def __str__(self) -> str:
        return f"SNMPv3 user {self.user}"
