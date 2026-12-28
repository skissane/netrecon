from collections.abc import Callable
from datetime import date, time
from typing import override
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.functions import Cast, Substr

from netrecon.cloudflare import published


class Jurisdiction(models.Model):
    code = models.CharField(
        max_length=3, unique=True, choices=[(s, s) for s in ("ACT", "NSW", "NT", "QLD", "SA", "TAS", "VIC", "WA")]
    )
    name = models.CharField(max_length=100)

    @override
    def __str__(self) -> str:
        return self.code


class SchoolTerm(models.Model):
    jurisdiction = models.ForeignKey(Jurisdiction, on_delete=models.PROTECT)
    year = models.PositiveSmallIntegerField()
    term = models.PositiveSmallIntegerField()
    start_date = models.DateField()
    end_date = models.DateField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["jurisdiction", "year", "term"], name="unique_school_term"),
            models.CheckConstraint(condition=models.Q(term__range=(1, 4)), name="valid_term_number"),
            models.CheckConstraint(
                # SQLite stores dates as ISO text. Keep this usable outside Django.
                condition=models.Q(start_date__lte=models.F("end_date"))
                & models.Q(year=Cast(Substr("start_date", 1, 4), models.IntegerField()))
                & models.Q(year=Cast(Substr("end_date", 1, 4), models.IntegerField())),
                name="valid_term_dates",
            ),
        ]

    @override
    def clean(self) -> None:
        super().clean()
        _validate_dates(self.year, self.start_date, self.end_date)

    @override
    def __str__(self) -> str:
        return f"{self.jurisdiction} {self.year} Term {self.term}"


def _validate_dates(year: object, start: object, end: object) -> None:
    # Django calls clean() even when individual fields failed conversion.
    errors = {}
    for field, value in (("start_date", start), ("end_date", end)):
        if isinstance(value, date) and isinstance(year, int) and value.year != year:
            errors[field] = f"Enter a date in {year}."
    if not errors and isinstance(start, date) and isinstance(end, date) and start > end:
        errors["end_date"] = "The term cannot end before it starts."
    if errors:
        raise ValidationError(errors)


def default_school_time_zone() -> str:
    return settings.TIME_ZONE


def validate_time_zone(value: str) -> None:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValidationError("Enter a valid IANA time zone.") from exc


class School(models.Model):
    """Daily hours are wall-clock times in the school's own time zone."""

    name = models.CharField(max_length=200)
    jurisdiction = models.ForeignKey(Jurisdiction, on_delete=models.PROTECT, related_name="schools")
    time_zone = models.CharField(max_length=100, default=default_school_time_zone, validators=[validate_time_zone])
    start_time = models.TimeField(default=time(9))
    end_time = models.TimeField(default=time(14))

    class Meta:
        ordering = ["name"]
        constraints = [
            models.CheckConstraint(condition=models.Q(end_time__gt=models.F("start_time")), name="valid_school_hours")
        ]

    @override
    def clean(self) -> None:
        super().clean()
        if None not in (self.start_time, self.end_time) and self.end_time <= self.start_time:
            raise ValidationError({"end_time": "End time must be after start time."})

    def get_terms(self, year: int) -> models.QuerySet[SchoolTerm]:
        """Resolve the school's calendar from its jurisdiction."""
        return SchoolTerm.objects.filter(jurisdiction=self.jurisdiction, year=year).order_by("term")

    @override
    def __str__(self) -> str:
        return f"{self.name} ({self.jurisdiction})"


class APIToken(models.Model):
    """A long-lived token for the REST API (see core/api_tokens.py).

    The token itself, a JWT, is shown once when it's created and never stored:
    this row records its ``jti``, so it can be revoked, and its scope, which
    the JWT also carries but this row decides.
    """

    class Scope(models.TextChoices):
        READ = "read", "Read only"
        READ_WRITE = "read-write", "Read and write"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="api_tokens")
    name = models.CharField(max_length=100, help_text="What the token is for.")
    jti = models.CharField(max_length=64, unique=True, editable=False)
    scope = models.CharField(max_length=20, choices=Scope, default=Scope.READ)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "-pk"]
        verbose_name = "API token"

    @override
    def __str__(self) -> str:
        return f"{self.name} ({self.user})"


def _nonblank_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


class PublishedApp(models.Model):
    """Another app on netrecon's host to put behind Cloudflare Access (issue #279).

    netrecon only stores these and reports drift: ``netrecon-cf``, run on a
    workstation, makes the changes. Disabling or deleting one changes nothing in
    Cloudflare.
    """

    name = models.CharField(
        max_length=100, unique=True, help_text="Also names the Access application, if a new one is created."
    )
    hostname = models.CharField(
        max_length=published.MAX_HOSTNAME,
        unique=True,
        help_text="Public hostname, e.g. app.example.com, under a domain in your Cloudflare account."
        " Its DNS record is created for you.",
    )
    port = models.PositiveIntegerField(
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
        help_text="The app's HTTP port on netrecon's host. If docker ps shows 8082->80, it's 8082.",
    )
    origin = models.CharField(
        "origin host",
        max_length=published.MAX_HOSTNAME,
        blank=True,
        help_text="Usually blank. Needed if cloudflared can't reach the app at localhost, e.g. from its own container.",
    )
    allowed_emails = models.TextField(help_text="Who Cloudflare Access lets in, one per line.")
    aud = models.CharField(
        "AUD",
        max_length=128,
        blank=True,
        help_text="The Access application's AUD tag, which the app checks Cloudflare's JWT against."
        " netrecon-cf apply fills it in if blank. Health flags a mismatch.",
    )
    service_token_names = models.TextField(
        "service tokens",
        blank=True,
        help_text="Access service tokens let in without a login, for scripts and other clients, by name, one per line."
        " netrecon-cf apply creates any that don't exist and saves their secrets on your workstation.",
    )
    enabled = models.BooleanField(
        default=True, help_text="netrecon-cf skips disabled apps, but doesn't remove them from Cloudflare."
    )

    class Meta:
        ordering = ["name"]

    @override
    def clean(self) -> None:
        super().clean()
        cleaners: dict[str, Callable[[str], str]] = {
            "name": published.clean_name,
            "hostname": published.clean_hostname,
            "origin": published.clean_origin,
            "aud": published.clean_aud,
            "allowed_emails": lambda value: "\n".join(published.clean_emails(_nonblank_lines(value))),
            "service_token_names": lambda value: "\n".join(published.clean_token_names(_nonblank_lines(value))),
        }
        errors = {}
        for field, cleaner in cleaners.items():
            # A blank field that needs a value already has its own error.
            if value := getattr(self, field):
                try:
                    setattr(self, field, cleaner(value))
                except published.AppError as e:
                    errors[field] = str(e)
        if self.hostname in settings.NETRECON_PUBLIC_HOSTS:
            errors["hostname"] = "netrecon's own hostname"
        if errors:
            raise ValidationError(errors)

    @property
    def emails(self) -> list[str]:
        return _nonblank_lines(self.allowed_emails)

    @property
    def service_tokens(self) -> list[str]:
        return _nonblank_lines(self.service_token_names)

    def as_app(self) -> published.App:
        return published.App(
            hostname=self.hostname,
            port=self.port,
            emails=tuple(self.emails),
            name=self.name,
            origin=self.origin,
            service_tokens=tuple(self.service_tokens),
            paths=tuple(published.TokenPath(p.path, p.aud) for p in self.token_paths.all()),
            aud=self.aud,
        )

    @override
    def __str__(self) -> str:
        return self.name


class PublishedAppPath(models.Model):
    """A path of a published app that only its service tokens reach (issue #296).

    It gets its own Access application, which lets in only the app's service
    tokens, and the hostname's application then lets in only its emails.
    """

    app = models.ForeignKey(PublishedApp, on_delete=models.CASCADE, related_name="token_paths")
    path = models.CharField(max_length=published.MAX_PATH + 1, help_text="e.g. /api/worker, and everything under it.")
    aud = models.CharField(
        "AUD",
        max_length=128,
        blank=True,
        help_text="The path's Access application's AUD tag. netrecon-cf apply fills it in if blank.",
    )

    class Meta:
        ordering = ["path"]
        verbose_name = "service token path"
        constraints = [models.UniqueConstraint(fields=["app", "path"], name="unique_published_app_path")]

    @override
    def clean(self) -> None:
        super().clean()
        errors = {}
        for field, cleaner in (("path", published.clean_path), ("aud", published.clean_aud)):
            if value := getattr(self, field):
                try:
                    setattr(self, field, cleaner(value))
                except published.AppError as e:
                    errors[field] = str(e)
        if errors:
            raise ValidationError(errors)

    @override
    def __str__(self) -> str:
        return self.path
