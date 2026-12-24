from datetime import date, time
from typing import override
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Cast, Substr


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
