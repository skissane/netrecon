from datetime import date
from typing import override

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
