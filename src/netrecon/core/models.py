from typing import override

from django.db import models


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
                condition=models.Q(
                    start_date__lte=models.F("end_date"),
                    start_date__year=models.F("year"),
                    end_date__year=models.F("year"),
                ),
                name="valid_term_dates",
            ),
        ]

    @override
    def __str__(self) -> str:
        return f"{self.jurisdiction} {self.year} Term {self.term}"
