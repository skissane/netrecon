import re
from datetime import date, datetime, timedelta
from functools import lru_cache
from typing import overload

from django.db import transaction
from holidays import country_holidays
from icalendar import Calendar

from netrecon.core.models import Jurisdiction, School, SchoolTerm


@lru_cache(maxsize=64)
def _holidays(code: str, year: int) -> frozenset[date]:
    return frozenset(country_holidays("AU", subdiv=code, years=year))


@overload
def is_school_day(day: date, *, jurisdiction: str = "NSW", default: bool = True) -> bool: ...


@overload
def is_school_day(day: date, *, jurisdiction: str = "NSW", default: None) -> bool | None: ...


def is_school_day(day: date, *, jurisdiction: str = "NSW", default: bool | None = True) -> bool | None:
    """Classify a local date. Only weekdays without a calendar can use the fallback."""
    if isinstance(day, datetime):
        raise TypeError("Pass a local date to is_school_day, not a datetime")
    if day.weekday() >= 5 or day in _holidays(jurisdiction, day.year):
        return False
    terms = SchoolTerm.objects.filter(jurisdiction__code=jurisdiction, year=day.year)
    ranges = list(terms.values_list("start_date", "end_date"))
    if not ranges:
        return default
    return any(start <= day <= end for start, end in ranges)


@overload
def is_school_day_for(school: School, day: date, *, default: bool = True) -> bool: ...


@overload
def is_school_day_for(school: School, day: date, *, default: None) -> bool | None: ...


def is_school_day_for(school: School, day: date, *, default: bool | None = True) -> bool | None:
    """Classify a local date with the school's calendar, which is its jurisdiction's for now."""
    return is_school_day(day, jurisdiction=school.jurisdiction.code, default=default)


_WEEK = re.compile(r"Term ([1-4]) Week ([1-9]\d*) \(([1-9]\d*) Wk Term\)")


def parse_terms(data: bytes) -> dict[int, tuple[date, date]]:
    """Read one complete NSW calendar, converting exclusive ICS ends to inclusive dates."""
    weeks: dict[tuple[int, int], tuple[date, date]] = {}
    counts: dict[int, int] = {}
    for event in Calendar.from_ical(data).events:
        match = _WEEK.fullmatch(str(event.get("SUMMARY", "")))
        if not match:
            continue
        term, week, count = map(int, match.groups())
        start, end = event.start, event.end
        if type(start) is not date or type(end) is not date or not 0 < (end - start).days <= 7:
            raise ValueError("Expected an all-day school week")
        if not week <= count <= 53 or counts.setdefault(term, count) != count or (term, week) in weeks:
            raise ValueError("Inconsistent school week numbering")
        weeks[term, week] = start, end - timedelta(days=1)

    if counts.keys() != {1, 2, 3, 4} or len(weeks) != sum(counts.values()):
        raise ValueError("Expected four complete school terms")
    year = weeks[1, 1][0].year
    previous = date.min
    for key in sorted(weeks):
        start, end = weeks[key]
        if start <= previous or start.year != year or end.year != year:
            raise ValueError("Expected ordered, non-overlapping weeks in one year")
        previous = end
    return {term: (weeks[term, 1][0], weeks[term, count][1]) for term, count in counts.items()}


def import_school_terms(data: bytes, jurisdiction: str = "NSW") -> int:
    return save_school_terms(parse_terms(data), jurisdiction)


def save_school_terms(terms: dict[int, tuple[date, date]], jurisdiction: str) -> int:
    year = terms[1][0].year
    with transaction.atomic():
        region = Jurisdiction.objects.get(code=jurisdiction)
        for number, (start, end) in terms.items():
            SchoolTerm.objects.update_or_create(
                jurisdiction=region, year=year, term=number, defaults={"start_date": start, "end_date": end}
            )
    return year
