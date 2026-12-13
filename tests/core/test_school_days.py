from datetime import date
from pathlib import Path

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from netrecon.core.models import SchoolTerm
from netrecon.core.school_days import is_school_day, parse_terms


def event(summary: str, start: str, end: str) -> str:
    return (
        f"BEGIN:VEVENT\r\nSUMMARY;LANGUAGE=en-us:{summary}\r\n"
        f"DTSTART;VALUE=DATE:{start}\r\nDTEND;VALUE=DATE:{end}\r\nEND:VEVENT\r\n"
    )


CALENDAR = (
    "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n"
    + event("Term 1 Week 2 (2 Wk Term)", "20260202", "20260207")
    + event("Term 1 Week 1 (2 Wk Term)", "20260127", "20260131")
    + event("School Development Day (E)", "20260127", "20260128")
    + event("Term 1 first day for students (E)", "20260202", "20260203")
    + event("Term 2 Week 1 (1 Wk Term)", "20260608", "20260613")
    + event("NAIDOC Week", "20260705", "20260712")
    + event("Term 3 Week 1 (1 Wk Term)", "20260720", "20260725")
    + event("Term 4 Week 1 (1 Wk Term)", "20261012", "20261017")
    + "END:VCALENDAR\r\n"
)


@pytest.mark.django_db
def test_import(tmp_path: Path) -> None:
    path = tmp_path / "terms.ics"
    path.write_bytes(CALENDAR.encode())
    call_command("import_school_terms", str(path))
    first = SchoolTerm.objects.get(term=1)
    assert str(first) == "NSW 2026 Term 1"
    assert first.start_date == date(2026, 1, 27)
    assert first.end_date == date(2026, 2, 6)
    assert is_school_day(first.start_date) is True
    assert is_school_day(first.end_date) is True
    assert is_school_day(date(2026, 1, 31)) is False
    assert is_school_day(date(2026, 6, 8)) is False
    assert is_school_day(date(2026, 7, 6), default=None) is False
    assert is_school_day(first.start_date, jurisdiction="VIC", default=None) is None

    path.write_bytes(CALENDAR.replace("20260207", "20260206").encode())
    call_command("import_school_terms", str(path))
    assert SchoolTerm.objects.count() == 4
    assert is_school_day(first.end_date) is False
    with pytest.raises(CommandError, match="Unknown jurisdiction"):
        call_command("import_school_terms", str(path), jurisdiction="VIC")
    path.write_bytes(b"invalid")
    with pytest.raises(CommandError, match="Cannot import"):
        call_command("import_school_terms", str(path))
    assert SchoolTerm.objects.count() == 4


@pytest.mark.django_db
def test_missing_calendar() -> None:
    day = date(2026, 2, 3)
    assert is_school_day(day) is True
    assert is_school_day(day, default=None) is None
    assert is_school_day(day, default=False) is False
    assert is_school_day(date(2026, 1, 26)) is False
    assert is_school_day(date(2026, 2, 1), default=None) is False


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("Term 4", "No term"),
        ("Week 2", "Week 1"),
        ("20260207", "20260202"),
        ("20260202", "20260130"),
        ("202610", "202710"),
    ],
)
def test_invalid_calendar(old: str, new: str) -> None:
    with pytest.raises(ValueError):
        parse_terms(CALENDAR.replace(old, new).encode())
