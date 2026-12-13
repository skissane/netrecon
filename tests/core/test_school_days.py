import sqlite3
from contextlib import closing
from datetime import date, datetime
from pathlib import Path
from typing import assert_type

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection

from netrecon.core.models import SchoolTerm
from netrecon.core.school_days import import_school_terms, is_school_day, parse_terms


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
        ("DTSTART;VALUE=DATE:20260127", "DTSTART:20260127T090000"),
        ("20260613", "20260616"),
        ("Week 2 (2 Wk Term)", "Week 2 (3 Wk Term)"),
        ("Term 4", "No term"),
        ("Week 2", "Week 1"),
        ("20260207", "20260202"),
        ("20260202", "20260130"),
        ("202610", "202710"),
    ],
)
def test_invalid_calendar(old: str, new: str) -> None:
    data = CALENDAR.replace(old, new).encode()
    with pytest.raises(ValueError):
        parse_terms(data)


def test_reject_datetime() -> None:
    holiday = datetime(2026, 1, 26, 9)
    with pytest.raises(TypeError, match="local date"):
        is_school_day(day=holiday)


@pytest.mark.django_db
def test_multiple_years() -> None:
    import_school_terms(CALENDAR.encode())
    import_school_terms(CALENDAR.replace("2026", "2027").encode())
    assert SchoolTerm.objects.count() == 8
    for year in (2026, 2027):
        day = date(year, 1, 28)
        assert assert_type(is_school_day(day=day), bool)
        assert assert_type(is_school_day(day, default=False), bool)
        assert assert_type(is_school_day(day, default=None), bool | None)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("start", "end", "field"),
    [
        (date(2025, 12, 31), date(2026, 2, 1), "start_date"),
        (date(2026, 2, 1), date(2027, 1, 1), "end_date"),
        (date(2026, 2, 2), date(2026, 2, 1), "end_date"),
    ],
)
def test_term_validation(start: date, end: date, field: str) -> None:
    import_school_terms(CALENDAR.encode())
    term = SchoolTerm.objects.get(term=1)
    term.full_clean()
    term.start_date = start
    term.end_date = end
    with pytest.raises(ValidationError) as error:
        term.full_clean()
    assert set(error.value.message_dict) == {field}


@pytest.mark.django_db
def test_standalone_sqlite() -> None:
    with connection.cursor() as cursor:
        cursor.execute("SELECT sql FROM sqlite_master WHERE name = 'core_schoolterm'")
        (schema,) = cursor.fetchone()
    with closing(sqlite3.connect(":memory:", isolation_level=None)) as db:
        db.execute(schema)
        db.execute("INSERT INTO core_schoolterm VALUES (1, 2026, 1, '2026-01-27', '2026-04-02', 1)")
        db.execute("UPDATE core_schoolterm SET start_date='2026-01-28'")
        for start, end in [("2025-12-31", "2026-04-02"), ("2026-01-27", "2027-01-01"), ("2026-04-03", "2026-04-02")]:
            with pytest.raises(sqlite3.IntegrityError, match="valid_term_dates"):
                db.execute("UPDATE core_schoolterm SET start_date=?, end_date=?", (start, end))
        db.execute("VACUUM")
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
