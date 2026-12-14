from datetime import date, time

import pytest
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import override_settings

from netrecon.core.admin import SchoolForm
from netrecon.core.models import Jurisdiction, School, SchoolTerm
from netrecon.core.school_days import is_school_day_for
from netrecon.inventory.models import Owner

pytestmark = pytest.mark.django_db


@pytest.fixture
def school() -> School:
    region = Jurisdiction.objects.create(code="VIC", name="Victoria")
    return School.objects.create(name="Example Primary", jurisdiction=region)


@override_settings(TIME_ZONE="Australia/Melbourne")
def test_defaults(school: School) -> None:
    new = School(name="Example", jurisdiction=school.jurisdiction)
    assert new.time_zone == "Australia/Melbourne"
    assert (new.start_time, new.end_time) == (time(9), time(14))
    assert str(new) == "Example (VIC)"
    assert "Australia/Melbourne" in SchoolForm(instance=new)["time_zone"].as_widget()


def test_local_hours(school: School) -> None:
    school.time_zone = "Australia/Sydney"
    school.start_time = time(8, 30)
    school.end_time = time(15)
    school.full_clean()
    school.time_zone = "Invalid/Zone"
    with pytest.raises(ValidationError, match="IANA"):
        school.full_clean()


@pytest.mark.parametrize("end", [time(9), time(8)])
def test_invalid_hours(school: School, end: time) -> None:
    school.end_time = end
    with pytest.raises(ValidationError, match="End time"):
        school.full_clean()
    with pytest.raises(IntegrityError), transaction.atomic():
        school.save()


@pytest.mark.parametrize("kind", [Owner.Kind.ROOM, Owner.Kind.HOUSEHOLD])
def test_only_people_can_enrol(school: School, kind: Owner.Kind) -> None:
    owner = Owner.objects.create(name="Example", school=school)
    owner.kind = kind
    with pytest.raises(ValidationError, match="Only a person"):
        owner.full_clean()
    with pytest.raises(IntegrityError), transaction.atomic():
        owner.save()
    owner.school = None
    owner.full_clean()
    owner.save()


def test_deletion(school: School) -> None:
    owner = Owner.objects.create(name="Example", school=school)
    with pytest.raises(ProtectedError):
        school.jurisdiction.delete()
    school.delete()
    owner.refresh_from_db()
    assert owner.school is None
    owner.full_clean()


def test_terms(school: School) -> None:
    other = Jurisdiction.objects.create(code="WA", name="Western Australia")
    for region in (other, school.jurisdiction):
        for year in (2026, 2027):
            SchoolTerm.objects.create(
                jurisdiction=region, year=year, term=1, start_date=date(year, 2, 1), end_date=date(year, 4, 1)
            )
    assert school.get_terms(2026).get().jurisdiction == school.jurisdiction


def test_is_school_day_for(school: School) -> None:
    SchoolTerm.objects.create(
        jurisdiction=school.jurisdiction, year=2026, term=1, start_date=date(2026, 2, 2), end_date=date(2026, 4, 2)
    )
    assert is_school_day_for(school, date(2026, 2, 3)) is True
    assert is_school_day_for(school, date(2026, 4, 7)) is False
    assert is_school_day_for(school, date(2027, 2, 3), default=None) is None
