import pytest
from django.utils import timezone

from netrecon.collector import scans
from netrecon.inventory.models import ScanRun

pytestmark = pytest.mark.django_db


def test_recorded_ok() -> None:
    lines: list[str] = []
    with scans.recorded("test", timezone.now(), lines=lines) as scan:
        assert ScanRun.objects.get().status == ScanRun.Status.RUNNING
        lines += ["one", "two"]
        scan.observation_count = 2
    saved = ScanRun.objects.get()
    assert (saved.status, saved.error, saved.observation_count) == (ScanRun.Status.OK, "", 2)
    assert saved.get_raw_output() == "one\ntwo"
    assert saved.finished is not None


def test_recorded_errors_fail_the_run() -> None:
    errors: list[str] = []
    with scans.recorded("test", timezone.now(), lines=[], errors=errors):
        errors += ["a: no", "b: no"]
    saved = ScanRun.objects.get()
    assert (saved.status, saved.error) == (ScanRun.Status.FAILED, "a: no; b: no")


@pytest.mark.parametrize(("error", "message"), [(ValueError("broken"), "broken"), (ValueError(), "ValueError")])
def test_recorded_exception_fails_the_run(error: Exception, message: str) -> None:
    def fail() -> None:
        raise error

    lines: list[str] = []
    with scans.recorded("test", timezone.now(), lines=lines):
        lines.append("before")
        fail()
    saved = ScanRun.objects.get()
    assert (saved.status, saved.error, saved.get_raw_output()) == (ScanRun.Status.FAILED, message, "before")
