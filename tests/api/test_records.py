"""Read the same records by token through both collection and detail endpoints."""

from collections.abc import Collection
from datetime import date, timedelta
from typing import Any

import pytest
from django.contrib.auth.models import User
from django.db.models import Model
from django.test import Client
from django.utils import timezone
from pytest_django import DjangoAssertNumQueries

from netrecon.core import api_tokens
from netrecon.core.models import Jurisdiction, School, SchoolTerm
from netrecon.inventory import models
from tests.inventory.factories import T0, make_interface

pytestmark = pytest.mark.django_db
SECRET = "private-marker"
SHOWN = "shown-marker"
LATER = T0 + timedelta(hours=1)
# Filter values that match none of the rows the tests make.
_MISSES = {"since": "2100-01-01T00:00:00Z", "seen_since": "2100-01-01T00:00:00Z", "before": "2000-01-01T00:00:00Z"}


@pytest.fixture
def reader(client: Client) -> Client:
    user = User.objects.create_superuser("reader")
    _, token = api_tokens.create_token(user, "cli", scope="read", expires_at=timezone.now() + timedelta(days=1))
    client.defaults["HTTP_AUTHORIZATION"] = f"Bearer {token}"
    return client


def _miss(name: str, value: str | int) -> str | int:
    if name in _MISSES:
        return _MISSES[name]
    if isinstance(value, int):
        return 0
    return {"true": "false", "false": "true"}.get(value, "no-match")


def check(
    client: Client, resource: str, row: Model, *, always_match: Collection[str] = (), **filters: str | int
) -> dict[str, Any]:
    """Read ``row`` by ID, then list it with ``filters``, and with each filter but those in
    ``always_match`` changed so that nothing matches."""
    url = f"/api/v1/{resource}"
    detail = client.get(f"{url}/{row.pk}")
    assert detail.status_code == 200
    assert SECRET.encode() not in detail.content
    item: dict[str, Any] = detail.json()
    assert item["id"] == row.pk
    assert client.get(url, filters).json() == {"count": 1, "items": [item]}
    assert client.get(url, {**filters, "offset": 2}).json() == {"count": 1, "items": []}
    for name, value in filters.items():
        if name in always_match:
            continue
        # Changing one bound of a window alone could put it before the other.
        others = {key: other for key, other in filters.items() if key not in {"since", "before"} - {name}}
        assert client.get(url, {**others, name: _miss(name, value)}).json() == {"count": 0, "items": []}, name
    return item


def test_calendar(reader: Client) -> None:
    region = Jurisdiction.objects.create(code="WA", name="Western Australia")
    school = School.objects.create(name="Example", jurisdiction=region, time_zone="Australia/Perth")
    term = SchoolTerm.objects.create(
        jurisdiction=region, year=2026, term=4, start_date=date(2026, 10, 1), end_date=date(2026, 12, 31)
    )
    assert check(reader, "jurisdictions", region, code="WA")["name"] == region.name
    hours = check(reader, "schools", school, jurisdiction_id=region.pk)
    assert (hours["time_zone"], hours["start_time"]) == ("Australia/Perth", "09:00:00")
    assert check(reader, "school-terms", term, jurisdiction_id=region.pk, year=2026, term=4)["end_date"] == "2026-12-31"


def test_observations(reader: Client) -> None:
    interface = make_interface()
    fact = models.Fact.objects.create(
        interface=interface, source="dns", key="name", value=SHOWN, first_seen=T0, last_seen=T0
    )
    item = check(
        reader,
        "facts",
        fact,
        device_id=interface.device_id,
        interface_id=interface.pk,
        source="dns",
        key="name",
        seen_since=T0.isoformat(),
    )
    assert item["value"] == SHOWN
    event = models.Event.objects.create(kind="collector_error", created=T0, detail=SHOWN)
    item = check(reader, "events", event, acknowledged="false", kind=event.kind, before=LATER.isoformat())
    assert (item["device_id"], item["detail"]) == (None, SHOWN)
    scan = models.ScanRequest.objects.create(
        source="dns", target="192.0.2.1", created=T0, requested_by=SECRET, result_summary=SECRET
    )
    item = check(reader, "scan-requests", scan, status="pending", source="dns", since=T0.isoformat())
    assert (item["interface_id"], item["target"]) == (None, "192.0.2.1")


def test_scans(admin_client: Client, django_assert_num_queries: DjangoAssertNumQueries) -> None:
    first = make_interface()
    second = make_interface("02:00:5e:00:00:02")
    run = models.ScanRun.objects.create(source="dns", started=T0, error=SECRET, raw_output=SECRET.encode())
    run.interfaces.add(second, first)
    item = check(
        admin_client, "scan-runs", run, interface_id=second.pk, source="dns", status="running", since=T0.isoformat()
    )
    assert item["interfaces"] == [first.pk, second.pk]
    models.ScanRun.objects.create(source="dns", started=T0).interfaces.add(first)
    # Session, user, runs, interfaces and count.
    with django_assert_num_queries(5):
        assert admin_client.get("/api/v1/scan-runs").json()["count"] == 2


def test_activity(reader: Client) -> None:
    interface = make_interface()
    device = interface.device
    ongoing = models.Activity.objects.create(
        device=device,
        source="aw",
        start=T0,
        subject=SHOWN,
        data={"url": SHOWN},
        attribution="unknown",
        attributed_by="rule",
        attributed_at=T0,
        attribution_note={"reason": SECRET},
    )
    models.Activity.objects.create(device=device, source="aw", start=T0 - timedelta(hours=1), end=T0)
    models.Activity.objects.create(device=device, source="aw", start=LATER)
    # An ongoing activity overlaps every window that ends after it starts.
    item = check(
        reader,
        "activities",
        ongoing,
        always_match={"since"},
        device_id=device.pk,
        source="aw",
        since=T0.isoformat(),
        before=LATER.isoformat(),
    )
    assert item["end"] is item["attributed_to_id"] is None
    assert (item["subject"], item["data"]) == (SHOWN, {"url": SHOWN})
    aw = models.ActivityWatchTarget.objects.create(device=device, api_key=SECRET, os_user=SECRET, enabled=False)
    item = check(reader, "activitywatch-targets", aw, device_id=device.pk, enabled="false")
    assert item["last_success_at"] is None
    adb = models.AdbTarget.objects.create(device=device, transport="tls", serial=SECRET)
    check(reader, "adb-targets", adb, transport="tls", device_id=device.pk)
    cast = models.CastStatus.objects.create(
        interface=interface, polled_at=T0, reachable=False, content_id=SECRET, title=SHOWN
    )
    item = check(reader, "cast-statuses", cast, device_id=device.pk, interface_id=interface.pk, reachable="false")
    assert item["title"] == SHOWN


def test_usage(reader: Client) -> None:
    device = make_interface().device
    target = models.AiUsageTarget.objects.create(device=device, tool="codex", os_user=SECRET, last_error=SECRET)
    sample = models.AiUsageSample.objects.create(target=target, taken_at=T0, email=SECRET, org_name=SECRET)
    limit = models.AiUsageLimit.objects.create(sample=sample, key="weekly", used_fraction=0.25)
    check(reader, "ai-usage-targets", target, device_id=device.pk, tool="codex", enabled="true")
    item = check(
        reader, "ai-usage-samples", sample, target_id=target.pk, device_id=device.pk, tool="codex", since=T0.isoformat()
    )
    assert item["lifetime_tokens"] is None
    assert (
        check(reader, "ai-usage-limits", limit, target_id=target.pk, sample_id=sample.pk, key="weekly")["used_fraction"]
        == 0.25
    )


def test_updates(reader: Client) -> None:
    state = models.UpdateCheckState.objects.create(checked_at=T0, attempted_at=LATER, last_error=SECRET)
    item = check(reader, "update-check-states", state)
    assert item["checked_at"] < item["attempted_at"]
    phase = {"name": "restart", "seconds": None}
    run = models.UpgradeRun.objects.create(
        started_at=T0, finished_at=LATER, duration_seconds=3600, status="failed", phases=[{**phase, "error": SECRET}]
    )
    assert check(reader, "upgrade-runs", run, status="failed", before=LATER.isoformat())["phases"] == [phase]


def test_filtered_pages(reader: Client) -> None:
    rows = [
        models.Event.objects.create(created=t, acknowledged=ack)
        for t, ack in [(T0, True), (T0, False), (LATER, False), (T0, False)]
    ]
    url = "/api/v1/events"
    for offset, row in enumerate([rows[1], rows[3]]):
        page = reader.get(
            url,
            dict(acknowledged="false", since=T0.isoformat(), before=LATER.isoformat(), limit="1", offset=str(offset)),
        ).json()
        assert page["count"] == 2
        assert [item["id"] for item in page["items"]] == [row.pk]
    for since in ("2026-01-01T00:00:00", T0.isoformat(), LATER.isoformat()):
        assert reader.get(url, {"since": since, "before": T0.isoformat()}).status_code == 422


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("/api/v1/events", "since"),
        ("/api/v1/events", "before"),
        ("/api/v1/facts", "seen_since"),
        ("/api/v1/devices", "seen_since"),
    ],
)
@pytest.mark.parametrize("value", ["9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00"])
def test_times_out_of_range_in_utc(reader: Client, url: str, name: str, value: str) -> None:
    assert reader.get(url, {name: value}).status_code == 422
