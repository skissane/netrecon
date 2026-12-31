"""Read-only observations, collection targets and maintenance history."""

from datetime import UTC, datetime
from typing import Annotated, Any, Self

from django.db.models import Prefetch, Q, QuerySet
from django.http import HttpRequest
from django.shortcuts import get_object_or_404
from ninja import Query, Router, Schema
from pydantic import AfterValidator, AwareDatetime, field_validator, model_validator

from netrecon.api.pagination import Page, PageParams, paginate
from netrecon.inventory import models

router = Router(tags=["inventory"])


def _in_utc(value: datetime) -> datetime:
    try:
        return value.astimezone(UTC)
    except OverflowError:
        raise ValueError("out of range in UTC") from None


# A time with a time zone that's also within range in UTC, as the database stores it.
Instant = Annotated[AwareDatetime, AfterValidator(_in_utc)]


class Window(Schema):
    since: Instant | None = None
    before: Instant | None = None

    @model_validator(mode="after")
    def validate_bounds(self) -> Self:
        if self.since is not None and self.before is not None and self.since >= self.before:
            raise ValueError("since must precede before")
        return self


class TargetOut(Schema):
    id: int
    device_id: int
    enabled: bool
    last_attempt_at: datetime | None
    last_success_at: datetime | None


class PhaseOut(Schema):
    name: str
    seconds: float | None


def _runs() -> QuerySet[models.ScanRun]:
    interfaces = models.Interface.objects.only("pk").order_by("pk")
    return models.ScanRun.objects.defer("raw_output").prefetch_related(Prefetch("interfaces", queryset=interfaces))


def _activities(window: Window) -> QuerySet[models.Activity]:
    rows = models.Activity.objects.all()
    if window.since is not None:
        rows = rows.filter(Q(end__gt=window.since) | Q(end__isnull=True))
    if window.before is not None:
        rows = rows.filter(start__lt=window.before)
    return rows


class FactOut(Schema):
    id: int
    interface_id: int
    source: str
    key: str
    value: str
    first_seen: datetime
    last_seen: datetime


@router.get("/facts", response=Page[FactOut])
def list_facts(
    request: HttpRequest,
    page: Query[PageParams],
    device_id: int | None = None,
    interface_id: int | None = None,
    source: str | None = None,
    key: str | None = None,
    seen_since: Instant | None = None,
) -> Page[FactOut]:
    return paginate(
        models.Fact.objects.all(),
        page,
        FactOut,
        interface__device_id=device_id,
        interface_id=interface_id,
        source=source,
        key=key,
        last_seen__gte=seen_since,
    )


@router.get("/facts/{fact_id}", response=FactOut)
def get_fact(request: HttpRequest, fact_id: int) -> FactOut:
    return FactOut.model_validate(get_object_or_404(models.Fact.objects.all(), pk=fact_id))


class EventOut(Schema):
    id: int
    device_id: int | None
    interface_id: int | None
    kind: str
    detail: str
    created: datetime
    acknowledged: bool


@router.get("/events", response=Page[EventOut])
def list_events(
    request: HttpRequest,
    page: Query[PageParams],
    window: Query[Window],
    device_id: int | None = None,
    interface_id: int | None = None,
    kind: str | None = None,
    acknowledged: bool | None = None,
) -> Page[EventOut]:
    return paginate(
        models.Event.objects.all(),
        page,
        EventOut,
        device_id=device_id,
        interface_id=interface_id,
        kind=kind,
        acknowledged=acknowledged,
        created__gte=window.since,
        created__lt=window.before,
    )


@router.get("/events/{event_id}", response=EventOut)
def get_event(request: HttpRequest, event_id: int) -> EventOut:
    return EventOut.model_validate(get_object_or_404(models.Event.objects.all(), pk=event_id))


class ScanRequestOut(Schema):
    id: int
    device_id: int | None
    interface_id: int | None
    source: str
    target: str
    profile: str
    status: str
    created: datetime
    handled: datetime | None
    started: datetime | None
    finished: datetime | None
    outcome: str
    scan_run_id: int | None


@router.get("/scan-requests", response=Page[ScanRequestOut])
def list_scan_requests(
    request: HttpRequest,
    page: Query[PageParams],
    window: Query[Window],
    device_id: int | None = None,
    interface_id: int | None = None,
    source: str | None = None,
    status: str | None = None,
) -> Page[ScanRequestOut]:
    return paginate(
        models.ScanRequest.objects.all(),
        page,
        ScanRequestOut,
        device_id=device_id,
        interface_id=interface_id,
        source=source,
        status=status,
        created__gte=window.since,
        created__lt=window.before,
    )


@router.get("/scan-requests/{scan_request_id}", response=ScanRequestOut)
def get_scan_request(request: HttpRequest, scan_request_id: int) -> ScanRequestOut:
    return ScanRequestOut.model_validate(get_object_or_404(models.ScanRequest.objects.all(), pk=scan_request_id))


class ScanRunOut(Schema):
    id: int
    source: str
    started: datetime
    finished: datetime | None
    status: str
    observation_count: int
    new_interface_count: int
    interfaces: list[int]

    @field_validator("interfaces", mode="before")
    @classmethod
    def interface_ids(cls, value: object) -> object:
        # The run's prefetched interfaces, or their IDs when Ninja validates the item again to render it.
        if isinstance(value, list):
            return [item.pk if isinstance(item, models.Interface) else item for item in value]
        return value


@router.get("/scan-runs", response=Page[ScanRunOut])
def list_scan_runs(
    request: HttpRequest,
    page: Query[PageParams],
    window: Query[Window],
    source: str | None = None,
    status: str | None = None,
    interface_id: int | None = None,
) -> Page[ScanRunOut]:
    return paginate(
        _runs(),
        page,
        ScanRunOut,
        source=source,
        status=status,
        interfaces__pk=interface_id,
        started__gte=window.since,
        started__lt=window.before,
    )


@router.get("/scan-runs/{scan_run_id}", response=ScanRunOut)
def get_scan_run(request: HttpRequest, scan_run_id: int) -> ScanRunOut:
    return ScanRunOut.model_validate(get_object_or_404(_runs(), pk=scan_run_id))


class ActivityOut(Schema):
    id: int
    device_id: int
    source: str
    subject: str
    start: datetime
    end: datetime | None
    data: dict[str, Any]
    attributed_to_id: int | None
    attribution: str | None
    attributed_by: str | None
    attributed_at: datetime | None


@router.get("/activities", response=Page[ActivityOut])
def list_activities(
    request: HttpRequest,
    page: Query[PageParams],
    window: Query[Window],
    device_id: int | None = None,
    source: str | None = None,
    attributed_to_id: int | None = None,
) -> Page[ActivityOut]:
    return paginate(
        _activities(window), page, ActivityOut, device_id=device_id, source=source, attributed_to_id=attributed_to_id
    )


@router.get("/activities/{activity_id}", response=ActivityOut)
def get_activity(request: HttpRequest, activity_id: int) -> ActivityOut:
    return ActivityOut.model_validate(get_object_or_404(models.Activity.objects.all(), pk=activity_id))


class ActivityWatchTargetOut(TargetOut):
    owner_id: int | None
    port: int
    last_window_at: datetime | None
    last_titled_window_at: datetime | None


@router.get("/activitywatch-targets", response=Page[ActivityWatchTargetOut])
def list_activitywatch_targets(
    request: HttpRequest,
    page: Query[PageParams],
    device_id: int | None = None,
    owner_id: int | None = None,
    enabled: bool | None = None,
) -> Page[ActivityWatchTargetOut]:
    return paginate(
        models.ActivityWatchTarget.objects.all(),
        page,
        ActivityWatchTargetOut,
        device_id=device_id,
        owner_id=owner_id,
        enabled=enabled,
    )


@router.get("/activitywatch-targets/{activity_watch_target_id}", response=ActivityWatchTargetOut)
def get_activity_watch_target(request: HttpRequest, activity_watch_target_id: int) -> ActivityWatchTargetOut:
    return ActivityWatchTargetOut.model_validate(
        get_object_or_404(models.ActivityWatchTarget.objects.all(), pk=activity_watch_target_id)
    )


class AdbTargetOut(TargetOut):
    transport: str
    consecutive_failures: int


@router.get("/adb-targets", response=Page[AdbTargetOut])
def list_adb_targets(
    request: HttpRequest,
    page: Query[PageParams],
    device_id: int | None = None,
    transport: str | None = None,
    enabled: bool | None = None,
) -> Page[AdbTargetOut]:
    return paginate(
        models.AdbTarget.objects.all(), page, AdbTargetOut, device_id=device_id, transport=transport, enabled=enabled
    )


@router.get("/adb-targets/{adb_target_id}", response=AdbTargetOut)
def get_adb_target(request: HttpRequest, adb_target_id: int) -> AdbTargetOut:
    return AdbTargetOut.model_validate(get_object_or_404(models.AdbTarget.objects.all(), pk=adb_target_id))


class CastStatusOut(Schema):
    id: int
    interface_id: int
    reachable: bool
    app_id: str
    app_name: str
    player_state: str
    title: str
    subtitle: str
    polled_at: datetime
    last_reachable_at: datetime | None


@router.get("/cast-statuses", response=Page[CastStatusOut])
def list_cast_statuses(
    request: HttpRequest,
    page: Query[PageParams],
    device_id: int | None = None,
    interface_id: int | None = None,
    reachable: bool | None = None,
) -> Page[CastStatusOut]:
    return paginate(
        models.CastStatus.objects.all(),
        page,
        CastStatusOut,
        interface__device_id=device_id,
        interface_id=interface_id,
        reachable=reachable,
    )


@router.get("/cast-statuses/{cast_status_id}", response=CastStatusOut)
def get_cast_status(request: HttpRequest, cast_status_id: int) -> CastStatusOut:
    return CastStatusOut.model_validate(get_object_or_404(models.CastStatus.objects.all(), pk=cast_status_id))


class AiUsageTargetOut(TargetOut):
    tool: str


@router.get("/ai-usage-targets", response=Page[AiUsageTargetOut])
def list_ai_usage_targets(
    request: HttpRequest,
    page: Query[PageParams],
    device_id: int | None = None,
    tool: str | None = None,
    enabled: bool | None = None,
) -> Page[AiUsageTargetOut]:
    return paginate(
        models.AiUsageTarget.objects.all(), page, AiUsageTargetOut, device_id=device_id, tool=tool, enabled=enabled
    )


@router.get("/ai-usage-targets/{ai_usage_target_id}", response=AiUsageTargetOut)
def get_ai_usage_target(request: HttpRequest, ai_usage_target_id: int) -> AiUsageTargetOut:
    return AiUsageTargetOut.model_validate(get_object_or_404(models.AiUsageTarget.objects.all(), pk=ai_usage_target_id))


class AiUsageSampleOut(Schema):
    id: int
    target_id: int
    taken_at: datetime
    cli_version: str
    lifetime_tokens: int | None


@router.get("/ai-usage-samples", response=Page[AiUsageSampleOut])
def list_ai_usage_samples(
    request: HttpRequest,
    page: Query[PageParams],
    window: Query[Window],
    target_id: int | None = None,
    device_id: int | None = None,
    tool: str | None = None,
) -> Page[AiUsageSampleOut]:
    return paginate(
        models.AiUsageSample.objects.all(),
        page,
        AiUsageSampleOut,
        target_id=target_id,
        target__device_id=device_id,
        target__tool=tool,
        taken_at__gte=window.since,
        taken_at__lt=window.before,
    )


@router.get("/ai-usage-samples/{ai_usage_sample_id}", response=AiUsageSampleOut)
def get_ai_usage_sample(request: HttpRequest, ai_usage_sample_id: int) -> AiUsageSampleOut:
    return AiUsageSampleOut.model_validate(get_object_or_404(models.AiUsageSample.objects.all(), pk=ai_usage_sample_id))


class AiUsageLimitOut(Schema):
    id: int
    sample_id: int
    key: str
    group: str
    name: str
    used_fraction: float
    resets_at: datetime | None


@router.get("/ai-usage-limits", response=Page[AiUsageLimitOut])
def list_ai_usage_limits(
    request: HttpRequest,
    page: Query[PageParams],
    sample_id: int | None = None,
    target_id: int | None = None,
    key: str | None = None,
) -> Page[AiUsageLimitOut]:
    return paginate(
        models.AiUsageLimit.objects.all(),
        page,
        AiUsageLimitOut,
        sample_id=sample_id,
        sample__target_id=target_id,
        key=key,
    )


@router.get("/ai-usage-limits/{ai_usage_limit_id}", response=AiUsageLimitOut)
def get_ai_usage_limit(request: HttpRequest, ai_usage_limit_id: int) -> AiUsageLimitOut:
    return AiUsageLimitOut.model_validate(get_object_or_404(models.AiUsageLimit.objects.all(), pk=ai_usage_limit_id))


class UpdateCheckStateOut(Schema):
    id: int
    status: str
    running_sha: str
    target_sha: str
    ahead_by: int
    image_available: bool
    checked_at: datetime | None
    attempted_at: datetime | None
    rate_limited_until: datetime | None


@router.get("/update-check-states", response=Page[UpdateCheckStateOut])
def list_update_check_states(
    request: HttpRequest,
    page: Query[PageParams],
) -> Page[UpdateCheckStateOut]:
    return paginate(
        models.UpdateCheckState.objects.all(),
        page,
        UpdateCheckStateOut,
    )


@router.get("/update-check-states/{update_check_state_id}", response=UpdateCheckStateOut)
def get_update_check_state(request: HttpRequest, update_check_state_id: int) -> UpdateCheckStateOut:
    return UpdateCheckStateOut.model_validate(
        get_object_or_404(models.UpdateCheckState.objects.all(), pk=update_check_state_id)
    )


class UpgradeRunOut(Schema):
    id: int
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    status: str
    from_sha: str
    to_sha: str
    exit_code: int | None
    phases: list[PhaseOut]


@router.get("/upgrade-runs", response=Page[UpgradeRunOut])
def list_upgrade_runs(
    request: HttpRequest, page: Query[PageParams], window: Query[Window], status: str | None = None
) -> Page[UpgradeRunOut]:
    return paginate(
        models.UpgradeRun.objects.all(),
        page,
        UpgradeRunOut,
        status=status,
        started_at__gte=window.since,
        started_at__lt=window.before,
    )


@router.get("/upgrade-runs/{upgrade_run_id}", response=UpgradeRunOut)
def get_upgrade_run(request: HttpRequest, upgrade_run_id: int) -> UpgradeRunOut:
    return UpgradeRunOut.model_validate(get_object_or_404(models.UpgradeRun.objects.all(), pk=upgrade_run_id))
