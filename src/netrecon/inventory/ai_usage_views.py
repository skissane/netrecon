"""Custom admin view for AI tool usage over time, burn-down, and pacing."""

import contextlib
import re
import statistics
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from urllib.parse import urlencode

from django.contrib import admin, messages
from django.db.models import F, QuerySet, Window
from django.db.models.functions import RowNumber
from django.http import HttpRequest, HttpResponse
from django.template.defaultfilters import pluralize
from django.template.response import TemplateResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from netrecon.collector import health
from netrecon.collector.sources import ai_usage as ai_usage_source
from netrecon.core.durations import format_duration
from netrecon.core.redirects import redirect_back
from netrecon.inventory.models import (
    AiUsageLimit,
    AiUsageLimitPreference,
    AiUsageSample,
    AiUsageTarget,
    CollectorHeartbeat,
    Device,
)
from netrecon.inventory.views import format_utc_iso

RESET_JITTER_TOLERANCE = timedelta(minutes=5)
FALLBACK_DROP_THRESHOLD = 0.05
MIN_ELAPSED_FOR_BURN_RATE = 0.02
LOGIN_EXPIRY_WARNING_WINDOW = timedelta(days=3)
MAX_SAMPLES_PER_TARGET = 2000

DEFAULT_RANGE = "7d"
RANGE_OPTIONS: tuple[tuple[str, str, timedelta | None], ...] = (
    ("24h", "24h", timedelta(hours=24)),
    ("7d", "7d", timedelta(days=7)),
    ("30d", "30d", timedelta(days=30)),
    ("all", "All", None),
)
_RANGE_DELTAS: dict[str, timedelta | None] = {key: delta for key, _label, delta in RANGE_OPTIONS}

# The limit-period filter's keys are compact durations ("7d", "5h") built from the
# periods in the data; limits with an unknown period show only under "all".
DEFAULT_LIMITS = "7d"
ALL_LIMITS = "all"

CHART_WIDTH = 600
CHART_HEIGHT = 180
PAD_LEFT = 42.0
PAD_RIGHT = 14.0
PAD_TOP = 14.0
PAD_BOTTOM = 16.0
PLOT_WIDTH = CHART_WIDTH - PAD_LEFT - PAD_RIGHT
PLOT_HEIGHT = CHART_HEIGHT - PAD_TOP - PAD_BOTTOM

# Codex names its windows by length, such as "5 hours" or "300 minutes".
_DURATION_NAME = re.compile(r"(\d+) (minute|hour|day)s?")
_DURATION_UNITS = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1)}


# --- Pure domain types --------------------------------------------------------


@dataclass(frozen=True)
class LimitPoint:
    taken_at: datetime
    used_fraction: float
    resets_at: datetime | None


@dataclass(frozen=True)
class ResetMarker:
    at: datetime
    split_index: int


@dataclass(frozen=True)
class BurndownSummary:
    period_start: datetime
    period_start_iso: str
    resets_at: datetime
    resets_at_iso: str
    window_label: str
    used_pct: float
    quota_remaining_pct: float
    elapsed_pct: float
    time_remaining_pct: float
    pace_delta_pct: float
    burn_rate: float | None
    projected_exhaustion_at: datetime | None
    projected_exhaustion_iso: str
    status: str
    status_label: str
    indicator_label: str
    period_points: tuple[LimitPoint, ...]


@dataclass(frozen=True)
class ChartPoint:
    x: float
    y: float
    tooltip: str
    is_latest: bool = False


@dataclass(frozen=True)
class ChartResetLine:
    x: float
    at: datetime
    at_iso: str
    tooltip: str


@dataclass(frozen=True)
class ChartGridLine:
    y: float
    label: str
    is_limit: bool = False


@dataclass(frozen=True)
class UsageHistoryChart:
    width: int
    height: int
    plot_left: float
    plot_right: float
    plot_top: float
    plot_bottom: float
    polylines: tuple[str, ...]
    points: tuple[ChartPoint, ...]
    reset_lines: tuple[ChartResetLine, ...]
    grid_lines: tuple[ChartGridLine, ...]
    span_start: datetime
    span_start_iso: str
    span_end: datetime
    span_end_iso: str
    max_y_pct: float


@dataclass(frozen=True)
class BurndownChart:
    width: int
    height: int
    plot_left: float
    plot_right: float
    plot_top: float
    plot_bottom: float
    ideal_x1: float
    ideal_y1: float
    ideal_x2: float
    ideal_y2: float
    polyline: str
    points: tuple[ChartPoint, ...]
    latest_point: ChartPoint | None
    now_x: float | None
    grid_lines: tuple[ChartGridLine, ...]
    period_start: datetime
    period_start_iso: str
    resets_at: datetime
    resets_at_iso: str


# --- Pure calculation helpers -------------------------------------------------


def infer_window_duration(key: str, name: str, history: Sequence[LimitPoint]) -> timedelta | None:
    """Infer a limit's reset period duration from its key/name or observed reset jumps."""
    key_lower = key.strip().lower()
    name_lower = name.strip().lower()

    if (
        key_lower == "five_hour"
        or key_lower.endswith("-5h")
        or key_lower == "5h"
        or "five hour" in name_lower
        or "5-hour" in name_lower
    ):
        return timedelta(hours=5)

    if (
        key_lower == "seven_day"
        or key_lower.startswith("seven_day_")
        or key_lower.endswith("-weekly")
        or "weekly" in name_lower
        or "7-day" in name_lower
    ):
        return timedelta(days=7)

    if match := _DURATION_NAME.fullmatch(name_lower):
        count = int(match.group(1))
        if count > 0:
            with contextlib.suppress(OverflowError):
                return count * _DURATION_UNITS[match.group(2)]

    clusters: list[datetime] = []
    for point in history:
        if point.resets_at is None:
            continue
        if not clusters or abs(point.resets_at - clusters[-1]) > RESET_JITTER_TOLERANCE:
            clusters.append(point.resets_at)

    deltas = [
        (clusters[i] - clusters[i - 1]).total_seconds()
        for i in range(1, len(clusters))
        if clusters[i] > clusters[i - 1]
    ]
    if not deltas:
        return None
    return timedelta(seconds=round(statistics.median(deltas)))


def detect_resets(points: Sequence[LimitPoint]) -> list[ResetMarker]:
    """Detect quota resets across chronologically ordered ``points``."""
    resets: list[ResetMarker] = []
    for idx in range(1, len(points)):
        prev = points[idx - 1]
        curr = points[idx]
        if prev.resets_at is not None and curr.resets_at is not None:
            # An unused limit can report a reset time that moves on with every poll,
            # up to the poll where it is first used; nothing was reset.
            if prev.used_fraction <= 0:
                continue
            if curr.resets_at - prev.resets_at > RESET_JITTER_TOLERANCE:
                marker_at = prev.resets_at if prev.taken_at <= prev.resets_at <= curr.taken_at else curr.taken_at
                resets.append(ResetMarker(at=marker_at, split_index=idx))
        elif prev.used_fraction - curr.used_fraction >= FALLBACK_DROP_THRESHOLD:
            resets.append(ResetMarker(at=curr.taken_at, split_index=idx))
    return resets


def build_burndown(points: Sequence[LimitPoint], *, window: timedelta | None, now: datetime) -> BurndownSummary | None:
    """Compute current-period burn-down and pacing metrics for a limit."""
    if not points or window is None or window <= timedelta(0):
        return None
    latest = points[-1]
    if latest.resets_at is None:
        return None

    resets_at = latest.resets_at
    period_start = resets_at - window
    resets = detect_resets(points)
    last_reset_idx = resets[-1].split_index if resets else 0

    period_points = tuple(
        point
        for point in points[last_reset_idx:]
        if (
            abs(point.resets_at - resets_at) <= RESET_JITTER_TOLERANCE
            if point.resets_at is not None
            else point.taken_at >= period_start
        )
    )

    used = max(0.0, latest.used_fraction)
    used_pct = used * 100.0
    quota_remaining_pct = max(0.0, 1.0 - used) * 100.0
    window_seconds = window.total_seconds()

    if now >= resets_at:
        elapsed_pct = 100.0
        time_remaining_pct = 0.0
        pace_delta_pct = (used - 1.0) * 100.0
        burn_rate: float | None = used
        projected_exhaustion_at: datetime | None = None
        status = "stale"
        status_label = "Reset due"
        indicator_label = "Reset due"
    else:
        # Measured at now, not at the latest sample, so it doesn't lag a poll behind.
        elapsed_fraction = max(0.0, min(1.0, (now - period_start).total_seconds() / window_seconds))
        elapsed_pct = elapsed_fraction * 100.0
        time_remaining_pct = (1.0 - elapsed_fraction) * 100.0
        pace_delta_pct = (used - elapsed_fraction) * 100.0
        burn_rate = None
        projected_exhaustion_at = None
        if used >= 1.0:
            status = "exhausted"
            status_label = "Exhausted"
            indicator_label = f"{used_pct:.0f}% used"
        elif elapsed_fraction < MIN_ELAPSED_FOR_BURN_RATE:
            status = "early"
            status_label = "Just started"
            indicator_label = f"{pace_delta_pct:+.0f}% vs pace"
        else:
            rate = used / elapsed_fraction
            burn_rate = rate
            if rate > 1.0:
                projected_exhaustion_at = period_start + timedelta(seconds=window_seconds / rate)
            # By pace delta alone: early in a period the burn rate swings on a point or two.
            if pace_delta_pct >= 5.0:
                status, status_label = "ahead", "Ahead of pace"
            elif pace_delta_pct <= -5.0:
                status, status_label = "under", "Under-utilising"
            else:
                status, status_label = "on_pace", "On pace"
            indicator_label = f"{rate:.1f}x burn rate, {pace_delta_pct:+.0f}% vs pace"

    return BurndownSummary(
        period_start=period_start,
        period_start_iso=format_utc_iso(period_start),
        resets_at=resets_at,
        resets_at_iso=format_utc_iso(resets_at),
        window_label=format_duration(window, whole_seconds=True),
        used_pct=used_pct,
        quota_remaining_pct=quota_remaining_pct,
        elapsed_pct=elapsed_pct,
        time_remaining_pct=time_remaining_pct,
        pace_delta_pct=pace_delta_pct,
        burn_rate=burn_rate,
        projected_exhaustion_at=projected_exhaustion_at,
        projected_exhaustion_iso=format_utc_iso(projected_exhaustion_at) if projected_exhaustion_at else "",
        status=status,
        status_label=status_label,
        indicator_label=indicator_label,
        period_points=period_points,
    )


def _x_coord(at: datetime, span_start: datetime, span_seconds: float) -> float:
    if span_seconds <= 0:
        return round(PAD_LEFT + PLOT_WIDTH / 2.0, 2)
    frac = max(0.0, min(1.0, (at - span_start).total_seconds() / span_seconds))
    return round(PAD_LEFT + frac * PLOT_WIDTH, 2)


def _y_coord(pct: float, max_y_pct: float) -> float:
    clamped = max(0.0, min(max_y_pct, pct))
    frac = clamped / max_y_pct if max_y_pct > 0 else 0.0
    return round(PAD_TOP + (1.0 - frac) * PLOT_HEIGHT, 2)


def build_usage_history_chart(
    points: Sequence[LimitPoint],
    *,
    span_start: datetime,
    span_end: datetime,
    resets: Sequence[ResetMarker],
) -> UsageHistoryChart:
    """Build SVG geometry for a limit's used-% over time chart with reset markers."""
    span_seconds = max(0.0, (span_end - span_start).total_seconds())
    max_observed = max((max(0.0, point.used_fraction) * 100.0 for point in points), default=0.0)
    max_y_pct = max(100.0, float(((int(max_observed) + 19) // 20) * 20)) if max_observed > 100.0 else 100.0

    grid_pcts = (0.0, 50.0, 100.0) if max_y_pct == 100.0 else (0.0, 50.0, 100.0, max_y_pct)
    grid_lines = tuple(
        ChartGridLine(
            y=_y_coord(pct, max_y_pct),
            label=f"{pct:.0f}%",
            is_limit=(pct == 100.0 and max_y_pct > 100.0),
        )
        for pct in grid_pcts
    )

    split_indices = sorted({r.split_index for r in resets if 0 < r.split_index < len(points)})
    segment_bounds = [0, *split_indices, len(points)]

    chart_points: list[ChartPoint] = []
    polylines: list[str] = []
    for seg_start, seg_end in zip(segment_bounds, segment_bounds[1:], strict=False):
        seg_coords: list[str] = []
        for idx in range(seg_start, seg_end):
            point = points[idx]
            pct = max(0.0, point.used_fraction) * 100.0
            x = _x_coord(point.taken_at, span_start, span_seconds)
            y = _y_coord(pct, max_y_pct)
            tooltip = f"{pct:.1f}% used at {format_utc_iso(point.taken_at)}"
            chart_points.append(ChartPoint(x=x, y=y, tooltip=tooltip, is_latest=(idx == len(points) - 1)))
            seg_coords.append(f"{x},{y}")
        if len(seg_coords) >= 2:
            polylines.append(" ".join(seg_coords))

    reset_lines = tuple(
        ChartResetLine(
            x=_x_coord(marker.at, span_start, span_seconds),
            at=marker.at,
            at_iso=format_utc_iso(marker.at),
            tooltip=f"Reset at {format_utc_iso(marker.at)}",
        )
        for marker in resets
        if span_start <= marker.at <= span_end
    )

    return UsageHistoryChart(
        width=CHART_WIDTH,
        height=CHART_HEIGHT,
        plot_left=PAD_LEFT,
        plot_right=CHART_WIDTH - PAD_RIGHT,
        plot_top=PAD_TOP,
        plot_bottom=CHART_HEIGHT - PAD_BOTTOM,
        polylines=tuple(polylines),
        points=tuple(chart_points),
        reset_lines=reset_lines,
        grid_lines=grid_lines,
        span_start=span_start,
        span_start_iso=format_utc_iso(span_start),
        span_end=span_end,
        span_end_iso=format_utc_iso(span_end),
        max_y_pct=max_y_pct,
    )


def build_burndown_chart(
    period_points: Sequence[LimitPoint],
    *,
    period_start: datetime,
    resets_at: datetime,
    now: datetime,
) -> BurndownChart:
    """Build SVG geometry for a current-period burn-down chart (remaining % vs ideal diagonal)."""
    span_seconds = max(0.0, (resets_at - period_start).total_seconds())
    grid_lines = tuple(ChartGridLine(y=_y_coord(pct, 100.0), label=f"{pct:.0f}%") for pct in (0.0, 50.0, 100.0))

    chart_points: list[ChartPoint] = []
    coords: list[str] = []
    for idx, point in enumerate(period_points):
        remaining_pct = max(0.0, 1.0 - max(0.0, point.used_fraction)) * 100.0
        x = _x_coord(point.taken_at, period_start, span_seconds)
        y = _y_coord(remaining_pct, 100.0)
        tooltip = f"{remaining_pct:.1f}% remaining at {format_utc_iso(point.taken_at)}"
        chart_points.append(ChartPoint(x=x, y=y, tooltip=tooltip, is_latest=(idx == len(period_points) - 1)))
        coords.append(f"{x},{y}")

    polyline = " ".join(coords) if len(coords) >= 2 else ""
    latest_point = chart_points[-1] if chart_points else None
    now_x: float | None = None
    if period_points and period_points[-1].taken_at < now < resets_at:
        now_x = _x_coord(now, period_start, span_seconds)

    return BurndownChart(
        width=CHART_WIDTH,
        height=CHART_HEIGHT,
        plot_left=PAD_LEFT,
        plot_right=CHART_WIDTH - PAD_RIGHT,
        plot_top=PAD_TOP,
        plot_bottom=CHART_HEIGHT - PAD_BOTTOM,
        ideal_x1=PAD_LEFT,
        ideal_y1=PAD_TOP,
        ideal_x2=CHART_WIDTH - PAD_RIGHT,
        ideal_y2=CHART_HEIGHT - PAD_BOTTOM,
        polyline=polyline,
        points=tuple(chart_points),
        latest_point=latest_point,
        now_x=now_x,
        grid_lines=grid_lines,
        period_start=period_start,
        period_start_iso=format_utc_iso(period_start),
        resets_at=resets_at,
        resets_at_iso=format_utc_iso(resets_at),
    )


# --- View models & view -------------------------------------------------------


@dataclass(frozen=True)
class LimitOverviewRow:
    key: str
    hidden: bool
    period: timedelta | None
    group: str
    label: str
    used_pct: float
    bar_pct: float
    is_exceeded: bool
    resets_at: datetime | None
    resets_at_iso: str
    reset_countdown: str
    burn_rate: float | None
    burn_rate_label: str
    pacing_status: str
    pacing_label: str
    pacing_indicator: str


@dataclass(frozen=True)
class LimitDetailCard:
    key: str
    hidden: bool
    period: timedelta | None
    group: str
    label: str
    used_pct: float
    resets_at: datetime | None
    resets_at_iso: str
    reset_countdown: str
    history_chart: UsageHistoryChart
    burndown: BurndownSummary | None
    burndown_chart: BurndownChart | None
    burndown_note: str
    sample_count: int


@dataclass(frozen=True)
class TargetSection:
    target_id: int
    device_id: int
    device_name: str
    device_is_unnamed: bool
    tool: str
    tool_label: str
    os_user: str
    enabled: bool
    cli_version: str
    lifetime_tokens: int | None
    email: str
    org_name: str
    plan: str
    login_expires_at: datetime | None
    login_expires_iso: str
    login_expiry_status: str
    login_expiry_label: str
    last_attempt_at: datetime | None
    last_attempt_iso: str
    last_success_at: datetime | None
    last_success_iso: str
    freshness_label: str
    last_error: str
    overview_limits: tuple[LimitOverviewRow, ...]
    detail_limits: tuple[LimitDetailCard, ...]
    history_truncated: bool
    # Detail cards left out by the limit-period filter.
    filtered_limit_count: int = 0
    # Detail cards for hidden limits within the period, whether shown or not.
    hidden_limit_count: int = 0

    @property
    def device_label(self) -> str:
        return "(unnamed)" if self.device_is_unnamed else self.device_name

    @property
    def overview_rows(self) -> tuple[LimitOverviewRow | None, ...]:
        """One entry per table row: the overview limits, or a single placeholder when there are none."""
        return self.overview_limits or (None,)


@dataclass(frozen=True)
class PageParams:
    """The page's URL parameters; the default ones are left out of its links."""

    range_key: str = DEFAULT_RANGE
    limits_key: str = DEFAULT_LIMITS
    device_id: int | None = None
    show_hidden: bool = False

    @property
    def url(self) -> str:
        params: dict[str, str] = {}
        if self.range_key != DEFAULT_RANGE:
            params["range"] = self.range_key
        if self.limits_key != DEFAULT_LIMITS:
            params["limits"] = self.limits_key
        if self.device_id is not None:
            params["device"] = str(self.device_id)
        if self.show_hidden:
            params["hidden"] = "1"
        base = reverse("ai_usage")
        return f"{base}?{urlencode(params)}" if params else base


@dataclass(frozen=True)
class RangeLink:
    key: str
    label: str
    url: str
    active: bool


def _device_display_name(device: Device) -> tuple[str, bool]:
    friendly = device.friendly_name.strip()
    if friendly:
        return friendly, False
    if device.is_host():
        return "This machine", False
    return "", True


def _limit_display_label(key: str, group: str, name: str, tool: str) -> str:
    label = name.strip() or key
    # Antigravity names buckets "... Remaining", but the page shows the fraction used.
    if label.casefold().endswith(" remaining"):
        label = label[: -len(" remaining")].rstrip() or key
    # Codex's main bucket is named after the tool, which the section already says.
    if group.strip() and group.strip().casefold() != tool.casefold():
        return f"{group.strip()} — {label}"
    return label


def _reset_countdown(resets_at: datetime | None, now: datetime) -> str:
    if resets_at is None:
        return "—"
    if now >= resets_at:
        return "Reset due"
    remaining = resets_at - now
    if remaining >= timedelta(minutes=1):
        # Whole minutes, like the longer countdowns: polls are minutes apart anyway.
        remaining = timedelta(minutes=remaining // timedelta(minutes=1))
    return f"in {format_duration(remaining, whole_seconds=True)}"


def _login_expiry_info(expires_at: datetime | None, now: datetime) -> tuple[str, str]:
    if expires_at is None:
        return "", ""
    if expires_at <= now:
        return "expired", "Login expired"
    remaining = expires_at - now
    if remaining <= LOGIN_EXPIRY_WARNING_WINDOW:
        return "soon", f"Expires in {format_duration(remaining, whole_seconds=True)}"
    return "", ""


def _parse_params(data: Mapping[str, str]) -> PageParams:
    range_key = data.get("range", DEFAULT_RANGE)
    if range_key not in _RANGE_DELTAS:
        range_key = DEFAULT_RANGE
    limits_key = data.get("limits", DEFAULT_LIMITS).strip() or DEFAULT_LIMITS
    raw_device = data.get("device", "").strip()
    device_id: int | None = None
    if raw_device.isdigit():
        parsed = int(raw_device)
        if parsed > 0:
            device_id = parsed
    return PageParams(
        range_key=range_key, limits_key=limits_key, device_id=device_id, show_hidden=data.get("hidden") == "1"
    )


def period_key(period: timedelta) -> str:
    """The limit filter's URL key for ``period``: ``5h``, ``7d``, ``2d4h``."""
    return format_duration(period, whole_seconds=True).replace(" ", "")


def period_label(period: timedelta) -> str:
    """The limit filter's link text for ``period``: ``5 hours``, ``7 days``."""
    for unit, name in ((timedelta(days=1), "day"), (timedelta(hours=1), "hour"), (timedelta(minutes=1), "minute")):
        count, rest = divmod(period, unit)
        if count and not rest:
            return f"{count} {name}{pluralize(count)}"
    return format_duration(period, whole_seconds=True)


def _range_links(params: PageParams) -> tuple[RangeLink, ...]:
    return tuple(
        RangeLink(key=key, label=label, url=replace(params, range_key=key).url, active=key == params.range_key)
        for key, label, _delta in RANGE_OPTIONS
    )


def _limit_periods(sections: Sequence[TargetSection]) -> list[timedelta]:
    """The known limit periods in ``sections``, longest first."""
    periods: set[timedelta] = set()
    for section in sections:
        periods.update(row.period for row in section.overview_limits if row.period is not None)
        periods.update(card.period for card in section.detail_limits if card.period is not None)
    return sorted(periods, reverse=True)


def _active_limits_key(requested: str, periods: Sequence[timedelta]) -> str:
    """``requested`` if the data has limits with that period, else ``all``."""
    if requested in {period_key(period) for period in periods}:
        return requested
    return ALL_LIMITS


def _limits_links(params: PageParams, periods: Sequence[timedelta]) -> tuple[RangeLink, ...]:
    options = [(period_key(period), period_label(period)) for period in periods]
    options.append((ALL_LIMITS, "All"))
    return tuple(
        RangeLink(key=key, label=label, url=replace(params, limits_key=key).url, active=key == params.limits_key)
        for key, label in options
    )


def filter_section_limits(section: TargetSection, limits_key: str, *, show_hidden: bool) -> TargetSection:
    """``section`` with only the limits whose period has the key ``limits_key``, less hidden ones
    unless ``show_hidden``."""

    def in_period(limit: LimitOverviewRow | LimitDetailCard) -> bool:
        return limits_key == ALL_LIMITS or (limit.period is not None and period_key(limit.period) == limits_key)

    def keep(limit: LimitOverviewRow | LimitDetailCard) -> bool:
        return in_period(limit) and (show_hidden or not limit.hidden)

    period_limits = [limit for limit in section.detail_limits if in_period(limit)]
    return replace(
        section,
        overview_limits=tuple(limit for limit in section.overview_limits if keep(limit)),
        detail_limits=tuple(limit for limit in period_limits if keep(limit)),
        filtered_limit_count=len(section.detail_limits) - len(period_limits),
        hidden_limit_count=sum(limit.hidden for limit in period_limits),
    )


@dataclass(frozen=True)
class _LimitHistory:
    """One limit's points, oldest first, and its latest group and name."""

    group: str
    name: str
    points: list[LimitPoint]
    # From the latest sample, if that has the limit.
    latest: AiUsageLimit | None


def _limit_histories(
    historical_samples: Sequence[AiUsageSample], latest_sample: AiUsageSample | None
) -> dict[str, _LimitHistory]:
    """Each limit's history by key, ordered by group. The latest sample may be older than the history's cutoff."""
    points: dict[str, list[LimitPoint]] = defaultdict(list)
    latest: dict[str, AiUsageLimit] = {}
    names: dict[str, tuple[str, str]] = {}
    samples = list(historical_samples)
    if latest_sample is not None:
        latest = {limit.key: limit for limit in latest_sample.limits.all()}
        samples.append(latest_sample)
    for sample in samples:
        for limit in sample.limits.all():
            names[limit.key] = (limit.group, limit.name)
            limit_points = points[limit.key]
            # The latest sample is usually the last of the historical ones too.
            if sample is latest_sample and limit_points and limit_points[-1].taken_at >= sample.taken_at:
                continue
            limit_points.append(
                LimitPoint(taken_at=sample.taken_at, used_fraction=limit.used_fraction, resets_at=limit.resets_at)
            )
    return {
        key: _LimitHistory(*names[key], points[key], latest.get(key))
        for key in sorted(points, key=lambda key: (names[key][0].casefold(), key))
    }


def _overview_row(
    key: str,
    limit: AiUsageLimit,
    *,
    label: str,
    hidden: bool,
    period: timedelta | None,
    burndown: BurndownSummary | None,
    now: datetime,
) -> LimitOverviewRow:
    used_pct = max(0.0, limit.used_fraction) * 100.0
    burn_rate = burndown.burn_rate if burndown is not None and burndown.status != "stale" else None
    return LimitOverviewRow(
        key=key,
        hidden=hidden,
        period=period,
        group=limit.group,
        label=label,
        used_pct=used_pct,
        bar_pct=min(100.0, used_pct),
        is_exceeded=limit.used_fraction >= 1.0,
        resets_at=limit.resets_at,
        resets_at_iso=format_utc_iso(limit.resets_at) if limit.resets_at else "",
        reset_countdown=_reset_countdown(limit.resets_at, now),
        burn_rate=burn_rate,
        burn_rate_label=f"{burn_rate:.1f}x" if burn_rate is not None else "",
        pacing_status=burndown.status if burndown is not None else "",
        pacing_label=burndown.status_label if burndown is not None else "",
        pacing_indicator=burndown.indicator_label if burndown is not None else "",
    )


def _history_chart(points: Sequence[LimitPoint], range_cutoff: datetime | None, now: datetime) -> UsageHistoryChart:
    """A chart of ``points`` from ``range_cutoff`` to now, or of just the time they span without one."""
    span_start, span_end = points[0].taken_at, points[-1].taken_at
    if range_cutoff is not None:
        span_start = min(range_cutoff, span_start)
        span_end = max(now, span_end)
    return build_usage_history_chart(points, span_start=span_start, span_end=span_end, resets=detect_resets(points))


def _detail_card(
    key: str,
    history: _LimitHistory,
    *,
    label: str,
    hidden: bool,
    period: timedelta | None,
    burndown: BurndownSummary | None,
    range_cutoff: datetime | None,
    now: datetime,
) -> LimitDetailCard:
    last_point = history.points[-1]
    shown_points = [point for point in history.points if range_cutoff is None or point.taken_at >= range_cutoff]
    shown_points = shown_points or [last_point]

    burndown_chart: BurndownChart | None = None
    burndown_note = ""
    if burndown is not None:
        burndown_chart = build_burndown_chart(
            burndown.period_points,
            period_start=burndown.period_start,
            resets_at=burndown.resets_at,
            now=now,
        )
    elif last_point.resets_at is None:
        burndown_note = "No reset time"
    else:
        burndown_note = "Period length unknown"

    return LimitDetailCard(
        key=key,
        hidden=hidden,
        period=period,
        group=history.group,
        label=label,
        used_pct=max(0.0, last_point.used_fraction) * 100.0,
        resets_at=last_point.resets_at,
        resets_at_iso=format_utc_iso(last_point.resets_at) if last_point.resets_at else "",
        reset_countdown=_reset_countdown(last_point.resets_at, now),
        history_chart=_history_chart(shown_points, range_cutoff, now),
        burndown=burndown,
        burndown_chart=burndown_chart,
        burndown_note=burndown_note,
        sample_count=len(shown_points),
    )


def _build_target_section(
    target: AiUsageTarget,
    *,
    latest_sample: AiUsageSample | None,
    historical_samples: Sequence[AiUsageSample],
    history_truncated: bool,
    range_cutoff: datetime | None,
    hidden_keys: Collection[str],
    now: datetime,
) -> TargetSection:
    device_name, device_is_unnamed = _device_display_name(target.device)

    overview_limits: list[LimitOverviewRow] = []
    detail_limits: list[LimitDetailCard] = []
    for key, history in _limit_histories(historical_samples, latest_sample).items():
        label = _limit_display_label(key, history.group, history.name, target.tool)
        hidden = key in hidden_keys
        period = infer_window_duration(key, history.name, history.points)
        burndown = build_burndown(history.points, window=period, now=now)
        if history.latest is not None:
            overview_limits.append(
                _overview_row(
                    key, history.latest, label=label, hidden=hidden, period=period, burndown=burndown, now=now
                )
            )
        detail_limits.append(
            _detail_card(
                key,
                history,
                label=label,
                hidden=hidden,
                period=period,
                burndown=burndown,
                range_cutoff=range_cutoff,
                now=now,
            )
        )

    last_poll = target.last_success_at or target.last_attempt_at
    freshness_label = (
        f"{format_duration(now - last_poll, whole_seconds=True)} ago" if last_poll is not None else "Never"
    )
    login_expires_at = latest_sample.login_expires_at if latest_sample is not None else None
    expiry_status, expiry_label = _login_expiry_info(login_expires_at, now)

    return TargetSection(
        target_id=target.pk,
        device_id=target.device_id,
        device_name=device_name,
        device_is_unnamed=device_is_unnamed,
        tool=target.tool,
        tool_label=str(target.get_tool_display()),
        os_user=target.os_user,
        enabled=target.enabled,
        cli_version=latest_sample.cli_version if latest_sample is not None else "",
        lifetime_tokens=latest_sample.lifetime_tokens if latest_sample is not None else None,
        email=latest_sample.email if latest_sample is not None else "",
        org_name=latest_sample.org_name if latest_sample is not None else "",
        plan=latest_sample.plan if latest_sample is not None else "",
        login_expires_at=login_expires_at,
        login_expires_iso=format_utc_iso(login_expires_at) if login_expires_at is not None else "",
        login_expiry_status=expiry_status,
        login_expiry_label=expiry_label,
        last_attempt_at=target.last_attempt_at,
        last_attempt_iso=format_utc_iso(target.last_attempt_at) if target.last_attempt_at is not None else "",
        last_success_at=target.last_success_at,
        last_success_iso=format_utc_iso(target.last_success_at) if target.last_success_at is not None else "",
        freshness_label=freshness_label,
        last_error=target.last_error,
        overview_limits=tuple(overview_limits),
        detail_limits=tuple(detail_limits),
        history_truncated=history_truncated,
    )


def _newest_samples(samples: QuerySet[AiUsageSample], per_target: int) -> QuerySet[AiUsageSample]:
    """The ``per_target`` newest of each target's ``samples``, with their limits."""
    return (
        samples.annotate(
            row=Window(RowNumber(), partition_by=[F("target_id")], order_by=[F("taken_at").desc(), F("pk").desc()])
        )
        .filter(row__lte=per_target)
        .prefetch_related("limits")
    )


def _history_cutoff(range_cutoff: datetime | None, latest_samples: Iterable[AiUsageSample]) -> datetime | None:
    """``range_cutoff``, or the start of the earliest active period if that's sooner: a 24-hour view
    still needs a 7-day limit's whole current period for its burn-down chart."""
    if range_cutoff is None:
        return None
    cutoff = range_cutoff
    for sample in latest_samples:
        for limit in sample.limits.all():
            window = infer_window_duration(limit.key, limit.name, ())
            if limit.resets_at is not None and window is not None:
                cutoff = min(cutoff, limit.resets_at - window)
    return cutoff


def _sample_history(samples: QuerySet[AiUsageSample]) -> tuple[dict[int, list[AiUsageSample]], set[int]]:
    """Each target's newest samples, oldest first, and the targets that had more than ``MAX_SAMPLES_PER_TARGET``."""
    history: dict[int, list[AiUsageSample]] = defaultdict(list)
    for sample in _newest_samples(samples, MAX_SAMPLES_PER_TARGET + 1):
        history[sample.target_id].append(sample)
    truncated = {target_id for target_id, kept in history.items() if len(kept) > MAX_SAMPLES_PER_TARGET}
    for target_id, kept in history.items():
        kept.sort(key=lambda sample: (sample.taken_at, sample.pk))
        history[target_id] = kept[-MAX_SAMPLES_PER_TARGET:]
    return history, truncated


def _summary_counts(sections: Sequence[TargetSection], ignored_count: int) -> list[str]:
    error_count = sum(1 for section in sections if section.last_error)
    disabled_count = sum(1 for section in sections if not section.enabled)
    counts: list[str] = []
    if error_count:
        counts.append(f"{error_count} with error{pluralize(error_count)}")
    if disabled_count:
        counts.append(f"{disabled_count} disabled")
    if ignored_count:
        counts.append(f"{ignored_count} ignored")
    return counts


def ai_usage_page(request: HttpRequest) -> HttpResponse:
    """Render the AI tool usage overview, history charts, and burn-down/pacing view."""
    now = timezone.now()
    params = _parse_params(request.GET)
    device_id = params.device_id
    range_delta = _RANGE_DELTAS[params.range_key]
    range_cutoff = (now - range_delta) if range_delta is not None else None

    heartbeat_row = CollectorHeartbeat.objects.filter(pk=1).first()
    heartbeat = health.check_heartbeat(heartbeat_row, now)
    schedule_rows = health.source_schedule_rows(
        now, collector_alive=heartbeat_row is not None and heartbeat_row.is_fresh(now), source=ai_usage_source.SOURCE
    )
    schedule_row = schedule_rows[0] if schedule_rows else None

    targets_qs = AiUsageTarget.objects.select_related("device").order_by(
        "-enabled", "device__friendly_name", "device_id", "tool", "os_user", "pk"
    )
    filtered_device_name = ""
    ignored_count = 0
    if device_id is not None:
        targets_qs = targets_qs.filter(device_id=device_id)
        filtered_device = Device.objects.filter(pk=device_id).first()
        if filtered_device is not None:
            name, is_unnamed = _device_display_name(filtered_device)
            filtered_device_name = "(unnamed)" if is_unnamed else name
        else:
            filtered_device_name = f"Device {device_id}"
    else:
        targets_qs = targets_qs.filter(device__ignored=False)
        ignored_count = AiUsageTarget.objects.filter(device__ignored=True).count()

    targets = list(targets_qs)

    samples = AiUsageSample.objects.filter(target__in=targets)
    latest_by_target = {sample.target_id: sample for sample in _newest_samples(samples, 1)}
    history_cutoff = _history_cutoff(range_cutoff, latest_by_target.values())
    if history_cutoff is not None:
        samples = samples.filter(taken_at__gte=history_cutoff)
    history_by_target, truncated_targets = _sample_history(samples)

    hidden_keys_by_tool: dict[str, set[str]] = defaultdict(set)
    for tool, key in AiUsageLimitPreference.objects.filter(hidden=True).values_list("tool", "key"):
        hidden_keys_by_tool[tool].add(key)

    all_sections = tuple(
        _build_target_section(
            target,
            latest_sample=latest_by_target.get(target.pk),
            historical_samples=history_by_target.get(target.pk, ()),
            history_truncated=target.pk in truncated_targets,
            range_cutoff=range_cutoff,
            hidden_keys=hidden_keys_by_tool[target.tool],
            now=now,
        )
        for target in targets
    )
    # Periods come from hidden limits too, so hiding a limit doesn't change the links or the period shown.
    periods = _limit_periods(all_sections)
    params = replace(params, limits_key=_active_limits_key(params.limits_key, periods))
    sections = tuple(
        filter_section_limits(section, params.limits_key, show_hidden=params.show_hidden) for section in all_sections
    )

    context = {
        **admin.site.each_context(request),
        "title": "AI usage",
        "heartbeat": heartbeat,
        "source": ai_usage_source.SOURCE,
        "schedule_row": schedule_row,
        "sections": sections,
        "target_count": len(sections),
        "summary_counts": _summary_counts(sections, ignored_count),
        "range_key": params.range_key,
        "range_links": _range_links(params),
        "limits_key": params.limits_key,
        "limits_links": _limits_links(params, periods),
        "show_hidden": params.show_hidden,
        "hidden_limit_count": sum(section.hidden_limit_count for section in sections),
        "toggle_hidden_url": replace(params, show_hidden=not params.show_hidden).url,
        "device_filter_id": device_id,
        "device_filter_name": filtered_device_name,
        "rendered_at": now,
        "rendered_at_iso": format_utc_iso(now),
        "max_samples_per_target": MAX_SAMPLES_PER_TARGET,
    }
    return TemplateResponse(request, "admin/ai_usage.html", context)


@require_POST
def set_limit_hidden(request: HttpRequest) -> HttpResponse:
    """Hide or unhide a tool's limit, for every target of that tool."""
    tool = request.POST.get("tool", "")
    key = request.POST.get("key", "")
    if AiUsageLimit.objects.filter(key=key, sample__target__tool=tool).exists():
        AiUsageLimitPreference.objects.update_or_create(
            tool=tool, key=key, defaults={"hidden": request.POST.get("hidden") == "1"}
        )
    else:
        messages.warning(request, f"unknown limit: {tool} {key}")
    return redirect_back(request, fallback="ai_usage")
