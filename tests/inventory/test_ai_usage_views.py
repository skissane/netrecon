"""Tests for the AI usage admin page, charts, burn-down/pacing math, and device detail link."""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from pytest_django import DjangoAssertNumQueries
from pytest_django.fixtures import Settings

from netrecon.inventory import ai_usage_views
from netrecon.inventory.ai_usage_views import (
    CHART_HEIGHT,
    CHART_WIDTH,
    LimitPoint,
    TargetSection,
    build_burndown,
    build_burndown_chart,
    build_usage_history_chart,
    detect_resets,
    infer_window_duration,
)
from netrecon.inventory.models import (
    AiUsageLimitPreference,
    AiUsageTarget,
    CollectorHeartbeat,
    Device,
    ScanRequest,
    SourceSchedule,
)
from tests.inventory.factories import T0, make_ai_usage_sample, make_ai_usage_target, make_interface

pytestmark = pytest.mark.django_db


# --- Pure unit tests ----------------------------------------------------------


def test_infer_window_duration_known_and_fallback() -> None:
    assert infer_window_duration("five_hour", "5-hour", ()) == timedelta(hours=5)
    assert infer_window_duration("seven_day", "7-day", ()) == timedelta(days=7)
    assert infer_window_duration("seven_day_sonnet", "7-day Sonnet", ()) == timedelta(days=7)
    assert infer_window_duration("gemini-5h", "Five Hour Limit Remaining", ()) == timedelta(hours=5)
    assert infer_window_duration("3p-weekly", "Weekly Limit Remaining", ()) == timedelta(days=7)
    assert infer_window_duration("custom_key", "Five Hour quota", ()) == timedelta(hours=5)
    assert infer_window_duration("custom_key", "Weekly quota", ()) == timedelta(days=7)
    # Codex names windows by length.
    assert infer_window_duration("codex:primary", "5 hours", ()) == timedelta(hours=5)
    assert infer_window_duration("codex:secondary", "7 days", ()) == timedelta(days=7)
    assert infer_window_duration("codex:primary", "90 minutes", ()) == timedelta(minutes=90)
    assert infer_window_duration("codex:primary", "1 day", ()) == timedelta(days=1)
    assert infer_window_duration("codex:primary", "0 minutes", ()) is None
    assert infer_window_duration("codex:primary", f"{10**12} days", ()) is None

    # Unknown key with no reset history returns None.
    assert infer_window_duration("custom_bucket", "Custom Bucket", ()) is None
    single = [LimitPoint(taken_at=T0, used_fraction=0.2, resets_at=T0 + timedelta(hours=6))]
    assert infer_window_duration("custom_bucket", "Custom Bucket", single) is None

    # Unknown key with observed reset jumps infers the median delta (ignoring jitter).
    r1 = T0 + timedelta(hours=12)
    r2 = r1 + timedelta(hours=24)
    r3 = r2 + timedelta(hours=24)
    history = [
        LimitPoint(taken_at=T0, used_fraction=0.1, resets_at=r1),
        LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.2, resets_at=r1 + timedelta(seconds=1)),
        LimitPoint(taken_at=T0 + timedelta(hours=13), used_fraction=0.05, resets_at=r2),
        LimitPoint(taken_at=T0 + timedelta(hours=37), used_fraction=0.05, resets_at=r3),
    ]
    assert infer_window_duration("custom_bucket", "Custom Bucket", history) == timedelta(hours=24)


def test_detect_resets_ignores_jitter_and_handles_missing_resets_at() -> None:
    r1 = T0 + timedelta(hours=5)
    r2 = r1 + timedelta(hours=5)
    points = [
        LimitPoint(taken_at=T0, used_fraction=0.20, resets_at=r1),
        # Jitter of 1.5 seconds should NOT trigger a reset.
        LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.45, resets_at=r1 + timedelta(seconds=1.5)),
        # Reset happened between T0+4h and T0+6h; prev.resets_at (T0+5h) falls inside the interval.
        LimitPoint(taken_at=T0 + timedelta(hours=4), used_fraction=0.80, resets_at=r1),
        LimitPoint(taken_at=T0 + timedelta(hours=6), used_fraction=0.10, resets_at=r2),
    ]
    resets = detect_resets(points)
    assert len(resets) == 1
    assert resets[0].split_index == 3
    assert resets[0].at == r1

    # Fallback drop detection when resets_at is None.
    no_reset_ts = [
        LimitPoint(taken_at=T0, used_fraction=0.40, resets_at=None),
        LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.38, resets_at=None),  # 2% drop: ignored
        LimitPoint(taken_at=T0 + timedelta(hours=2), used_fraction=0.10, resets_at=None),  # 28% drop: reset
    ]
    fallback_resets = detect_resets(no_reset_ts)
    assert len(fallback_resets) == 1
    assert fallback_resets[0].split_index == 2
    assert fallback_resets[0].at == T0 + timedelta(hours=2)


def test_detect_resets_ignores_moving_reset_time_while_unused() -> None:
    # Antigravity's idle bucket reports a reset time that moves on with every poll.
    points = [
        LimitPoint(
            taken_at=T0 + timedelta(minutes=15 * i),
            used_fraction=0.0,
            resets_at=T0 + timedelta(hours=5, minutes=15 * i),
        )
        for i in range(4)
    ]
    assert detect_resets(points) == []
    # First use after idling: the reset time jumps again, still not a reset.
    first_use = LimitPoint(
        taken_at=T0 + timedelta(minutes=60), used_fraction=0.1, resets_at=T0 + timedelta(hours=6, minutes=10)
    )
    assert detect_resets([*points, first_use]) == []
    # Usage before the jump is a real reset, even if nothing is used after it.
    used = [LimitPoint(taken_at=T0, used_fraction=0.3, resets_at=T0 + timedelta(hours=1)), points[-1]]
    assert len(detect_resets(used)) == 1


@pytest.mark.parametrize(
    ("remaining", "expected"),
    [
        (timedelta(seconds=45), "in 45s"),
        (timedelta(minutes=13, seconds=59), "in 13m"),
        (timedelta(hours=2, minutes=20, seconds=30), "in 2h 20m"),
        (timedelta(0), "Reset due"),
    ],
)
def test_reset_countdown(remaining: timedelta, expected: str) -> None:
    assert ai_usage_views._reset_countdown(T0 + remaining, T0) == expected
    assert ai_usage_views._reset_countdown(None, T0) == "—"


def test_build_burndown_badge_follows_pace_delta() -> None:
    # 4% into a week with 5.3% used: 1.3x burn rate but only +1%, so on pace.
    window = timedelta(days=7)
    now = T0 + window * 0.04
    early_burn = build_burndown(
        [LimitPoint(taken_at=now, used_fraction=0.053, resets_at=T0 + window)], window=window, now=now
    )
    assert early_burn is not None
    assert early_burn.burn_rate == pytest.approx(1.325)
    assert early_burn.status == "on_pace"


def test_build_burndown_statuses_and_edge_cases() -> None:
    window = timedelta(hours=5)
    period_start = T0
    resets_at = T0 + window

    # Empty, unknown window, or null resets_at -> None.
    assert build_burndown([], window=window, now=T0 + timedelta(hours=1)) is None
    p_null = [LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.2, resets_at=None)]
    assert build_burndown(p_null, window=window, now=T0 + timedelta(hours=1)) is None
    p_active = [LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.2, resets_at=resets_at)]
    assert build_burndown(p_active, window=None, now=T0 + timedelta(hours=1)) is None

    # Ahead of pace: 50% elapsed (2.5h), 75% used -> 1.5x burn rate, +25% ahead, projected exhaustion before reset.
    now_mid = period_start + timedelta(hours=2, minutes=30)
    ahead = build_burndown(
        [
            LimitPoint(taken_at=period_start + timedelta(hours=1), used_fraction=0.30, resets_at=resets_at),
            LimitPoint(taken_at=now_mid, used_fraction=0.75, resets_at=resets_at + timedelta(seconds=0.5)),
        ],
        window=window,
        now=now_mid,
    )
    assert ahead is not None
    assert ahead.status == "ahead"
    assert ahead.quota_remaining_pct == pytest.approx(25.0)
    assert ahead.time_remaining_pct == pytest.approx(50.0, abs=0.01)
    assert ahead.pace_delta_pct == pytest.approx(25.0, abs=0.01)
    assert ahead.burn_rate == pytest.approx(1.5, abs=0.01)
    assert ahead.projected_exhaustion_at is not None
    assert period_start < ahead.projected_exhaustion_at < resets_at
    assert "1.5x burn rate" in ahead.indicator_label

    # On pace: 50% elapsed, 51% used.
    on_pace = build_burndown(
        [LimitPoint(taken_at=now_mid, used_fraction=0.51, resets_at=resets_at)],
        window=window,
        now=now_mid,
    )
    assert on_pace is not None
    assert on_pace.status == "on_pace"
    assert on_pace.projected_exhaustion_at is not None  # 1.02x slightly > 1.0

    # Under-utilising: 50% elapsed, 20% used -> 0.4x burn rate, no projected exhaustion.
    under = build_burndown(
        [LimitPoint(taken_at=now_mid, used_fraction=0.20, resets_at=resets_at)],
        window=window,
        now=now_mid,
    )
    assert under is not None
    assert under.status == "under"
    assert under.burn_rate == pytest.approx(0.4)
    assert under.projected_exhaustion_at is None
    assert under.status_label == "Under-utilising"
    assert "-30% vs pace" in under.indicator_label

    # Exhausted (>100% used): remaining clamped to 0%.
    exhausted = build_burndown(
        [LimitPoint(taken_at=now_mid, used_fraction=1.08, resets_at=resets_at)],
        window=window,
        now=now_mid,
    )
    assert exhausted is not None
    assert exhausted.status == "exhausted"
    assert exhausted.quota_remaining_pct == 0.0
    assert exhausted.projected_exhaustion_at is None

    # Early in the period (3 of 300 minutes elapsed): the burn rate still shows.
    early_time = period_start + timedelta(minutes=3)
    early = build_burndown(
        [LimitPoint(taken_at=early_time, used_fraction=0.10, resets_at=resets_at)],
        window=window,
        now=early_time,
    )
    assert early is not None
    assert early.status == "ahead"
    assert early.burn_rate == pytest.approx(10.0)
    assert early.projected_exhaustion_at == period_start + timedelta(minutes=30)
    assert early.indicator_label == "10.0x burn rate, +9% vs pace"

    # At the very start of the period no time has elapsed, so there's no burn rate.
    start = build_burndown(
        [LimitPoint(taken_at=period_start, used_fraction=0.0, resets_at=resets_at)],
        window=window,
        now=period_start,
    )
    assert start is not None
    assert start.status == "on_pace"
    assert start.burn_rate is None
    assert start.indicator_label == "+0% vs pace"

    # Stale poll (now >= resets_at): remaining time clamped to 0%, status is stale.
    stale = build_burndown(
        [LimitPoint(taken_at=now_mid, used_fraction=0.60, resets_at=resets_at)],
        window=window,
        now=resets_at + timedelta(minutes=10),
    )
    assert stale is not None
    assert stale.status == "stale"
    assert stale.status_label == "Reset due"
    assert stale.time_remaining_pct == 0.0
    assert stale.projected_exhaustion_at is None


def test_build_burndown_measures_time_at_now_not_latest_sample() -> None:
    window = timedelta(hours=5)
    resets_at = T0 + window
    points = [LimitPoint(taken_at=T0 + timedelta(hours=1), used_fraction=0.5, resets_at=resets_at)]

    summary = build_burndown(points, window=window, now=T0 + timedelta(hours=2, minutes=30))

    assert summary is not None
    assert summary.time_remaining_pct == pytest.approx(50.0)
    assert summary.burn_rate == pytest.approx(1.0)
    assert summary.status == "on_pace"


def test_chart_builders_geometry_and_splitting() -> None:
    r1 = T0 + timedelta(hours=5)
    r2 = r1 + timedelta(hours=5)
    points = [
        LimitPoint(taken_at=T0, used_fraction=0.2, resets_at=r1),
        LimitPoint(taken_at=T0 + timedelta(hours=3), used_fraction=1.05, resets_at=r1),
        LimitPoint(taken_at=T0 + timedelta(hours=6), used_fraction=0.1, resets_at=r2),
        LimitPoint(taken_at=T0 + timedelta(hours=8), used_fraction=0.4, resets_at=r2),
    ]
    resets = detect_resets(points)
    chart = build_usage_history_chart(points, span_start=T0, span_end=T0 + timedelta(hours=10), resets=resets)
    assert len(chart.polylines) == 2
    assert len(chart.reset_lines) == 1
    assert chart.max_y_pct > 100.0
    assert any(line.is_limit for line in chart.grid_lines)
    for pt in chart.points:
        assert 0 <= pt.x <= CHART_WIDTH
        assert 0 <= pt.y <= CHART_HEIGHT

    # Single-point chart (span_start == span_end) does not divide by zero.
    single = build_usage_history_chart([points[0]], span_start=T0, span_end=T0, resets=[])
    assert len(single.points) == 1
    assert single.polylines == ()

    # Burn-down chart with "now" marker between latest sample and reset.
    bd_chart = build_burndown_chart(
        points[2:],
        period_start=r1,
        resets_at=r2,
        now=T0 + timedelta(hours=9),
    )
    assert bd_chart.polyline != ""
    assert bd_chart.now_x is not None
    assert bd_chart.plot_left <= bd_chart.now_x <= bd_chart.plot_right
    assert bd_chart.ideal_x1 == bd_chart.plot_left
    assert bd_chart.ideal_y1 == bd_chart.plot_top
    assert bd_chart.ideal_x2 == bd_chart.plot_right
    assert bd_chart.ideal_y2 == bd_chart.plot_bottom


# --- View & integration tests -------------------------------------------------


def test_ai_usage_page_requires_login(client: Client) -> None:
    response = client.get("/admin/ai-usage/")
    assert response.status_code == 302
    assert response["Location"] == "/admin/login/?next=/admin/ai-usage/"


def test_ai_usage_link_in_top_bar(admin_client: Client) -> None:
    assert 'href="/admin/ai-usage/"' in admin_client.get("/admin/").content.decode()
    assert 'href="/admin/ai-usage/"' in admin_client.get("/admin/now/").content.decode()


def test_ai_usage_page_empty_state(admin_client: Client) -> None:
    response = admin_client.get("/admin/ai-usage/")
    assert response.status_code == 200
    content = response.content.decode()
    assert "0 AI usage targets" in content
    assert "No AI usage targets yet." in content
    assert "Collector: not started yet." in content
    assert "core/local_times.js" in content


def test_ai_usage_page_full_rendering_claude_and_agy(
    admin_client: Client,
    django_assert_num_queries: DjangoAssertNumQueries,
) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)

    dev = Device.objects.create(friendly_name="Workstation", first_seen=now, last_seen=now)
    claude = make_ai_usage_target(
        dev,
        os_user="alice",
        tool=AiUsageTarget.Tool.CLAUDE,
        last_attempt_at=now - timedelta(minutes=2),
        last_success_at=now - timedelta(minutes=2),
    )
    prev_reset = now - timedelta(hours=3)
    curr_reset_5h = now + timedelta(hours=2)
    curr_reset_7d = now + timedelta(days=3)

    # Earlier period sample, then two samples in current period -> triggers reset marker + burn-down.
    make_ai_usage_sample(
        claude,
        taken_at=now - timedelta(hours=4),
        cli_version="2.1.299",
        email="alice@example.com",
        org_name="Alice Org",
        plan="pro",
        limits=[
            ("five_hour", "", "5-hour", 0.85, prev_reset),
            ("seven_day", "", "7-day", 0.40, curr_reset_7d),
        ],
    )
    make_ai_usage_sample(
        claude,
        taken_at=now - timedelta(hours=1),
        cli_version="2.1.300",
        email="alice@example.com",
        org_name="Alice Org",
        plan="pro",
        login_expires_at=now + timedelta(days=1),
        limits=[
            ("five_hour", "", "5-hour", 0.50, curr_reset_5h),
            ("seven_day", "", "7-day", 0.45, curr_reset_7d),
            ("seven_day_sonnet", "", "7-day Sonnet", 0.0, None),
        ],
    )
    make_ai_usage_sample(
        claude,
        taken_at=now - timedelta(minutes=2),
        cli_version="2.1.300",
        email="alice@example.com",
        org_name="Alice Org",
        plan="pro",
        login_expires_at=now + timedelta(days=1),
        limits=[
            ("five_hour", "", "5-hour", 0.80, curr_reset_5h + timedelta(seconds=0.4)),
            ("seven_day", "", "7-day", 0.50, curr_reset_7d),
            ("seven_day_sonnet", "", "7-day Sonnet", 0.0, None),
        ],
    )

    agy = make_ai_usage_target(
        dev,
        os_user="alice",
        tool=AiUsageTarget.Tool.AGY,
        last_attempt_at=now - timedelta(minutes=5),
        last_success_at=now - timedelta(minutes=5),
    )
    make_ai_usage_sample(
        agy,
        taken_at=now - timedelta(minutes=5),
        cli_version="1.4.2",
        email="",
        org_name="",
        plan="",
        limits=[
            ("gemini-weekly", "Gemini Models", "Weekly Limit Remaining", 0.25, now + timedelta(days=4)),
            ("3p-5h", "Claude and GPT models", "Five Hour Limit Remaining", 0.0, None),
        ],
    )

    # Target with an error and no samples yet.
    dev_err = Device.objects.create(friendly_name="Laptop", first_seen=now, last_seen=now)
    make_ai_usage_target(
        dev_err,
        os_user="bob",
        tool=AiUsageTarget.Tool.CLAUDE,
        last_attempt_at=now - timedelta(minutes=1),
        last_error="ssh connection refused",
    )

    # Ignored device target should be excluded and counted.
    ignored_dev = Device.objects.create(friendly_name="Hidden Box", ignored=True, first_seen=now, last_seen=now)
    make_ai_usage_target(ignored_dev, os_user="charlie", tool=AiUsageTarget.Tool.CLAUDE)

    # Session + user (2) + heartbeat + targets + ignored count
    # + latest samples + latest limits + history + history limits + hidden limits.
    with django_assert_num_queries(12):
        response = admin_client.get("/admin/ai-usage/?limits=all")

    assert response.status_code == 200
    content = response.content.decode()
    assert "3 AI usage targets" in content
    assert "1 with error" in content
    assert "1 ignored" in content
    assert "Workstation" in content
    assert "Hidden Box" not in content
    assert "2.1.300" in content
    assert "1.4.2" in content
    assert "alice@example.com" in content
    assert "Alice Org" in content
    assert "pro" in content
    assert "ssh connection refused" in content
    assert "No samples yet" in content
    assert "No reset time" in content
    assert "aiu-ideal-line" in content
    assert "aiu-reset-line" in content
    assert '<th scope="col">Burn rate</th>' in content
    assert '<span class="aiu-burn-rate">1.3x</span>' in content
    assert '<span class="aiu-burn-rate">0.9x</span>' in content
    assert '<span class="aiu-burn-rate">0.6x</span>' in content
    assert 'rowspan="3"' in content
    assert "Ahead of pace" in content
    assert "Gemini Models — Weekly Limit<" in content
    assert "Limit Remaining" not in content
    assert "Quota remaining" in content
    assert "Time remaining" in content
    assert "Projected exhaustion" in content
    assert reverse("device_detail", args=[dev.pk]) in content
    assert reverse("admin:inventory_aiusagetarget_change", args=[claude.pk]) in content


def test_ai_usage_page_range_and_device_filtering(admin_client: Client) -> None:
    now = timezone.now()
    dev1 = Device.objects.create(friendly_name="Desktop", first_seen=now, last_seen=now)
    dev2 = Device.objects.create(friendly_name="Server", first_seen=now, last_seen=now)
    t1 = make_ai_usage_target(dev1, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE, last_success_at=now)
    t2 = make_ai_usage_target(dev2, os_user="bob", tool=AiUsageTarget.Tool.AGY, last_success_at=now)

    # Old sample (10 days ago) and recent sample (2 hours ago) on t1.
    make_ai_usage_sample(
        t1,
        taken_at=now - timedelta(days=10),
        limits=[("seven_day", "", "7-day", 0.15, now - timedelta(days=5))],
    )
    make_ai_usage_sample(
        t1,
        taken_at=now - timedelta(hours=2),
        limits=[("seven_day", "", "7-day", 0.35, now + timedelta(days=4))],
    )
    make_ai_usage_sample(
        t2,
        taken_at=now - timedelta(hours=1),
        limits=[("gemini-5h", "Gemini", "5h", 0.10, now + timedelta(hours=3))],
    )

    # Invalid range falls back to default 7d.
    resp_invalid = admin_client.get("/admin/ai-usage/?range=bogus")
    assert resp_invalid.context["range_key"] == "7d"

    # 24h range excludes the 10-day-old sample from the history chart.
    resp_24h = admin_client.get("/admin/ai-usage/?range=24h")
    assert resp_24h.context["range_key"] == "24h"
    t1_section = next(s for s in resp_24h.context["sections"] if s.target_id == t1.pk)
    assert t1_section.detail_limits[0].sample_count == 1

    # All range includes both samples.
    resp_all = admin_client.get("/admin/ai-usage/?range=all")
    assert resp_all.context["range_key"] == "all"
    t1_all = next(s for s in resp_all.context["sections"] if s.target_id == t1.pk)
    assert t1_all.detail_limits[0].sample_count == 2

    # Device filter shows only dev1 and displays the filter banner.
    resp_dev = admin_client.get(f"/admin/ai-usage/?device={dev1.pk}")
    assert resp_dev.status_code == 200
    assert [s.target_id for s in resp_dev.context["sections"]] == [t1.pk]
    content = resp_dev.content.decode()
    assert "Device:" in content
    assert "All targets" in content
    assert "Server" not in content


def test_ai_usage_page_fallback_times_utc_and_escaping(admin_client: Client, settings: Settings) -> None:
    settings.TIME_ZONE = "Australia/Sydney"
    taken = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    dev = Device.objects.create(friendly_name="<script>alert(1)</script>", first_seen=taken, last_seen=taken)
    target = make_ai_usage_target(
        dev,
        os_user="alice",
        tool=AiUsageTarget.Tool.CLAUDE,
        last_attempt_at=taken,
        last_success_at=taken,
        last_error="<img src=x onerror=1>",
    )
    make_ai_usage_sample(
        target,
        taken_at=taken,
        cli_version="<b>2.1</b>",
        email="alice@example.com",
        org_name="<svg onload=1>",
        plan="<i>pro</i>",
        limits=[("custom_limit", "", "<script>bad</script>", 0.5, taken + timedelta(hours=2))],
    )

    response = admin_client.get("/admin/ai-usage/?range=all")
    assert response.status_code == 200
    content = response.content.decode()
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "<img src=x onerror=1>" not in content
    assert "&lt;img src=x onerror=1&gt;" in content
    assert "<svg onload=1>" not in content
    assert "&lt;svg onload=1&gt;" in content
    assert "2026-01-01 12:00 UTC" in content
    assert 'datetime="2026-01-01T12:00:00Z"' in content
    assert "Period length unknown" in content


def test_ai_usage_page_truncation_notice(admin_client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai_usage_views, "MAX_SAMPLES_PER_TARGET", 2)
    now = timezone.now()
    dev = Device.objects.create(friendly_name="Dev", first_seen=now, last_seen=now)
    target = make_ai_usage_target(dev, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE, last_success_at=now)
    for idx in range(3):
        make_ai_usage_sample(
            target,
            taken_at=now - timedelta(minutes=30 - idx * 10),
            limits=[("five_hour", "", "5-hour", 0.1 * (idx + 1), now + timedelta(hours=4))],
        )

    response = admin_client.get("/admin/ai-usage/?range=all")
    assert response.status_code == 200
    assert "Latest 2 samples only." in response.content.decode()


def test_device_detail_links_to_ai_usage_only_when_target_exists(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:91", first_seen=now, last_seen=now)
    device = iface.device
    detail_url = reverse("device_detail", args=[device.pk])
    ai_usage_url = f"{reverse('ai_usage')}?device={device.pk}"

    # Without an AiUsageTarget, no AI usage link is shown.
    resp_without = admin_client.get(detail_url)
    assert resp_without.status_code == 200
    assert resp_without.context["has_ai_usage"] is False
    assert ai_usage_url not in resp_without.content.decode()

    # With an AiUsageTarget, the AI usage link appears.
    make_ai_usage_target(device, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    resp_with = admin_client.get(detail_url)
    assert resp_with.status_code == 200
    assert resp_with.context["has_ai_usage"] is True
    assert f'href="{ai_usage_url}"' in resp_with.content.decode()


def test_ai_usage_page_disabled_unnamed_expired_login_and_missing_device_filter(admin_client: Client) -> None:
    now = timezone.now()
    unnamed = Device.objects.create(friendly_name="", first_seen=now, last_seen=now)
    target = make_ai_usage_target(
        unnamed,
        os_user="alice",
        tool=AiUsageTarget.Tool.CLAUDE,
        enabled=False,
        last_success_at=now - timedelta(days=2),
    )
    make_ai_usage_sample(
        target,
        taken_at=now - timedelta(days=2),
        login_expires_at=now - timedelta(hours=1),
        limits=[("five_hour", "", "5-hour", 0.50, now - timedelta(days=1))],
    )

    resp = admin_client.get("/admin/ai-usage/?range=24h")
    assert resp.status_code == 200
    content = resp.content.decode()
    assert "(unnamed)" in content
    assert "Disabled" in content
    assert "Login expired" in content
    assert "Reset due" in content

    missing = admin_client.get("/admin/ai-usage/?device=999999")
    assert missing.status_code == 200
    assert "Device 999999" in missing.content.decode()
    assert "No AI usage targets for this device." in missing.content.decode()


@pytest.mark.parametrize(
    ("tokens", "label"), [(None, None), (0, "0 lifetime tokens"), (1147087, "1,147,087 lifetime tokens")]
)
def test_codex_tokens(admin_client: Client, tokens: int | None, label: str | None) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:92", first_seen=now, last_seen=now)
    target = make_ai_usage_target(iface.device, tool=AiUsageTarget.Tool.CODEX)
    sample = make_ai_usage_sample(target, taken_at=now)
    sample.lifetime_tokens = tokens
    sample.save()
    page = admin_client.get("/admin/ai-usage/").content.decode()
    assert "Codex" in page
    if label is None:
        assert "lifetime tokens" not in page
    else:
        assert label in page


def test_codex_limits_labels_pacing_and_countdown(admin_client: Client) -> None:
    now = timezone.now()
    iface = make_interface("02:00:5e:00:00:93", first_seen=now, last_seen=now)
    iface.device.friendly_name = "box"
    iface.device.save()
    target = make_ai_usage_target(iface.device, tool=AiUsageTarget.Tool.CODEX, os_user="alice")
    make_ai_usage_sample(
        target,
        taken_at=now,
        limits=[
            ("codex:primary", "codex", "5 hours", 0.28, now + timedelta(hours=2, seconds=30)),
            ("codex:secondary", "codex", "7 days", 0.14, now + timedelta(minutes=13, seconds=59)),
        ],
    )
    page = admin_client.get("/admin/ai-usage/?limits=all").content.decode()
    assert "codex —" not in page
    assert "Period length unknown" not in page
    assert "(5h window)" in page
    assert "Resets in 13m (" in page
    assert "Resets in 2h (<time" in page
    assert "alice</span>@<a" in page
    assert "Codex — alice@box" in page
    assert "1 AI usage target</strong>." in page


def test_ai_usage_run_now_button_and_redirect(admin_client: Client) -> None:
    now = timezone.now()
    CollectorHeartbeat.objects.create(pk=1, last_alive=now)
    run_url = reverse("health_run_source", args=["ai_usage"])

    # No schedule yet (collector never ran the job): no button.
    assert run_url not in admin_client.get("/admin/ai-usage/").content.decode()

    schedule = SourceSchedule.objects.create(
        source="ai_usage", interval=timedelta(minutes=15), running=False, next_due=now, updated_at=now
    )
    content = admin_client.get("/admin/ai-usage/?range=24h").content.decode()
    assert run_url in content
    assert 'name="next" value="/admin/ai-usage/?range=24h"' in content

    resp = admin_client.post(run_url, {"next": "/admin/ai-usage/?range=24h"})
    assert resp.status_code == 302
    assert resp["Location"] == "/admin/ai-usage/?range=24h"
    assert ScanRequest.objects.filter(source="ai_usage").count() == 1
    content = admin_client.get(resp["Location"]).content.decode()
    assert "Queued ai_usage" in content
    assert "Queued" in content
    assert run_url not in content

    # Messages that aren't a successful queue also go back to the page.
    resp = admin_client.post(run_url, {"next": "/admin/ai-usage/"}, follow=True)
    assert resp.redirect_chain == [("/admin/ai-usage/", 302)]
    assert "Already queued: ai_usage" in resp.content.decode()

    ScanRequest.objects.all().delete()
    schedule.running = True
    schedule.save()
    content = admin_client.get("/admin/ai-usage/").content.decode()
    assert run_url not in content
    assert "Running" in content


@pytest.mark.parametrize("next_url", ["", "https://evil.example/", "//evil.example/"])
def test_run_source_now_ignores_unsafe_next(admin_client: Client, next_url: str) -> None:
    resp = admin_client.post(reverse("health_run_source", args=["ai_usage"]), {"next": next_url})
    assert resp["Location"] == reverse("health")


def test_period_key_and_label() -> None:
    assert ai_usage_views.period_key(timedelta(days=7)) == "7d"
    assert ai_usage_views.period_key(timedelta(hours=5)) == "5h"
    assert ai_usage_views.period_key(timedelta(days=2, hours=4)) == "2d4h"
    assert ai_usage_views.period_label(timedelta(days=7)) == "7 days"
    assert ai_usage_views.period_label(timedelta(days=1)) == "1 day"
    assert ai_usage_views.period_label(timedelta(hours=5)) == "5 hours"
    assert ai_usage_views.period_label(timedelta(minutes=90)) == "90 minutes"
    assert ai_usage_views.period_label(timedelta(days=2, hours=4)) == "52 hours"
    assert ai_usage_views.period_label(timedelta(seconds=90)) == "1m 30s"


def _limit_keys(sections: Sequence[TargetSection], target: AiUsageTarget) -> tuple[list[str], list[str]]:
    section = next(s for s in sections if s.target_id == target.pk)
    return [row.key for row in section.overview_limits], [card.key for card in section.detail_limits]


def test_limit_period_filter(admin_client: Client) -> None:
    now = timezone.now()
    dev = Device.objects.create(friendly_name="Desktop", first_seen=now, last_seen=now)
    claude = make_ai_usage_target(dev, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE, last_success_at=now)
    codex = make_ai_usage_target(dev, os_user="alice", tool=AiUsageTarget.Tool.CODEX, last_success_at=now)
    make_ai_usage_sample(
        claude,
        taken_at=now - timedelta(hours=1),
        limits=[
            ("five_hour", "", "5-hour", 0.2, now + timedelta(hours=2)),
            ("seven_day", "", "7-day", 0.3, now + timedelta(days=3)),
            ("mystery", "", "Mystery", 0.1, None),
        ],
    )
    make_ai_usage_sample(
        codex,
        taken_at=now - timedelta(hours=1),
        limits=[("codex:daily", "codex", "1 day", 0.4, now + timedelta(hours=9))],
    )

    # Weekly by default; a target with none of them says so.
    default = admin_client.get("/admin/ai-usage/")
    assert default.context["limits_key"] == "7d"
    assert _limit_keys(default.context["sections"], claude) == (["seven_day"], ["seven_day"])
    assert _limit_keys(default.context["sections"], codex) == ([], [])
    content = default.content.decode()
    assert "No limits for this period" in content
    assert "History:" in content
    assert "Window:" not in content
    # Links come from the periods in the data, longest first; unknown periods only under All.
    links = default.context["limits_links"]
    assert [(link.key, link.label, link.active) for link in links] == [
        ("7d", "7 days", True),
        ("1d", "1 day", False),
        ("5h", "5 hours", False),
        ("all", "All", False),
    ]
    assert [link.url for link in links] == [
        "/admin/ai-usage/",
        "/admin/ai-usage/?limits=1d",
        "/admin/ai-usage/?limits=5h",
        "/admin/ai-usage/?limits=all",
    ]

    five_hour = admin_client.get("/admin/ai-usage/?limits=5h")
    assert _limit_keys(five_hour.context["sections"], claude) == (["five_hour"], ["five_hour"])
    daily = admin_client.get("/admin/ai-usage/?limits=1d")
    assert _limit_keys(daily.context["sections"], codex) == (["codex:daily"], ["codex:daily"])
    everything = admin_client.get("/admin/ai-usage/?limits=all")
    assert _limit_keys(everything.context["sections"], claude) == (
        ["five_hour", "mystery", "seven_day"],
        ["five_hour", "mystery", "seven_day"],
    )

    # A period the data doesn't have shows everything.
    assert admin_client.get("/admin/ai-usage/?limits=30d").context["limits_key"] == "all"
    assert admin_client.get("/admin/ai-usage/?limits=").context["limits_key"] == "7d"

    # Each row of links keeps the other's parameter, and the device filter.
    both = admin_client.get(f"/admin/ai-usage/?range=24h&limits=5h&device={dev.pk}")
    assert [link.url for link in both.context["range_links"]][1] == (f"/admin/ai-usage/?limits=5h&device={dev.pk}")
    assert [link.url for link in both.context["limits_links"]][0] == f"/admin/ai-usage/?range=24h&device={dev.pk}"


def test_limit_period_filter_without_weekly_limits_shows_all(admin_client: Client) -> None:
    now = timezone.now()
    dev = Device.objects.create(friendly_name="Desktop", first_seen=now, last_seen=now)
    target = make_ai_usage_target(dev, os_user="alice", tool=AiUsageTarget.Tool.AGY, last_success_at=now)
    make_ai_usage_sample(
        target,
        taken_at=now - timedelta(hours=1),
        limits=[("gemini-5h", "Gemini Models", "Five Hour Limit Remaining", 0.1, now + timedelta(hours=3))],
    )
    response = admin_client.get("/admin/ai-usage/")
    assert response.context["limits_key"] == "all"
    assert _limit_keys(response.context["sections"], target) == (["gemini-5h"], ["gemini-5h"])
    assert [link.key for link in response.context["limits_links"]] == ["5h", "all"]


def _agy_target(device: Device, os_user: str) -> AiUsageTarget:
    now = timezone.now()
    target = make_ai_usage_target(device, os_user=os_user, tool=AiUsageTarget.Tool.AGY, last_success_at=now)
    make_ai_usage_sample(
        target,
        taken_at=now - timedelta(hours=1),
        limits=[
            ("gemini-weekly", "Gemini Models", "Weekly Limit Remaining", 0.3, now + timedelta(days=3)),
            ("3p-5h", "Claude and GPT models", "Five Hour Limit Remaining", 0.1, now + timedelta(hours=3)),
            ("3p-weekly", "Claude and GPT models", "Weekly Limit Remaining", 0.2, now + timedelta(days=3)),
        ],
    )
    return target


def test_hide_and_unhide_limit(admin_client: Client) -> None:
    dev = Device.objects.create(friendly_name="Desktop", first_seen=T0, last_seen=T0)
    alice = _agy_target(dev, "alice")
    bob = _agy_target(dev, "bob")
    both = (["3p-weekly", "gemini-weekly"], ["3p-weekly", "gemini-weekly"])

    # Nothing is hidden until someone hides it.
    response = admin_client.get("/admin/ai-usage/")
    assert _limit_keys(response.context["sections"], alice) == both
    assert "Show hidden" not in response.content.decode()

    url = reverse("ai_usage_limit_hidden")
    here = f"/admin/ai-usage/#target-{alice.pk}"
    form = {"tool": "agy", "key": "3p-weekly", "hidden": "1", "next": here}
    assert f'value="{here}"' in response.content.decode()
    response = admin_client.post(url, form)
    assert response.status_code == 302
    assert response["Location"] == here

    # Hidden for every login of the tool, in the overview and the cards.
    response = admin_client.get("/admin/ai-usage/")
    for target in (alice, bob):
        assert _limit_keys(response.context["sections"], target) == (["gemini-weekly"], ["gemini-weekly"])
    assert response.context["hidden_limit_count"] == 2
    content = response.content.decode()
    assert 'href="/admin/ai-usage/?hidden=1"' in content
    assert "Unhide" not in content

    # The hidden count covers the period shown.
    response = admin_client.get("/admin/ai-usage/?limits=5h")
    assert _limit_keys(response.context["sections"], alice) == (["3p-5h"], ["3p-5h"])
    assert response.context["hidden_limit_count"] == 0

    response = admin_client.get("/admin/ai-usage/?hidden=1")
    assert _limit_keys(response.context["sections"], alice) == both
    content = response.content.decode()
    assert "aiu-card aiu-limit-hidden" in content
    assert "Don't show" in content
    assert "Unhide" in content
    # The other links keep showing hidden limits.
    assert [link.url for link in response.context["limits_links"]][1] == "/admin/ai-usage/?limits=5h&hidden=1"
    assert [link.url for link in response.context["range_links"]][0] == "/admin/ai-usage/?range=24h&hidden=1"

    admin_client.post(url, {**form, "hidden": "0"})
    assert AiUsageLimitPreference.objects.get().hidden is False
    response = admin_client.get("/admin/ai-usage/")
    assert _limit_keys(response.context["sections"], alice) == both


def test_hiding_every_weekly_limit_keeps_the_period(admin_client: Client) -> None:
    dev = Device.objects.create(friendly_name="Desktop", first_seen=T0, last_seen=T0)
    target = _agy_target(dev, "alice")
    for key in ("gemini-weekly", "3p-weekly"):
        AiUsageLimitPreference.objects.create(tool="agy", key=key, hidden=True)
    # Another tool's limit with the same key isn't affected.
    AiUsageLimitPreference.objects.create(tool="claude", key="3p-5h", hidden=True)

    response = admin_client.get("/admin/ai-usage/")
    assert response.context["limits_key"] == "7d"
    assert _limit_keys(response.context["sections"], target) == ([], [])
    content = response.content.decode()
    assert "2 hidden" in content
    assert "No limits for this period" not in content
    assert "No samples yet" not in content

    response = admin_client.get("/admin/ai-usage/?limits=5h")
    assert _limit_keys(response.context["sections"], target) == (["3p-5h"], ["3p-5h"])


def test_set_limit_hidden_rejects_unknown_limit_and_get(admin_client: Client, client: Client) -> None:
    dev = Device.objects.create(friendly_name="Desktop", first_seen=T0, last_seen=T0)
    _agy_target(dev, "alice")
    url = reverse("ai_usage_limit_hidden")
    form = {"tool": "claude", "key": "3p-weekly", "hidden": "1", "next": "https://evil.example/"}

    response = admin_client.post(url, form, follow=True)
    assert response.redirect_chain == [("/admin/ai-usage/", 302)]
    assert "unknown limit: claude 3p-weekly" in response.content.decode().lower()
    assert admin_client.get(url).status_code == 405
    assert client.post(url, {**form, "tool": "agy"}).status_code == 302
    assert not AiUsageLimitPreference.objects.exists()


def test_limit_preference_admin(admin_client: Client) -> None:
    AiUsageLimitPreference.objects.create(tool="agy", key="3p-weekly", hidden=True)
    content = admin_client.get(reverse("admin:inventory_aiusagelimitpreference_changelist")).content.decode()
    assert "3p-weekly" in content
    assert "Antigravity" in content


def test_limit_missing_from_the_latest_sample_keeps_its_history(admin_client: Client) -> None:
    now = timezone.now()
    target = make_ai_usage_target(make_interface("02:00:5e:00:00:14").device, last_success_at=now)
    five_hour = ("five_hour", "", "5-hour", 0.1, now + timedelta(hours=4))
    old = ("old_limit", "", "Old", 0.2, None)
    make_ai_usage_sample(target, taken_at=now - timedelta(minutes=20), limits=[five_hour, old])
    make_ai_usage_sample(target, taken_at=now - timedelta(minutes=10), limits=[five_hour])

    (section,) = admin_client.get("/admin/ai-usage/?range=all&limits=all").context["sections"]
    assert [row.key for row in section.overview_limits] == ["five_hour"]
    assert [card.key for card in section.detail_limits] == ["five_hour", "old_limit"]


def test_overview_burn_rate_states(admin_client: Client) -> None:
    now = timezone.now()
    dev = Device.objects.create(friendly_name="Desktop", first_seen=now, last_seen=now)
    target = make_ai_usage_target(dev, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE, last_success_at=now)
    empty = make_ai_usage_target(dev, os_user="bob", tool=AiUsageTarget.Tool.CODEX)
    make_ai_usage_sample(
        target,
        taken_at=now - timedelta(minutes=1),
        limits=[
            # 50% elapsed of 5h, 20% used -> 0.4x under-utilising.
            ("five_hour", "", "5-hour", 0.20, now + timedelta(hours=2, minutes=30)),
            # Exhausted: no numeric burn rate.
            ("seven_day", "", "7-day", 1.05, now + timedelta(days=3)),
            # 30 minutes into 7d with 1% used: 3.4x ahead of pace is still shown.
            ("seven_day_early", "", "7-day early", 0.01, now + timedelta(days=7) - timedelta(minutes=30)),
            # Stale (reset already passed): no numeric burn rate.
            ("seven_day_stale", "", "7-day stale", 0.60, now - timedelta(hours=1)),
            # No reset time: no burn rate and no pacing badge.
            ("seven_day_sonnet", "", "7-day Sonnet", 0.0, None),
        ],
    )

    response = admin_client.get("/admin/ai-usage/?limits=all")
    assert response.status_code == 200
    sections = {section.target_id: section for section in response.context["sections"]}
    by_key = {row.key: row for row in sections[target.pk].overview_limits}

    assert by_key["five_hour"].burn_rate == pytest.approx(0.4, abs=0.01)
    assert by_key["five_hour"].burn_rate_label == "0.4x"
    assert by_key["five_hour"].pacing_indicator == "0.4x burn rate, -30% vs pace"
    assert by_key["seven_day_early"].burn_rate_label == "3.4x"
    for key in ("seven_day", "seven_day_stale", "seven_day_sonnet"):
        assert by_key[key].burn_rate is None
        assert by_key[key].burn_rate_label == ""
    assert sections[empty.pk].overview_rows == (None,)

    html = response.content.decode()
    table_html = html.split('<table class="now-table aiu-table">', maxsplit=1)[1].split("</table>", maxsplit=1)[0]
    assert '<span class="aiu-burn-rate">0.4x</span>' in table_html
    assert 'title="0.4x burn rate, -30% vs pace"' in table_html
    assert '<span class="aiu-burn-rate">3.4x</span>' in table_html
    assert table_html.count("aiu-burn-rate") == 2
    assert "Exhausted" in table_html
    assert "Just started" not in table_html
    assert "Reset due" in table_html
