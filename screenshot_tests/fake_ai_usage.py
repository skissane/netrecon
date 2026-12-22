"""A made-up week of AI coding CLI usage for the AI usage page.

Each limit fills up while its user is working (daytime in the screenshots'
browser time zone, roughly) and empties when its window resets, so the charts
show the saw-tooth they do with real polls.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from netrecon.inventory.models import AiUsageLimitPreference, AiUsageTarget, Device
from tests.inventory.factories import make_ai_usage_sample, make_ai_usage_target

# The browser's time zone (see test_admin.py), so "daytime" means its daytime.
_LOCAL_ZONE = ZoneInfo("Australia/Sydney")
_SAMPLE_EVERY = timedelta(hours=1)
_HISTORY = timedelta(days=8)


@dataclass(frozen=True)
class Window:
    key: str
    group: str
    name: str
    length: timedelta
    # How much of the window an hour of work uses, at full intensity.
    per_hour: float
    # How far into its window the current one is at ``now``.
    elapsed: timedelta


@dataclass(frozen=True)
class FakeTarget:
    mac: str
    os_user: str
    tool: str
    cli_version: str
    email: str
    org_name: str
    plan: str
    windows: tuple[Window, ...]
    # Hours of the local day this user works.
    working_hours: range


_FIVE_HOURS = timedelta(hours=5)
_WEEK = timedelta(days=7)

TARGETS: tuple[FakeTarget, ...] = (
    FakeTarget(
        "00:00:5e:00:53:31",
        "alex",
        AiUsageTarget.Tool.CLAUDE,
        "2.1.300 (Claude Code)",
        "alex@example.com",
        "Example Org",
        "max",
        (
            Window("five_hour", "", "5-hour", _FIVE_HOURS, 0.3, timedelta(hours=2, minutes=40)),
            Window("seven_day", "", "7-day", _WEEK, 0.021, timedelta(days=4, hours=6)),
            Window("seven_day_sonnet", "", "7-day Sonnet", _WEEK, 0.008, timedelta(days=4, hours=6)),
        ),
        range(8, 19),
    ),
    FakeTarget(
        "00:00:5e:00:53:42",
        "sam",
        AiUsageTarget.Tool.AGY,
        "1.4.2",
        "",
        "",
        "",
        (
            Window(
                "gemini-5h",
                "Gemini Models",
                "Five Hour Limit Remaining",
                _FIVE_HOURS,
                0.26,
                timedelta(hours=1, minutes=10),
            ),
            Window(
                "gemini-weekly", "Gemini Models", "Weekly Limit Remaining", _WEEK, 0.016, timedelta(days=2, hours=3)
            ),
            Window(
                "3p-5h",
                "Claude and GPT models",
                "Five Hour Limit Remaining",
                _FIVE_HOURS,
                0.5,
                timedelta(hours=3, minutes=25),
            ),
            Window(
                "3p-weekly",
                "Claude and GPT models",
                "Weekly Limit Remaining",
                _WEEK,
                0.06,
                timedelta(days=3, hours=9),
            ),
        ),
        range(10, 23),
    ),
    FakeTarget(
        "00:00:5e:00:53:31",
        "alex",
        AiUsageTarget.Tool.CODEX,
        "codex-cli 0.130.0",
        "alex@example.com",
        "Example Org",
        "plus",
        (
            Window("codex:primary", "codex", "5 hours", _FIVE_HOURS, 0.22, timedelta(hours=3, minutes=55)),
            Window("codex:secondary", "codex", "7 days", _WEEK, 0.012, timedelta(days=5, hours=20)),
        ),
        range(13, 17),
    ),
)


def _intensity(when: datetime, working_hours: range) -> float:
    """How hard the user works in the hour ending at ``when``: zero outside working hours,
    varying from hour to hour (deterministically) within them."""
    local = when.astimezone(_LOCAL_ZONE)
    if local.hour not in working_hours:
        return 0.0
    hour_number = int(when.timestamp()) // 3600
    return 0.3 + 0.7 * (hour_number * 2654435761 % 97) / 96


def _window_series(
    window: Window, times: list[datetime], now: datetime, working_hours: range
) -> list[tuple[float, datetime]]:
    """The window's used fraction and reset time at each of ``times``."""
    # Work back from the current window to the one the first sample falls in.
    reset = now - window.elapsed + window.length
    while reset - window.length > times[0]:
        reset -= window.length
    used = 0.0
    series = []
    for taken_at in times:
        while taken_at >= reset:
            reset += window.length
            used = 0.0
        used = min(1.0, used + window.per_hour * _intensity(taken_at, working_hours))
        series.append((used, reset))
    return series


def create_ai_usage(devices: dict[str, Device], now: datetime) -> None:
    """Hourly samples for the past ``_HISTORY``, then one a few minutes ago, and a hidden limit."""
    AiUsageLimitPreference.objects.create(tool=AiUsageTarget.Tool.AGY, key="3p-weekly", hidden=True)
    last_poll = now - timedelta(minutes=3)
    times = [now - _HISTORY + _SAMPLE_EVERY * step for step in range(int(_HISTORY / _SAMPLE_EVERY))]
    times.append(last_poll)
    for fake in TARGETS:
        target = make_ai_usage_target(
            devices[fake.mac],
            os_user=fake.os_user,
            tool=fake.tool,
            last_attempt_at=last_poll,
            last_success_at=last_poll,
        )
        series = [_window_series(window, times, now, fake.working_hours) for window in fake.windows]
        login_expires_at = now + timedelta(days=24) if fake.tool == AiUsageTarget.Tool.CLAUDE else None
        for index, taken_at in enumerate(times):
            make_ai_usage_sample(
                target,
                taken_at=taken_at,
                cli_version=fake.cli_version,
                email=fake.email,
                org_name=fake.org_name,
                plan=fake.plan,
                login_expires_at=login_expires_at,
                limits=[
                    (window.key, window.group, window.name, *points[index])
                    for window, points in zip(fake.windows, series, strict=True)
                ],
            )
