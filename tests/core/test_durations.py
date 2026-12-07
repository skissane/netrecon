from datetime import timedelta

import pytest

from netrecon.core.durations import format_duration


@pytest.mark.parametrize(
    ("delta", "expected"),
    [
        (timedelta(seconds=-3), "0s"),
        (timedelta(seconds=0), "0s"),
        (timedelta(seconds=5), "5s"),
        (timedelta(milliseconds=340), "0.3s"),
        (timedelta(seconds=4.2), "4.2s"),
        (timedelta(seconds=9.94), "9.9s"),
        (timedelta(seconds=9.96), "10s"),
        (timedelta(seconds=42), "42s"),
        (timedelta(seconds=60), "1m"),
        (timedelta(seconds=65), "1m 5s"),
        (timedelta(hours=1), "1h"),
        (timedelta(hours=1, minutes=12, seconds=30), "1h 12m"),
        (timedelta(hours=26), "1d 2h"),
        (timedelta(days=3), "3d"),
    ],
)
def test_format_duration(delta: timedelta, expected: str) -> None:
    assert format_duration(delta) == expected
