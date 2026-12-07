"""Compact duration formatting for the admin pages and health checks."""

from datetime import timedelta


def format_duration(delta: timedelta, *, whole_seconds: bool = False) -> str:
    """Format a duration compactly: ``0.3s``, ``14s``, ``2m 5s``, ``1h 3m``, ``2d 4h``.

    With ``whole_seconds``, durations under 10s are rounded down to a whole second."""
    total_seconds = max(0.0, delta.total_seconds())
    if whole_seconds:
        total_seconds = float(int(total_seconds))
    tenths = round(total_seconds, 1)
    if tenths < 10.0:
        return f"{tenths:.0f}s" if tenths.is_integer() else f"{tenths:.1f}s"
    rounded = round(total_seconds)
    if rounded < 60:
        return f"{rounded}s"
    minutes, seconds = divmod(rounded, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s" if seconds else f"{minutes}m"
    hours, rem_minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {rem_minutes}m" if rem_minutes else f"{hours}h"
    days, rem_hours = divmod(hours, 24)
    return f"{days}d {rem_hours}h" if rem_hours else f"{days}d"
