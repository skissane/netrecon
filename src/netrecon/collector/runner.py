"""The collector's main loop.

For now it only logs that it's alive at each interval and stops cleanly on
SIGTERM or SIGINT (as ``docker compose down`` sends). The scheduler and the
discovery sources (PLAN.md section 6) replace the body of ``run_once``.
"""

import logging
import signal
import threading
from collections.abc import Callable
from types import FrameType

logger = logging.getLogger(__name__)


def run_once() -> None:
    """One pass of the collector's work."""
    logger.info("Collector alive (no discovery sources yet)")


def run(stop: threading.Event, interval: float, work: Callable[[], None] = run_once) -> None:
    """Call ``work`` every ``interval`` seconds until ``stop`` is set. An
    exception from one pass is logged, and doesn't stop the loop."""
    while not stop.is_set():
        try:
            work()
        except Exception:
            logger.exception("Collector pass failed")
        stop.wait(interval)
    logger.info("Collector stopped")


def stop_on_signals(stop: threading.Event) -> None:
    """Set ``stop`` on SIGTERM or SIGINT."""

    def handler(signum: int, frame: FrameType | None) -> None:
        logger.info("Received %s, stopping", signal.Signals(signum).name)
        stop.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
