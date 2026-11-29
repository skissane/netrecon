"""The collector's main loop.

Each pass updates the heartbeat, finds the LAN interface, and reads the
kernel's neighbour table into the inventory, recording a ScanRun. The loop
stops cleanly on SIGTERM or SIGINT (as ``docker compose down`` sends). The
scheduler from PLAN.md section 6 (issue #10) will replace this fixed loop
once there are sources with different intervals.
"""

import logging
import signal
import threading
from collections.abc import Callable
from datetime import timedelta
from types import FrameType

from django.conf import settings
from django.utils import timezone

from netrecon.collector import ingest, lan
from netrecon.collector.sources import neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.models import CollectorHeartbeat, Event, ScanRun

logger = logging.getLogger(__name__)

# An address sighting stays open while observations keep coming within this
# many passes of each other (PLAN.md section 5's GAP).
GAP_INTERVALS = 3


def beat() -> None:
    """Record that the collector is alive."""
    CollectorHeartbeat.objects.update_or_create(pk=1, defaults={"last_alive": timezone.now()})


def report_collector_error(detail: str) -> None:
    """Log ``detail`` and raise a collector_error Event for it, unless the same
    one is already waiting to be acknowledged."""
    logger.error("%s", detail)
    kind = Event.Kind.COLLECTOR_ERROR
    if not Event.objects.filter(kind=kind, detail=detail, acknowledged=False).exists():
        Event.objects.create(kind=kind, detail=detail, created=timezone.now())


def scan_neighbours(interface: lan.Link, gap: timedelta) -> ScanRun:
    """Read the neighbour table for ``interface`` into the inventory."""
    scan = ScanRun.objects.create(source=neigh.SOURCE, started=timezone.now())
    try:
        raw = neigh.run(interface.name)
        scan.set_raw_output(raw)
        self_macs = set(settings.NETRECON_HOST_MACS)
        if interface.mac:
            self_macs.add(interface.mac)
        result = ingest.ingest(neigh.parse(raw, scan.started), gap=gap, self_macs=self_macs)
    except Exception as e:
        logger.exception("Source %s failed", neigh.SOURCE)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(e) or type(e).__name__
    else:
        scan.status = ScanRun.Status.OK
        scan.observation_count = result.observations
        scan.new_interface_count = result.new_interfaces
        logger.info(
            "Source %s: %d observations, %d new interfaces", neigh.SOURCE, result.observations, result.new_interfaces
        )
    scan.finished = timezone.now()
    scan.save()
    return scan


def run_once(interval: float) -> None:
    """One pass of the collector's work. ``interval`` is the time between
    passes, which sets how long a gap still counts as one sighting."""
    beat()
    subnets = settings.NETRECON_LAN_SUBNETS
    if not subnets:
        logger.warning("Neither NETRECON_LAN_SUBNET nor NETRECON_LAN_SUBNET6 is set, so there's nothing to discover")
        return
    try:
        interface = lan.detect_lan_interface(subnets)
    except (lan.LanInterfaceNotFound, ToolError) as e:
        report_collector_error(f"Could not find the LAN interface: {e}")
        return
    scan_neighbours(interface, timedelta(seconds=interval * GAP_INTERVALS))


def run(stop: threading.Event, interval: float, work: Callable[[], None] | None = None) -> None:
    """Call ``work`` (by default ``run_once``) every ``interval`` seconds until
    ``stop`` is set. An exception from one pass is logged, and doesn't stop the loop."""
    if work is None:

        def work() -> None:
            run_once(interval)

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
