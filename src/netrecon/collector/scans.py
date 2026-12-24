"""Record a ``ScanRun`` for a source that works through a list of targets."""

import contextlib
import logging
from collections.abc import Iterator, Sequence
from datetime import datetime

from django.utils import timezone

from netrecon.collector import events
from netrecon.inventory.models import ScanRun

logger = logging.getLogger(__name__)


@contextlib.contextmanager
def recorded(source: str, started: datetime, *, lines: Sequence[str], errors: Sequence[str] = ()) -> Iterator[ScanRun]:
    """A ``ScanRun`` for the block, saved when it ends.

    The block appends to ``lines``, which become the scan log, and to ``errors``,
    any of which fails the run. An exception from the block fails the run too and
    goes no further.
    """
    scan = ScanRun.objects.create(source=source, started=started)
    try:
        yield scan
    except Exception as exc:
        logger.exception("Source %s failed", source)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(exc) or type(exc).__name__
    else:
        scan.status = ScanRun.Status.FAILED if errors else ScanRun.Status.OK
        scan.error = "; ".join(errors)
        logger.info("Source %s: %s", source, "; ".join(lines))
    scan.set_raw_output("\n".join(lines))
    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(source)
