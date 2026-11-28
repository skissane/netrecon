"""The unauthenticated health check, ``/healthz/``, which the web container's
Compose health check polls.

The migrate service runs before the web container starts, so any answer means
that ran; the view still checks the database answers and that no migration is
unapplied, in case the app was started some other way. It reports a failure
only as a short fixed reason; the details go to the log.
"""

import logging

from django.conf import settings
from django.db import DatabaseError, connection
from django.db.migrations.executor import MigrationExecutor
from django.http import HttpRequest, JsonResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_safe

logger = logging.getLogger(__name__)


def health_problem() -> str | None:
    """A short reason the app isn't healthy, or ``None`` if it is."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        executor = MigrationExecutor(connection)
        unapplied = executor.migration_plan(executor.loader.graph.leaf_nodes())
    except DatabaseError:
        logger.exception("Health check: database error")
        return "database error"
    except Exception:
        # E.g. the migration loader's InconsistentMigrationHistory: still a
        # fixed JSON answer rather than a 500 page.
        logger.exception("Health check failed")
        return "unhealthy"
    if unapplied:
        logger.error(
            "Health check: unapplied migrations: %s",
            ", ".join(f"{m.app_label}.{m.name}" for m, _ in unapplied),
        )
        return "unapplied migrations"
    return None


@never_cache
@require_safe
def healthz(request: HttpRequest) -> JsonResponse:
    """``{"status": "ok", "commit": ...}``, or a 503 with ``"error"`` and why."""
    problem = health_problem()
    body = {"status": "error" if problem else "ok"}
    if problem:
        body["problem"] = problem
    body["commit"] = settings.NETRECON_COMMIT_ID
    return JsonResponse(body, status=503 if problem else 200)
