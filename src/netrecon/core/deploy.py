"""Deploys from CI through Cloudflare Access with a service token (#283).

CI's ``deploy`` job posts the commit it just published. netrecon checks GitHub
and GHCR again there and then, and asks the host to upgrade only if that commit
is master's head and its image is published, so the token can at most start an
upgrade the Upgrade button would offer anyway.

In notify mode (``DeploySettings``, set on the Settings page) it only runs the
check, so the UI offers the upgrade straight away and the host upgrades when
someone presses the button.
"""

import logging
import re
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from django.conf import settings

from netrecon.collector.sources import update_check
from netrecon.core import upgrade, version
from netrecon.core.models import DeploySettings
from netrecon.inventory.models import UpdateCheckState

logger = logging.getLogger(__name__)

# Well inside gunicorn's 30-second worker timeout.
UPDATE_CHECK_TIMEOUT = 20.0

_FULL_SHA = re.compile(r"[0-9a-f]{40}")


class Result(StrEnum):
    """What a deploy request did, for CI to act on."""

    # The host was asked to upgrade, or already is upgrading, to the commit.
    REQUESTED = "requested"
    # The commit is running already.
    CURRENT = "current"
    # Notify mode: the update check found the commit, and the UI offers it.
    NOTIFIED = "notified"
    # The commit isn't master's head any more, so a later commit's deploy covers it.
    SUPERSEDED = "superseded"
    # Not yet: try again shortly.
    RETRY = "retry"
    # Not possible without someone fixing something.
    REFUSED = "refused"


HTTP_STATUS = {
    Result.REQUESTED: 202,
    Result.CURRENT: 200,
    Result.NOTIFIED: 200,
    Result.SUPERSEDED: 200,
    Result.RETRY: 503,
    Result.REFUSED: 409,
}


@dataclass(frozen=True)
class Outcome:
    result: Result
    detail: str

    @property
    def http_status(self) -> int:
        return HTTP_STATUS[self.result]


def parse_sha(value: object) -> str | None:
    """A full lowercase commit SHA, or None."""
    sha = value.strip().lower() if isinstance(value, str) else ""
    return sha if _FULL_SHA.fullmatch(sha) else None


def check_for_update(now: datetime) -> UpdateCheckState | None:
    """Run the version check now, and return its result if it got one since ``now``."""
    repo = settings.NETRECON_GITHUB_REPO
    update_check.run(
        version.running_sha(),
        repo=repo,
        ghcr_repo=version.parse_ghcr_repo(settings.NETRECON_IMAGE) or repo,
        timeout=UPDATE_CHECK_TIMEOUT,
    )
    state = UpdateCheckState.objects.filter(pk=1).first()
    if state is None or state.checked_at is None or state.checked_at < now:
        return None
    return state


def _check_outcome(state: UpdateCheckState | None, sha: str) -> Outcome | None:
    """Why the update check's result rules ``sha`` out, or None if it's master's head with an image."""
    if state is None:
        # The Health page shows the check's error, which can be an exception's message.
        return Outcome(Result.RETRY, "update check failed; see Health")
    if state.target_sha != sha:
        return Outcome(Result.SUPERSEDED, f"master is at {version.short_sha(state.target_sha)}")
    match state.status:
        case UpdateCheckState.Status.IMAGE_PENDING:
            return Outcome(Result.RETRY, "image not published")
        case UpdateCheckState.Status.UPDATE_AVAILABLE if state.image_available:
            return None
        case UpdateCheckState.Status.DIVERGED:
            return Outcome(Result.REFUSED, "running commit not on master")
        case _:
            return Outcome(Result.REFUSED, f"update check: {state.status}")


def notify(sha: str, now: datetime) -> Outcome:
    """Run the update check, so the UI offers ``sha`` if it's master's head with a published image."""
    running = version.running_sha().strip().lower()
    if running and upgrade.same_commit(running, sha):
        return Outcome(Result.CURRENT, f"running {version.short_sha(sha)}")
    if (outcome := _check_outcome(check_for_update(now), sha)) is not None:
        return outcome
    return Outcome(Result.NOTIFIED, f"notify mode: {version.short_sha(sha)} available")


def deploy(sha: str, client_id: str, now: datetime) -> Outcome:
    """Ask the host to upgrade to ``sha`` if it's master's head with a published image.

    In notify mode, only run the update check."""
    if DeploySettings.current_mode() == DeploySettings.Mode.NOTIFY:
        return notify(sha, now)
    upgrade_dir = settings.NETRECON_UPGRADE_DIR
    running = version.running_sha().strip().lower()
    snapshot = upgrade.load_snapshot(upgrade_dir, now=now, include_log=False)
    if snapshot.is_active:
        if upgrade.same_commit(snapshot.target_sha, sha):
            return Outcome(Result.REQUESTED, "upgrade running")
        return Outcome(Result.RETRY, "upgrade already running")
    if running and upgrade.same_commit(running, sha):
        return Outcome(Result.CURRENT, f"running {version.short_sha(sha)}")
    if problem := upgrade.request_problem(upgrade_dir, snapshot):
        return Outcome(Result.REFUSED, problem)
    assert upgrade_dir is not None
    if (outcome := _check_outcome(check_for_update(now), sha)) is not None:
        return outcome
    try:
        upgrade.write_request(
            upgrade_dir, from_sha=running, target_sha=sha, requested_by=f"deploy {client_id}", requested_at=now
        )
    except OSError:
        logger.exception("deploy: could not write the upgrade request")
        return Outcome(Result.REFUSED, "could not request upgrade")
    return Outcome(Result.REQUESTED, f"upgrade to {version.short_sha(sha)} requested")


def status(now: datetime) -> dict[str, object]:
    """The upgrade's state and its phases so far, for CI to poll."""
    snapshot = upgrade.load_snapshot(settings.NETRECON_UPGRADE_DIR, now=now, include_log=False)
    return {
        "state": snapshot.state,
        "summary": snapshot.summary,
        "target_sha": snapshot.target_sha,
        "running_sha": snapshot.running_sha,
        "phases": [
            {"name": phase.name, "seconds": phase.seconds, "running": phase.running} for phase in snapshot.phases
        ],
    }
