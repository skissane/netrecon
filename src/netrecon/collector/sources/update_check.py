"""Check GitHub and GHCR for a newer published netrecon image.

Three layers:
- Bounded stdlib HTTPS clients (``fetch_master_sha``, ``fetch_compare``,
  ``check_ghcr_image``) using unauthenticated GitHub REST API and anonymous
  GHCR pull tokens.
- Pure response parsers (``parse_sha_body``, ``parse_compare_response``,
  ``parse_ghcr_token``).
- Orchestration and database persistence (``run``) updating the singleton
  ``UpdateCheckState`` row and recording a ``ScanRun``.
"""

import contextlib
import dataclasses
import http.client
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol

from django.utils import timezone

from netrecon.core import version
from netrecon.inventory.models import ScanRun, UpdateCheckState

logger = logging.getLogger(__name__)

SOURCE = "update_check"
USER_AGENT = "netrecon"
GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
GHCR_BASE = "https://ghcr.io"

MAX_SHA_BYTES = 1024
MAX_COMPARE_BYTES = 2 * 1024 * 1024
MAX_TOKEN_BYTES = 64 * 1024
_READ_CHUNK_BYTES = 16 * 1024

DEFAULT_RATE_LIMIT_COOLDOWN = timedelta(hours=1)

GHCR_MANIFEST_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)

_FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
_COMPARE_STATUSES = frozenset({"ahead", "behind", "identical", "diverged"})


class Outcome(StrEnum):
    OK = "ok"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


@dataclasses.dataclass(frozen=True)
class CompareResult:
    """Parsed summary of a GitHub ``/compare/{base}...{head}`` response."""

    status: str
    ahead_by: int
    behind_by: int


@dataclasses.dataclass(frozen=True)
class ShaResponse:
    """Outcome of fetching the ``master`` tip SHA from GitHub."""

    outcome: Outcome
    sha: str = ""
    rate_limited_until: datetime | None = None
    error: str = ""


@dataclasses.dataclass(frozen=True)
class CompareResponse:
    """Outcome of comparing the running SHA against ``master`` on GitHub."""

    outcome: Outcome
    result: CompareResult | None = None
    rate_limited_until: datetime | None = None
    error: str = ""


@dataclasses.dataclass(frozen=True)
class GhcrResponse:
    """Outcome of checking whether ``sha-<target>`` exists on GHCR."""

    outcome: Outcome
    error: str = ""


class MasterFetcher(Protocol):
    def __call__(self, repo: str, /, *, timeout: float) -> ShaResponse: ...


class CompareFetcher(Protocol):
    def __call__(self, repo: str, base_sha: str, head_sha: str, /, *, timeout: float) -> CompareResponse: ...


class GhcrChecker(Protocol):
    def __call__(self, ghcr_repo: str, target_sha: str, /, *, timeout: float) -> GhcrResponse: ...


@dataclasses.dataclass(frozen=True)
class _HttpResult:
    status: int | None
    headers: http.client.HTTPMessage | None = None
    body: bytes = b""
    error: str = ""


def parse_sha_body(body: str) -> str | None:
    """Validate a plain-text 40-character hex commit SHA, returning it lowercased or None."""
    cleaned = body.strip()
    if not _FULL_SHA.fullmatch(cleaned):
        return None
    return cleaned.lower()


def parse_compare_response(body: str) -> CompareResult | None:
    """Parse a GitHub compare JSON payload into a ``CompareResult``, or None if malformed."""
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    status = data.get("status")
    ahead_by = data.get("ahead_by")
    behind_by = data.get("behind_by")
    if not isinstance(status, str) or status not in _COMPARE_STATUSES:
        return None
    if not isinstance(ahead_by, int) or isinstance(ahead_by, bool) or ahead_by < 0:
        return None
    if not isinstance(behind_by, int) or isinstance(behind_by, bool) or behind_by < 0:
        return None
    return CompareResult(status=status, ahead_by=ahead_by, behind_by=behind_by)


def parse_ghcr_token(body: str) -> str | None:
    """Extract the bearer token from a GHCR ``/token`` JSON response, or None."""
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    token = data.get("token")
    if not isinstance(token, str) or not token.strip():
        return None
    return token.strip()


def _parse_rate_limit_until(headers: http.client.HTTPMessage | None, now: datetime) -> datetime:
    """Compute when a GitHub rate limit lifts from ``Retry-After`` or ``X-RateLimit-Reset``."""
    if headers is not None:
        retry_after = headers.get("Retry-After")
        if retry_after is not None:
            try:
                seconds = int(retry_after.strip())
            except ValueError:
                seconds = 0
            if seconds > 0:
                return now + timedelta(seconds=seconds)
        reset_raw = headers.get("X-RateLimit-Reset")
        if reset_raw is not None:
            try:
                reset_epoch = int(reset_raw.strip())
            except ValueError:
                reset_epoch = 0
            if reset_epoch > 0:
                reset_at = datetime.fromtimestamp(reset_epoch, tz=UTC)
                if reset_at > now:
                    return reset_at
                return now + timedelta(seconds=1)
    return now + DEFAULT_RATE_LIMIT_COOLDOWN


def _is_github_rate_limit(status: int, headers: http.client.HTTPMessage | None) -> bool:
    if status == 429:
        return True
    if status != 403 or headers is None:
        return False
    if headers.get("Retry-After") is not None:
        return True
    remaining = headers.get("X-RateLimit-Remaining")
    return remaining is not None and remaining.strip() == "0"


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
) -> _HttpResult:
    """Perform one bounded HTTP(S) request without following redirects."""
    if timeout <= 0:
        return _HttpResult(status=None, error="timed out")

    deadline = time.monotonic() + timeout
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return _HttpResult(status=None, error="invalid URL")

    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.hostname:
        return _HttpResult(status=None, error="invalid URL")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            port or 443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(parsed.hostname, port or 80, timeout=timeout)

    expired = threading.Event()
    watchdog: threading.Timer | None = None
    try:
        conn.connect()
        sock = conn.sock

        def abort() -> None:
            expired.set()
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _HttpResult(status=None, error="timed out")
        watchdog = threading.Timer(remaining, abort)
        watchdog.daemon = True
        watchdog.start()

        request_headers = {"User-Agent": USER_AGENT, "Connection": "close", **headers}
        conn.request(method, path, headers=request_headers)
        response = conn.getresponse()

        if method == "HEAD":
            if expired.is_set():
                return _HttpResult(status=None, error="timed out")
            return _HttpResult(status=response.status, headers=response.msg)

        raw_length = response.getheader("Content-Length")
        if raw_length is not None:
            try:
                content_length = int(raw_length)
            except ValueError:
                content_length = -1
            if content_length > max_bytes:
                return _HttpResult(status=None, error=f"response exceeds {max_bytes} bytes")

        chunks = bytearray()
        while chunk := response.read1(_READ_CHUNK_BYTES):
            chunks.extend(chunk)
            if len(chunks) > max_bytes:
                return _HttpResult(status=None, error=f"response exceeds {max_bytes} bytes")
        if expired.is_set():
            return _HttpResult(status=None, error="timed out")
        return _HttpResult(status=response.status, headers=response.msg, body=bytes(chunks))
    except (OSError, http.client.HTTPException) as error:
        if expired.is_set():
            return _HttpResult(status=None, error="timed out")
        return _HttpResult(status=None, error=str(error) or type(error).__name__)
    finally:
        if watchdog is not None:
            watchdog.cancel()
        with contextlib.suppress(OSError):
            conn.close()


def fetch_master_sha(
    repo: str,
    *,
    timeout: float,
    api_base: str = GITHUB_API_BASE,
    now: datetime | None = None,
) -> ShaResponse:
    """Fetch the current commit SHA on ``master`` via the unauthenticated GitHub REST API."""
    url = f"{api_base.rstrip('/')}/repos/{repo}/commits/master"
    result = _http_request(
        "GET",
        url,
        headers={
            "Accept": "application/vnd.github.sha",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        },
        timeout=timeout,
        max_bytes=MAX_SHA_BYTES,
    )
    if result.status is None:
        return ShaResponse(Outcome.ERROR, error=result.error or "request failed")
    if _is_github_rate_limit(result.status, result.headers):
        until = _parse_rate_limit_until(result.headers, now or timezone.now())
        return ShaResponse(
            Outcome.RATE_LIMITED,
            rate_limited_until=until,
            error=f"HTTP {result.status} rate limited",
        )
    if result.status != 200:
        return ShaResponse(Outcome.ERROR, error=f"HTTP {result.status}")
    sha = parse_sha_body(result.body.decode("utf-8", errors="replace"))
    if sha is None:
        return ShaResponse(Outcome.ERROR, error="invalid commit SHA in GitHub response")
    return ShaResponse(Outcome.OK, sha=sha)


def fetch_compare(
    repo: str,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float,
    api_base: str = GITHUB_API_BASE,
    max_bytes: int = MAX_COMPARE_BYTES,
    now: datetime | None = None,
) -> CompareResponse:
    """Compare ``base_sha...head_sha`` via the unauthenticated GitHub REST API."""
    url = f"{api_base.rstrip('/')}/repos/{repo}/compare/{base_sha}...{head_sha}?per_page=1"
    result = _http_request(
        "GET",
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        },
        timeout=timeout,
        max_bytes=max_bytes,
    )
    if result.status is None:
        return CompareResponse(Outcome.ERROR, error=result.error or "request failed")
    if _is_github_rate_limit(result.status, result.headers):
        until = _parse_rate_limit_until(result.headers, now or timezone.now())
        return CompareResponse(
            Outcome.RATE_LIMITED,
            rate_limited_until=until,
            error=f"HTTP {result.status} rate limited",
        )
    if result.status == 404:
        return CompareResponse(Outcome.NOT_FOUND)
    if result.status != 200:
        return CompareResponse(Outcome.ERROR, error=f"HTTP {result.status}")
    parsed = parse_compare_response(result.body.decode("utf-8", errors="replace"))
    if parsed is None:
        return CompareResponse(Outcome.ERROR, error="malformed GitHub compare response")
    return CompareResponse(Outcome.OK, result=parsed)


def check_ghcr_image(
    ghcr_repo: str,
    target_sha: str,
    *,
    timeout: float,
    ghcr_base: str = GHCR_BASE,
) -> GhcrResponse:
    """Check whether ``ghcr.io/<ghcr_repo>:sha-<target_sha>`` exists using an anonymous pull token."""
    deadline = time.monotonic() + timeout
    query = urllib.parse.urlencode({"service": "ghcr.io", "scope": f"repository:{ghcr_repo}:pull"})
    token_url = f"{ghcr_base.rstrip('/')}/token?{query}"
    token_result = _http_request(
        "GET",
        token_url,
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_bytes=MAX_TOKEN_BYTES,
    )
    if token_result.status is None:
        return GhcrResponse(Outcome.ERROR, error=f"GHCR token: {token_result.error or 'request failed'}")
    if token_result.status != 200:
        return GhcrResponse(Outcome.ERROR, error=f"GHCR token HTTP {token_result.status}")
    token = parse_ghcr_token(token_result.body.decode("utf-8", errors="replace"))
    if token is None:
        return GhcrResponse(Outcome.ERROR, error="invalid GHCR token response")

    remaining = deadline - time.monotonic()
    manifest_url = f"{ghcr_base.rstrip('/')}/v2/{ghcr_repo}/manifests/sha-{target_sha}"
    manifest_result = _http_request(
        "HEAD",
        manifest_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": GHCR_MANIFEST_ACCEPT,
        },
        timeout=remaining,
        max_bytes=0,
    )
    if manifest_result.status is None:
        return GhcrResponse(Outcome.ERROR, error=f"GHCR manifest: {manifest_result.error or 'request failed'}")
    if manifest_result.status == 200:
        return GhcrResponse(Outcome.OK)
    if manifest_result.status == 404:
        return GhcrResponse(Outcome.NOT_FOUND)
    return GhcrResponse(Outcome.ERROR, error=f"GHCR manifest HTTP {manifest_result.status}")


@dataclasses.dataclass(frozen=True)
class _Result:
    """One check's outcome: a ``status`` on success, else an ``error`` (rate limited if ``rate_limited_until``)."""

    status: UpdateCheckState.Status | None = None
    target_sha: str = ""
    ahead_by: int = 0
    image_available: bool = False
    error: str = ""
    rate_limited_until: datetime | None = None


def _same_commit(current_sha: str, target_sha: str) -> bool:
    if target_sha == current_sha:
        return True
    return len(current_sha) >= version.SHORT_SHA_LENGTH and target_sha.startswith(current_sha)


def _check(
    current_sha: str,
    *,
    repo: str,
    ghcr_repo: str,
    deadline: float,
    fetch_master: MasterFetcher,
    fetch_compare_fn: CompareFetcher,
    check_ghcr: GhcrChecker,
    now: datetime,
) -> _Result:
    master = fetch_master(repo, timeout=deadline - time.monotonic())
    if master.outcome == Outcome.RATE_LIMITED:
        return _Result(
            error=master.error or "rate limited",
            rate_limited_until=master.rate_limited_until or now + DEFAULT_RATE_LIMIT_COOLDOWN,
        )
    if master.outcome != Outcome.OK or not master.sha:
        return _Result(error=master.error or "master: request failed")
    if _same_commit(current_sha, master.sha):
        return _Result(UpdateCheckState.Status.UP_TO_DATE, target_sha=master.sha)

    compare = fetch_compare_fn(repo, current_sha, master.sha, timeout=deadline - time.monotonic())
    if compare.outcome == Outcome.RATE_LIMITED:
        return _Result(
            error=compare.error or "rate limited",
            rate_limited_until=compare.rate_limited_until or now + DEFAULT_RATE_LIMIT_COOLDOWN,
        )
    if compare.outcome == Outcome.NOT_FOUND:
        return _Result(UpdateCheckState.Status.DIVERGED, target_sha=master.sha)
    if compare.outcome != Outcome.OK or compare.result is None:
        return _Result(error=compare.error or "compare: request failed")
    if compare.result.status == "identical":
        return _Result(UpdateCheckState.Status.UP_TO_DATE, target_sha=master.sha)
    if compare.result.status != "ahead" or compare.result.ahead_by == 0:
        return _Result(UpdateCheckState.Status.DIVERGED, target_sha=master.sha)

    ahead_by = compare.result.ahead_by
    ghcr = check_ghcr(ghcr_repo, master.sha, timeout=deadline - time.monotonic())
    if ghcr.outcome == Outcome.OK:
        return _Result(
            UpdateCheckState.Status.UPDATE_AVAILABLE, target_sha=master.sha, ahead_by=ahead_by, image_available=True
        )
    if ghcr.outcome == Outcome.NOT_FOUND:
        return _Result(UpdateCheckState.Status.IMAGE_PENDING, target_sha=master.sha, ahead_by=ahead_by)
    return _Result(error=ghcr.error or "GHCR: request failed")


def run(
    running_sha: str,
    *,
    repo: str,
    ghcr_repo: str,
    timeout: float,
    fetch_master: MasterFetcher = fetch_master_sha,
    fetch_compare_fn: CompareFetcher = fetch_compare,
    check_ghcr: GhcrChecker = check_ghcr_image,
    now: datetime | None = None,
) -> bool:
    """Compare ``running_sha`` with ``master`` on GitHub and verify GHCR image availability.

    A failed check keeps the last good result for the same running SHA, and
    records the error beside it. Returns ``False`` only on a failed check.
    """
    current_sha = running_sha.strip().lower()
    if not current_sha:
        return True

    started = now or timezone.now()
    existing = UpdateCheckState.objects.filter(pk=1).first()
    if existing is not None and existing.rate_limited_until is not None and existing.rate_limited_until > started:
        return True
    # A different running SHA starts afresh: the last result was for another commit.
    state = existing if existing is not None and existing.running_sha == current_sha else None
    if state is None:
        state = UpdateCheckState(pk=1, running_sha=current_sha)

    deadline = time.monotonic() + timeout
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    try:
        result = _check(
            current_sha,
            repo=repo,
            ghcr_repo=ghcr_repo,
            deadline=deadline,
            fetch_master=fetch_master,
            fetch_compare_fn=fetch_compare_fn,
            check_ghcr=check_ghcr,
            now=started,
        )
    except Exception as error:
        result = _Result(error=str(error) or type(error).__name__)

    finished = now or timezone.now()
    state.attempted_at = finished
    state.last_error = result.error
    state.rate_limited_until = result.rate_limited_until
    if result.status is not None:
        state.status = result.status
        state.target_sha = result.target_sha
        state.ahead_by = result.ahead_by
        state.image_available = result.image_available
        state.checked_at = finished
    state.save()

    failed = result.status is None and result.rate_limited_until is None
    scan.status = ScanRun.Status.FAILED if failed else ScanRun.Status.OK
    scan.error = result.error if failed else ""
    scan.finished = finished
    scan.save()

    short = version.short_sha(current_sha)
    if result.rate_limited_until is not None:
        logger.warning("Source %s: rate limited: %s", SOURCE, result.error)
    elif failed:
        logger.warning("Source %s failed: %s", SOURCE, result.error)
    elif result.status == UpdateCheckState.Status.UPDATE_AVAILABLE:
        logger.info("Source %s: %s -> %s available", SOURCE, short, version.short_sha(result.target_sha))
    else:
        logger.info("Source %s: %s %s", SOURCE, short, result.status)
    return not failed
