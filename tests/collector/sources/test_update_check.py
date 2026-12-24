import http.client
import http.server
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import override

import pytest

from netrecon.collector import httpclient
from netrecon.collector.sources import update_check
from netrecon.collector.sources.update_check import (
    CompareResponse,
    CompareResult,
    GhcrResponse,
    Outcome,
    ShaResponse,
)
from netrecon.inventory.models import Event, ScanRun, UpdateCheckState
from tests.collector.fakes import http_server
from tests.fixtures import read_fixture

T0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
SHA_OLD = "1111111111111111111111111111111111111111"
SHA_NEW = "2222222222222222222222222222222222222222"


@contextmanager
def _local_server(
    handler_fn: Callable[[http.server.BaseHTTPRequestHandler, str], None],
) -> Iterator[str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            handler_fn(self, "GET")

        def do_HEAD(self) -> None:
            handler_fn(self, "HEAD")

        @override
        def log_message(self, format: str, *args: object) -> None:
            return

    with http_server(Handler) as url:
        yield url


def test_parse_sha_body() -> None:
    assert update_check.parse_sha_body(f"  {SHA_NEW.upper()}\n") == SHA_NEW
    assert update_check.parse_sha_body("1234567") is None
    assert update_check.parse_sha_body("not-a-sha") is None


def test_parse_compare_response() -> None:
    parsed = update_check.parse_compare_response(read_fixture("github_compare_ahead.json"))
    assert parsed == CompareResult(status="ahead", ahead_by=3, behind_by=0)
    assert update_check.parse_compare_response("{") is None
    assert update_check.parse_compare_response('{"status": "weird", "ahead_by": 1, "behind_by": 0}') is None
    assert update_check.parse_compare_response('{"status": "ahead", "ahead_by": true, "behind_by": 0}') is None


def test_parse_ghcr_token() -> None:
    assert update_check.parse_ghcr_token(read_fixture("ghcr_token.json")) == "example-anonymous-pull-token"
    assert update_check.parse_ghcr_token("{}") is None
    assert update_check.parse_ghcr_token('{"token": ""}') is None
    assert update_check.parse_ghcr_token("not json") is None


def test_fetch_master_sha_http_outcomes() -> None:
    seen_headers: dict[str, str] = {}
    reset_ts = int((T0 + timedelta(minutes=45)).timestamp())

    def handle(req: http.server.BaseHTTPRequestHandler, method: str) -> None:
        seen_headers.clear()
        seen_headers.update({k.lower(): v for k, v in req.headers.items()})
        if req.path == "/repos/ok/repo/commits/master":
            body = (SHA_NEW + "\n").encode()
            req.send_response(200)
            req.send_header("Content-Length", str(len(body)))
            req.end_headers()
            req.wfile.write(body)
        elif req.path == "/repos/rl/repo/commits/master":
            req.send_response(403)
            req.send_header("X-RateLimit-Remaining", "0")
            req.send_header("X-RateLimit-Reset", str(reset_ts))
            req.end_headers()
        elif req.path == "/repos/retry/repo/commits/master":
            req.send_response(429)
            req.send_header("Retry-After", "120")
            req.end_headers()
        elif req.path == "/repos/bad/repo/commits/master":
            req.send_response(200)
            req.end_headers()
            req.wfile.write(b"not-a-sha")
        else:
            req.send_response(500)
            req.end_headers()

    with _local_server(handle) as base:
        ok = update_check.fetch_master_sha("ok/repo", timeout=5.0, api_base=base, now=T0)
        assert ok == ShaResponse(Outcome.OK, sha=SHA_NEW)
        assert seen_headers["accept"] == "application/vnd.github.sha"
        assert seen_headers["user-agent"] == httpclient.USER_AGENT

        rl = update_check.fetch_master_sha("rl/repo", timeout=5.0, api_base=base, now=T0)
        assert rl.outcome == Outcome.RATE_LIMITED
        assert rl.rate_limited_until == T0 + timedelta(minutes=45)

        retry = update_check.fetch_master_sha("retry/repo", timeout=5.0, api_base=base, now=T0)
        assert retry.outcome == Outcome.RATE_LIMITED
        assert retry.rate_limited_until == T0 + timedelta(seconds=120)

        bad = update_check.fetch_master_sha("bad/repo", timeout=5.0, api_base=base, now=T0)
        assert bad.outcome == Outcome.ERROR

        err = update_check.fetch_master_sha("err/repo", timeout=5.0, api_base=base, now=T0)
        assert err == ShaResponse(Outcome.ERROR, error="HTTP 500")


def test_fetch_compare_http_outcomes() -> None:
    fixture = read_fixture("github_compare_ahead.json").encode()

    def handle(req: http.server.BaseHTTPRequestHandler, method: str) -> None:
        if req.path == f"/repos/ok/repo/compare/{SHA_OLD}...{SHA_NEW}?per_page=1":
            req.send_response(200)
            req.send_header("Content-Length", str(len(fixture)))
            req.end_headers()
            req.wfile.write(fixture)
        elif req.path.startswith("/repos/missing/"):
            req.send_response(404)
            req.end_headers()
        elif req.path.startswith("/repos/big/"):
            req.send_response(200)
            req.send_header("Content-Length", "9999999")
            req.end_headers()
        elif req.path.startswith("/repos/slow/"):
            time.sleep(0.5)
            req.send_response(200)
            req.end_headers()
        else:
            req.send_response(502)
            req.end_headers()

    with _local_server(handle) as base:
        ok = update_check.fetch_compare("ok/repo", SHA_OLD, SHA_NEW, timeout=5.0, api_base=base, now=T0)
        assert ok == CompareResponse(Outcome.OK, result=CompareResult(status="ahead", ahead_by=3, behind_by=0))

        missing = update_check.fetch_compare("missing/repo", SHA_OLD, SHA_NEW, timeout=5.0, api_base=base, now=T0)
        assert missing == CompareResponse(Outcome.NOT_FOUND)

        big = update_check.fetch_compare("big/repo", SHA_OLD, SHA_NEW, timeout=5.0, api_base=base, max_bytes=128)
        assert big.outcome == Outcome.ERROR
        assert "exceeds 128 bytes" in big.error

        slow = update_check.fetch_compare("slow/repo", SHA_OLD, SHA_NEW, timeout=0.05, api_base=base)
        assert slow == CompareResponse(Outcome.ERROR, error="timed out")


def test_check_ghcr_image_http_outcomes() -> None:
    token_body = read_fixture("ghcr_token.json").encode()
    seen_auth: list[str] = []

    def handle(req: http.server.BaseHTTPRequestHandler, method: str) -> None:
        if method == "GET" and req.path.startswith("/token?"):
            req.send_response(200)
            req.send_header("Content-Length", str(len(token_body)))
            req.end_headers()
            req.wfile.write(token_body)
        elif method == "HEAD" and req.path == f"/v2/example/ok/manifests/sha-{SHA_NEW}":
            seen_auth.append(req.headers.get("Authorization", ""))
            req.send_response(200)
            req.end_headers()
        elif method == "HEAD" and req.path == f"/v2/example/pending/manifests/sha-{SHA_NEW}":
            req.send_response(404)
            req.end_headers()
        else:
            req.send_response(503)
            req.end_headers()

    with _local_server(handle) as base:
        assert update_check.check_ghcr_image("example/ok", SHA_NEW, timeout=5.0, ghcr_base=base) == GhcrResponse(
            Outcome.OK
        )
        assert seen_auth == ["Bearer example-anonymous-pull-token"]
        assert update_check.check_ghcr_image("example/pending", SHA_NEW, timeout=5.0, ghcr_base=base) == GhcrResponse(
            Outcome.NOT_FOUND
        )
        err = update_check.check_ghcr_image("example/err", SHA_NEW, timeout=5.0, ghcr_base=base)
        assert err == GhcrResponse(Outcome.ERROR, error="GHCR manifest HTTP 503")


def test_check_ghcr_image_times_out_mid_headers() -> None:
    release = threading.Event()

    def handle(req: http.server.BaseHTTPRequestHandler, method: str) -> None:
        if method == "GET":
            req.send_response(200)
            req.end_headers()
            req.wfile.write(read_fixture("ghcr_token.json").encode())
            return
        # A status and one header, then nothing until the client gives up.
        req.wfile.write(b"HTTP/1.1 200 OK\r\nX-Partial: yes\r\n")
        release.wait(5)

    with _local_server(handle) as base:
        try:
            result = update_check.check_ghcr_image("example/ok", SHA_NEW, timeout=0.5, ghcr_base=base)
        finally:
            release.set()
    assert result == GhcrResponse(Outcome.ERROR, error="GHCR manifest: timed out")


@pytest.mark.django_db
def test_run_skips_when_running_sha_unknown() -> None:
    called = False

    def fail_master(repo: str, /, *, timeout: float) -> ShaResponse:
        nonlocal called
        called = True
        return ShaResponse(Outcome.ERROR)

    assert update_check.run(
        "", repo="example/netrecon", ghcr_repo="example/netrecon", timeout=5.0, fetch_master=fail_master
    )
    assert not called
    assert not ScanRun.objects.exists()
    assert not UpdateCheckState.objects.exists()


@pytest.mark.django_db
def test_run_up_to_date_skips_compare_and_ghcr() -> None:
    def fail_compare(repo: str, base: str, head: str, /, *, timeout: float) -> CompareResponse:
        raise AssertionError("compare should not be called when up to date")

    def fail_ghcr(ghcr_repo: str, target: str, /, *, timeout: float) -> GhcrResponse:
        raise AssertionError("ghcr should not be called when up to date")

    ok = update_check.run(
        SHA_NEW,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=fail_compare,
        check_ghcr=fail_ghcr,
        now=T0,
    )
    assert ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == UpdateCheckState.Status.UP_TO_DATE
    assert state.running_sha == SHA_NEW
    assert state.target_sha == SHA_NEW
    assert state.ahead_by == 0
    assert not state.image_available
    assert ScanRun.objects.get(source=update_check.SOURCE).status == ScanRun.Status.OK


@pytest.mark.django_db
def test_run_update_available_when_ghcr_image_exists() -> None:
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=lambda repo, base, head, *, timeout: CompareResponse(
            Outcome.OK, result=CompareResult(status="ahead", ahead_by=4, behind_by=0)
        ),
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.OK),
        now=T0,
    )
    assert ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == UpdateCheckState.Status.UPDATE_AVAILABLE
    assert state.running_sha == SHA_OLD
    assert state.target_sha == SHA_NEW
    assert state.ahead_by == 4
    assert state.image_available is True
    assert state.last_error == ""


@pytest.mark.django_db
def test_run_image_pending_when_ghcr_returns_404() -> None:
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=lambda repo, base, head, *, timeout: CompareResponse(
            Outcome.OK, result=CompareResult(status="ahead", ahead_by=2, behind_by=0)
        ),
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.NOT_FOUND),
        now=T0,
    )
    assert ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == UpdateCheckState.Status.IMAGE_PENDING
    assert state.ahead_by == 2
    assert state.image_available is False


@pytest.mark.django_db
def test_run_ghcr_error_marks_failed() -> None:
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=lambda repo, base, head, *, timeout: CompareResponse(
            Outcome.OK, result=CompareResult(status="ahead", ahead_by=2, behind_by=0)
        ),
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.ERROR, error="GHCR manifest HTTP 503"),
        now=T0,
    )
    assert not ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == ""
    assert state.checked_at is None
    assert state.attempted_at == T0
    assert state.image_available is False
    assert state.last_error == "GHCR manifest HTTP 503"
    run = ScanRun.objects.get(source=update_check.SOURCE)
    assert run.status == ScanRun.Status.FAILED
    assert run.error == "GHCR manifest HTTP 503"


@pytest.mark.django_db
@pytest.mark.parametrize(
    "compare_resp",
    [
        CompareResponse(Outcome.NOT_FOUND),
        CompareResponse(Outcome.OK, result=CompareResult(status="behind", ahead_by=0, behind_by=2)),
        CompareResponse(Outcome.OK, result=CompareResult(status="diverged", ahead_by=1, behind_by=1)),
    ],
)
def test_run_diverged_and_unknown_commits(compare_resp: CompareResponse) -> None:
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=lambda repo, base, head, *, timeout: compare_resp,
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.OK),
        now=T0,
    )
    assert ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == UpdateCheckState.Status.DIVERGED
    assert state.ahead_by == 0
    assert state.image_available is False


@pytest.mark.django_db
def test_run_rate_limit_and_cooldown() -> None:
    until = T0 + timedelta(minutes=30)
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(
            Outcome.RATE_LIMITED, rate_limited_until=until, error="HTTP 403 rate limited"
        ),
        now=T0,
    )
    assert ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == ""
    assert state.last_error == "HTTP 403 rate limited"
    assert state.rate_limited_until == until
    assert ScanRun.objects.get(source=update_check.SOURCE).status == ScanRun.Status.OK

    # Subsequent call during cooldown skips network requests entirely.
    def fail_master(repo: str, /, *, timeout: float) -> ShaResponse:
        raise AssertionError("should not call GitHub during rate-limit cooldown")

    assert update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=fail_master,
        now=T0 + timedelta(minutes=10),
    )


@pytest.mark.django_db
def test_run_github_error_marks_failed() -> None:
    ok = update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.ERROR, error="timed out"),
        now=T0,
    )
    assert not ok
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == ""
    assert state.last_error == "timed out"
    assert ScanRun.objects.get(source=update_check.SOURCE).status == ScanRun.Status.FAILED
    assert not Event.objects.exists()


@pytest.mark.django_db
def test_run_error_keeps_last_good_result() -> None:
    def available(repo: str, base: str, head: str, /, *, timeout: float) -> CompareResponse:
        return CompareResponse(Outcome.OK, result=CompareResult(status="ahead", ahead_by=4, behind_by=0))

    assert update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=available,
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.OK),
        now=T0,
    )
    later = T0 + timedelta(hours=1)
    assert not update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.ERROR, error="timed out"),
        now=later,
    )
    state = UpdateCheckState.objects.get(pk=1)
    assert state.status == UpdateCheckState.Status.UPDATE_AVAILABLE
    assert (state.target_sha, state.ahead_by, state.image_available) == (SHA_NEW, 4, True)
    assert (state.checked_at, state.attempted_at, state.last_error) == (T0, later, "timed out")

    # Success clears the error.
    assert update_check.run(
        SHA_OLD,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.OK, sha=SHA_NEW),
        fetch_compare_fn=available,
        check_ghcr=lambda ghcr_repo, target, *, timeout: GhcrResponse(Outcome.OK),
        now=later,
    )
    assert UpdateCheckState.objects.get(pk=1).last_error == ""

    # A different running SHA doesn't keep the old result.
    assert not update_check.run(
        SHA_NEW,
        repo="example/netrecon",
        ghcr_repo="example/netrecon",
        timeout=5.0,
        fetch_master=lambda repo, *, timeout: ShaResponse(Outcome.ERROR, error="timed out"),
        now=later,
    )
    state = UpdateCheckState.objects.get(pk=1)
    assert (state.running_sha, state.status, state.target_sha, state.image_available) == (SHA_NEW, "", "", False)


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"Retry-After": "60", "X-RateLimit-Reset": "1"}, T0 + timedelta(seconds=60)),
        ({"X-RateLimit-Reset": str(int(T0.timestamp()) + 90)}, T0 + timedelta(seconds=90)),
        # Already lifted.
        ({"X-RateLimit-Reset": "1"}, T0 + timedelta(seconds=1)),
        ({"Retry-After": "soon"}, T0 + update_check.DEFAULT_RATE_LIMIT_COOLDOWN),
    ],
)
def test_parse_rate_limit_until(headers: dict[str, str], expected: datetime) -> None:
    message = http.client.HTTPMessage()
    for name, value in headers.items():
        message[name] = value
    assert update_check._parse_rate_limit_until(message, T0) == expected
