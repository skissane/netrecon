"""Tests for install/ci_deploy.py, which uses only the standard library, so these don't use Django either."""

import contextlib
import http.server
import io
import json
import subprocess
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import override

import pytest

from install import ci_deploy

SHA = "2222222222222222222222222222222222222222"
OLD = "1111111111111111111111111111111111111111"
NEWER = "3333333333333333333333333333333333333333"
ENV = {
    "DEPLOY_HOSTNAME": "netrecon.example.com",
    "DEPLOY_CLIENT_ID": "id.access",
    "DEPLOY_CLIENT_SECRET": "not-a-real-secret",
    "DEPLOY_SHA": SHA,
}

type Answer = tuple[int, object] | OSError


class FakeNetrecon:
    """Answers each POST and GET in turn, and records the requests."""

    def __init__(self, posts: list[Answer], gets: list[Answer] | None = None) -> None:
        self.answers = {"POST": posts, "GET": gets or []}
        self.requests: list[tuple[str, str, dict[str, str], bytes | None]] = []
        self.slept = 0.0

    def send(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        self.requests.append((method, url, dict(headers), body))
        answer = self.answers[method].pop(0)
        if isinstance(answer, OSError):
            raise answer
        status, payload = answer
        return status, payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def sleep(self, seconds: float) -> None:
        self.slept += seconds

    def clock(self) -> float:
        return self.slept


def status(
    state: str, target: str = SHA, running: str = OLD, summary: str = "", phases: object = None
) -> tuple[int, object]:
    body = {"state": state, "summary": summary or state, "target_sha": target, "running_sha": running}
    return 200, body if phases is None else {**body, "phases": phases}


def run(fake: FakeNetrecon, env: Mapping[str, str] = ENV) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ci_deploy.main(env, fake.send, fake.sleep, fake.clock)
    return code, out.getvalue()


def test_deploys_and_waits_through_the_restart() -> None:
    fake = FakeNetrecon(
        [(202, {"result": "requested", "detail": "upgrade to 2222222 requested"})],
        [
            status("requested"),
            status("running", summary="running (5s)"),
            OSError("connection reset"),
            (502, b"<html>Bad gateway</html>"),
            status("ok", running=SHA, summary="ok (2222222)"),
        ],
    )
    code, out = run(fake)
    assert code == 0, out
    assert out.splitlines() == [
        "deploy: requested: upgrade to 2222222 requested",
        "status: requested",
        "status: running (5s)",
        "GET /api/v1/deploy/status/: connection reset",
        "GET /api/v1/deploy/status/: HTTP 502",
        "status: ok (2222222)",
        "2222222 deployed",
    ]
    method, url, headers, body = fake.requests[0]
    assert (method, url, body) == (
        "POST",
        "https://netrecon.example.com/api/v1/deploy/",
        json.dumps({"sha": SHA}).encode(),
    )
    assert headers["CF-Access-Client-Id"] == "id.access"
    assert headers["CF-Access-Client-Secret"] == "not-a-real-secret"
    assert "not-a-real-secret" not in out


def test_reports_the_phases(tmp_path: Path) -> None:
    git = {"name": "git", "seconds": 2.04, "running": False}
    fake = FakeNetrecon(
        [(202, {"result": "requested", "detail": "upgrade to 2222222 requested"})],
        [
            status("running", summary="running (5s)", phases=[{**git, "seconds": None, "running": True}]),
            status("running", summary="running (5s)", phases=[git, {"name": "image", "running": True}]),
            status(
                "ok",
                running=SHA,
                summary="ok (2222222)",
                phases=[git, {"name": "check", "seconds": 81.4}, "junk", {"seconds": 1}],
            ),
        ],
    )
    summary = tmp_path / "summary.md"
    code, out = run(fake, {**ENV, "GITHUB_STEP_SUMMARY": str(summary)})
    assert code == 0, out
    assert out.splitlines() == [
        "deploy: requested: upgrade to 2222222 requested",
        "status: running (5s); git",
        "status: running (5s); image",
        "status: ok (2222222)",
        "phases: git 2.0s, check 1m 21s",
        "2222222 deployed",
    ]
    assert summary.read_text() == (
        "### Deploy 2222222\n\n| Phase | Time |\n| --- | --: |\n| git | 2.0s |\n| check | 1m 21s |\n"
        "| total | 1m 23s |\n"
    )


def test_reports_the_phases_of_a_failed_deploy() -> None:
    failed = status("failed", summary="failed (exit 1)", phases=[{"name": "check", "seconds": None}])
    code, out = run(FakeNetrecon([(202, {"result": "requested", "detail": ""})], [failed]))
    assert code == 1
    assert out.splitlines()[-2:] == ["phases: check ?", "::error::deploy failed: failed (exit 1)"]


def test_retries_until_the_image_is_published() -> None:
    fake = FakeNetrecon(
        [
            (503, {"result": "retry", "detail": "image not published"}),
            (502, b"bad gateway"),
            (200, {"result": "current", "detail": "running 2222222"}),
        ]
    )
    code, out = run(fake)
    assert (code, fake.slept) == (0, 2 * ci_deploy.RETRY_EVERY)
    assert out.splitlines()[-1] == "2222222 current"


def test_gives_up_retrying() -> None:
    fake = FakeNetrecon([(503, {"result": "retry", "detail": "upgrade already running"})] * 100)
    code, out = run(fake)
    assert code == 1
    assert out.splitlines()[-1] == "::error::deploy failed: gave up retrying"


@pytest.mark.parametrize(
    ("posts", "gets"),
    [
        ([(200, {"result": "superseded", "detail": "master is at 3333333"})], []),
        ([(202, {"result": "requested", "detail": ""})], [status("requested", target=NEWER)]),
    ],
)
def test_superseded_is_not_a_failure(posts: list[Answer], gets: list[Answer]) -> None:
    code, out = run(FakeNetrecon(posts, gets))
    assert code == 0
    assert out.splitlines()[-1] == "::notice::2222222 superseded; a later commit's deploy covers it"


def test_notified_doesnt_wait() -> None:
    fake = FakeNetrecon([(200, {"result": "notified", "detail": "notify mode: 2222222 available"})], [])
    code, out = run(fake)
    assert code == 0, out
    assert out.splitlines() == [
        "deploy: notified: notify mode: 2222222 available",
        "::notice::2222222 not deployed: notify mode",
    ]
    assert [request[0] for request in fake.requests] == ["POST"]


@pytest.mark.parametrize(
    ("posts", "gets", "error"),
    [
        ([(409, {"result": "refused", "detail": "preflight failed: dirty"})], [], "preflight failed: dirty"),
        ([(400, {"detail": "bad sha"})], [], "bad sha"),
        ([(302, b"")], [], "POST /api/v1/deploy/: HTTP 302: Access refused the service token"),
        ([(403, b"<html>")], [], "HTTP 403: Access refused the service token"),
        (
            [(202, {"result": "requested", "detail": ""})],
            [status("failed", summary="failed (exit 1)")],
            "failed (exit 1)",
        ),
        (
            [(202, {"result": "requested", "detail": ""})],
            [status("running")] * 1000,
            "timed out; last status: running",
        ),
    ],
)
def test_failures(posts: list[Answer], gets: list[Answer], error: str) -> None:
    code, out = run(FakeNetrecon(posts, gets))
    assert code == 1
    assert out.splitlines()[-1].startswith("::error::deploy failed: ")
    assert error in out.splitlines()[-1]


def test_configuration() -> None:
    code, out = run(FakeNetrecon([]), {"DEPLOY_HOSTNAME": " "})
    assert (code, out) == (0, "::notice::deploy skipped: DEPLOY_HOSTNAME not set\n")
    code, out = run(FakeNetrecon([]), {"DEPLOY_HOSTNAME": "netrecon.example.com", "DEPLOY_SHA": SHA})
    assert (code, out) == (1, "::error::deploy failed: DEPLOY_CLIENT_ID, DEPLOY_CLIENT_SECRET not set\n")


def test_urllib_send_doesnt_follow_redirects() -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            body = b'{"ok": true}'
            self.send_response(404 if self.path == "/missing" else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        @override
        def log_message(self, format: str, *args: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        assert ci_deploy.urllib_send("GET", f"{base}/redirect", {}, None)[0] == 302
        assert ci_deploy.urllib_send("GET", f"{base}/missing", {}, None) == (404, b'{"ok": true}')
        assert ci_deploy.urllib_send("GET", f"{base}/", {}, None) == (200, b'{"ok": true}')
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_runs_as_a_program() -> None:
    script = Path(ci_deploy.__file__)
    result = subprocess.run([sys.executable, "-I", str(script)], capture_output=True, text=True, env={}, check=True)
    assert result.stdout == "::notice::deploy skipped: DEPLOY_HOSTNAME not set\n"
