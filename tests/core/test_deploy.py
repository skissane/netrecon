import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import Client
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector.sources import update_check
from netrecon.core import cf_access, deploy, upgrade
from netrecon.core.models import DeploySettings
from netrecon.inventory.models import UpdateCheckState
from tests.core.cf_jwt import AUD, TEAM_DOMAIN, sign_jwt
from tests.core.test_upgrade_views import SHA_NEW, SHA_OLD, _write_upgrade_dir

DEPLOY_AUD = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
CLIENT_ID = "0123456789abcdef0123456789abcdef.access"
SHA_NEWER = "3333333333333333333333333333333333333333"

type CheckResult = tuple[UpdateCheckState.Status, str, bool] | None


@pytest.fixture
def deploy_on(settings: Settings, tmp_path: Path, mock_jwks: dict[str, Any], db: None) -> Path:
    """Deploys on, in upgrade mode."""
    DeploySettings.objects.create(pk=1, mode=DeploySettings.Mode.UPGRADE)
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = TEAM_DOMAIN
    settings.NETRECON_CF_ACCESS_AUD = AUD
    settings.NETRECON_CF_DEPLOY_AUD = DEPLOY_AUD
    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset({CLIENT_ID})
    settings.NETRECON_UPGRADE_DIR = tmp_path
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_OLD}"
    _write_upgrade_dir(tmp_path)
    return tmp_path


@pytest.fixture
def token(rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]) -> str:
    return sign_jwt(rsa_keys[0], email=None, aud=DEPLOY_AUD, extra_claims={"common_name": CLIENT_ID, "sub": ""})


@pytest.fixture
def checks(monkeypatch: pytest.MonkeyPatch) -> list[CheckResult]:
    """What each update check finds: a status, master's head and whether its image exists, or None for a failure."""
    results: list[CheckResult] = []

    def fake_run(running_sha: str, **kwargs: Any) -> bool:
        result = results.pop(0)
        now = timezone.now()
        if result is None:
            UpdateCheckState.objects.update_or_create(
                pk=1, defaults={"running_sha": running_sha, "last_error": "HTTP 502", "attempted_at": now}
            )
            return False
        status, target, image = result
        UpdateCheckState.objects.update_or_create(
            pk=1,
            defaults={
                "running_sha": running_sha,
                "status": status,
                "target_sha": target,
                "ahead_by": 1,
                "image_available": image,
                "checked_at": now,
                "last_error": "",
            },
        )
        return True

    monkeypatch.setattr(update_check, "run", fake_run)
    return results


def post(client: Client, token: str | None, body: object) -> tuple[int, dict[str, str]]:
    headers = {cf_access.HEADER_NAME: token} if token else {}
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    response = client.post("/api/v1/deploy/", data, content_type="application/json", headers=headers)
    return response.status_code, response.json()


def request_file(upgrade_dir: Path) -> dict[str, str] | None:
    text = (upgrade_dir / upgrade.REQUEST_FILE).read_text()
    return json.loads(text) if text else None


AVAILABLE = (UpdateCheckState.Status.UPDATE_AVAILABLE, SHA_NEW, True)


@pytest.mark.django_db
def test_deploy_requests_upgrade(client: Client, deploy_on: Path, token: str, checks: list[CheckResult]) -> None:
    checks.append(AVAILABLE)
    status, body = post(client, token, {"sha": SHA_NEW.upper()})
    assert (status, body) == (202, {"result": "requested", "detail": "upgrade to 2222222 requested"})
    written = request_file(deploy_on)
    assert written is not None
    assert (written["from_sha"], written["target_sha"]) == (SHA_OLD, SHA_NEW)
    assert written["requested_by"] == f"deploy {CLIENT_ID}"

    # Asking again while it's requested says so, without checking again.
    assert post(client, token, {"sha": SHA_NEW}) == (202, {"result": "requested", "detail": "upgrade running"})
    assert post(client, token, {"sha": SHA_NEWER}) == (503, {"result": "retry", "detail": "upgrade already running"})

    response = client.get("/api/v1/deploy/status/", headers={cf_access.HEADER_NAME: token})
    assert response.status_code == 200
    assert response.json() == {
        "state": "requested",
        "summary": "requested (0s)",
        "target_sha": SHA_NEW,
        "running_sha": SHA_OLD,
        "phases": [],
    }
    assert "no-cache" in response["Cache-Control"]


@pytest.mark.django_db
def test_notify_mode_only_runs_the_check(
    client: Client, deploy_on: Path, token: str, checks: list[CheckResult]
) -> None:
    DeploySettings.objects.filter(pk=1).update(mode=DeploySettings.Mode.NOTIFY)
    checks.append(AVAILABLE)
    status, body = post(client, token, {"sha": SHA_NEW})
    assert (status, body) == (200, {"result": "notified", "detail": "notify mode: 2222222 available"})
    assert request_file(deploy_on) is None
    state = UpdateCheckState.objects.get(pk=1)
    assert (state.target_sha, state.status) == (SHA_NEW, UpdateCheckState.Status.UPDATE_AVAILABLE)

    # The same answers as in upgrade mode when the commit isn't on offer.
    checks.append((UpdateCheckState.Status.UPDATE_AVAILABLE, SHA_NEWER, True))
    assert post(client, token, {"sha": SHA_NEW}) == (200, {"result": "superseded", "detail": "master is at 3333333"})
    assert post(client, token, {"sha": SHA_OLD}) == (200, {"result": "current", "detail": "running 1111111"})

    # A failing preflight doesn't stop the check.
    _write_upgrade_dir(deploy_on, preflight_ok=False, preflight_reason="/opt/netrecon/current: no release installed")
    checks.append(AVAILABLE)
    assert post(client, token, {"sha": SHA_NEW})[1]["result"] == "notified"
    assert checks == []


@pytest.mark.django_db
def test_notify_is_the_default() -> None:
    assert DeploySettings.current_mode() == DeploySettings.Mode.NOTIFY
    DeploySettings.objects.create(pk=1, mode=DeploySettings.Mode.UPGRADE)
    assert DeploySettings.current_mode() == DeploySettings.Mode.UPGRADE
    assert str(DeploySettings.objects.get(pk=1)) == "Deploy settings (upgrade)"


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((UpdateCheckState.Status.UPDATE_AVAILABLE, SHA_NEWER, True), (200, "superseded", "master is at 3333333")),
        ((UpdateCheckState.Status.IMAGE_PENDING, SHA_NEW, False), (503, "retry", "image not published")),
        ((UpdateCheckState.Status.DIVERGED, SHA_NEW, False), (409, "refused", "running commit not on master")),
        ((UpdateCheckState.Status.UP_TO_DATE, SHA_NEW, False), (409, "refused", "update check: up_to_date")),
        (None, (503, "retry", "update check failed; see Health")),
    ],
)
@pytest.mark.django_db
def test_deploy_needs_masters_head_with_an_image(
    client: Client,
    deploy_on: Path,
    token: str,
    checks: list[CheckResult],
    result: CheckResult,
    expected: tuple[int, str, str],
) -> None:
    # An older good result doesn't count.
    UpdateCheckState.objects.create(
        pk=1,
        running_sha=SHA_OLD,
        status=UpdateCheckState.Status.UPDATE_AVAILABLE,
        target_sha=SHA_NEW,
        image_available=True,
        checked_at=timezone.now() - timedelta(minutes=5),
    )
    checks.append(result)
    status, body = post(client, token, {"sha": SHA_NEW})
    assert (status, body["result"], body["detail"]) == expected
    assert request_file(deploy_on) is None


@pytest.mark.django_db
def test_deploy_current_and_preflight(
    client: Client, deploy_on: Path, token: str, checks: list[CheckResult], settings: Settings
) -> None:
    assert post(client, token, {"sha": SHA_OLD}) == (200, {"result": "current", "detail": "running 1111111"})
    _write_upgrade_dir(deploy_on, preflight_ok=False, preflight_reason="/opt/netrecon/current: no release installed")
    status, body = post(client, token, {"sha": SHA_NEW})
    assert (status, body["detail"]) == (409, "preflight failed: /opt/netrecon/current: no release installed")
    settings.NETRECON_UPGRADE_DIR = None
    assert post(client, token, {"sha": SHA_NEW})[1]["detail"] == "upgrade dir not configured"
    assert checks == []


@pytest.mark.django_db
def test_deploy_request_write_fails(
    client: Client, deploy_on: Path, token: str, checks: list[CheckResult], monkeypatch: pytest.MonkeyPatch
) -> None:
    checks.append(AVAILABLE)

    def fail(*args: object, **kwargs: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(upgrade, "write_request", fail)
    status, body = post(client, token, {"sha": SHA_NEW})
    assert (status, body["detail"]) == (409, "could not request upgrade")


@pytest.mark.django_db
def test_deploy_auth_and_body(
    client: Client,
    deploy_on: Path,
    token: str,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
    checks: list[CheckResult],
    settings: Settings,
) -> None:
    assert post(client, None, {"sha": SHA_NEW}) == (403, {"detail": "forbidden"})
    user_token = sign_jwt(rsa_keys[0], aud=AUD)
    assert post(client, user_token, {"sha": SHA_NEW}) == (403, {"detail": "forbidden"})
    status, _ = post(client, token, {"sha": "abc1234"})
    assert status == 400
    assert post(client, token, b"[")[0] == 400
    assert post(client, token, b"x" * 2000)[0] == 413
    assert client.get("/api/v1/deploy/", headers={cf_access.HEADER_NAME: token}).status_code == 405
    assert client.post("/api/v1/deploy/status/", headers={cf_access.HEADER_NAME: token}).status_code == 405
    assert client.get("/api/v1/deploy/status/").status_code == 403
    assert request_file(deploy_on) is None

    settings.NETRECON_CF_DEPLOY_CLIENT_IDS = frozenset()
    headers = {cf_access.HEADER_NAME: token}
    assert client.post("/api/v1/deploy/", b"{}", content_type="application/json", headers=headers).status_code == 404
    assert client.get("/api/v1/deploy/status/").status_code == 404


@pytest.mark.django_db
def test_check_for_update_runs_the_real_check(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_OLD}"
    settings.NETRECON_GITHUB_REPO = "skissane/netrecon"
    calls: list[tuple[str, dict[str, Any]]] = []
    real_run: Callable[..., bool] = update_check.run

    def fake_run(running_sha: str, **kwargs: Any) -> bool:
        calls.append((running_sha, kwargs))
        return real_run(
            running_sha,
            repo=kwargs["repo"],
            ghcr_repo=kwargs["ghcr_repo"],
            timeout=kwargs["timeout"],
            fetch_master=lambda repo, *, timeout: update_check.ShaResponse(update_check.Outcome.OK, sha=SHA_NEW),
            fetch_compare_fn=lambda repo, base, head, *, timeout: update_check.CompareResponse(
                update_check.Outcome.OK, update_check.CompareResult("ahead", 1, 0)
            ),
            check_ghcr=lambda repo, sha, *, timeout: update_check.GhcrResponse(update_check.Outcome.OK),
        )

    monkeypatch.setattr(update_check, "run", fake_run)
    state = deploy.check_for_update(timezone.now())
    assert state is not None
    assert (state.status, state.target_sha) == (UpdateCheckState.Status.UPDATE_AVAILABLE, SHA_NEW)
    assert calls == [
        (
            SHA_OLD,
            {"repo": "skissane/netrecon", "ghcr_repo": "skissane/netrecon", "timeout": deploy.UPDATE_CHECK_TIMEOUT},
        )
    ]


@pytest.mark.django_db
def test_request_problem(tmp_path: Path) -> None:
    snapshot = upgrade.load_snapshot(tmp_path, now=timezone.now(), include_log=False)
    assert upgrade.request_problem(tmp_path, snapshot) == "status.json missing"
    _write_upgrade_dir(tmp_path, state="running", started_at=timezone.now().isoformat())
    snapshot = upgrade.load_snapshot(tmp_path, now=timezone.now(), include_log=False)
    assert upgrade.request_problem(tmp_path, snapshot) == "upgrade already running"
