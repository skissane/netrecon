import json
from datetime import timedelta
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.test import Client
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.core import upgrade
from netrecon.inventory.models import UpdateCheckState, UpgradeRun

SHA_OLD = "1111111111111111111111111111111111111111"
SHA_NEW = "2222222222222222222222222222222222222222"


def _write_upgrade_dir(
    upgrade_dir: Path,
    *,
    state: str = "idle",
    preflight_ok: bool = True,
    preflight_reason: str | None = None,
    from_sha: str | None = None,
    to_sha: str | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
    exit_code: int | None = None,
    create_request: bool = True,
    log_text: str = "",
    phases: list[dict[str, object]] | None = None,
) -> None:
    payload = {
        "state": state,
        "from_sha": from_sha,
        "to_sha": to_sha,
        "started_at": started_at,
        "finished_at": finished_at,
        "exit_code": exit_code,
        "preflight": {
            "ok": preflight_ok,
            "branch": "master",
            "dirty": not preflight_ok,
            "head": SHA_OLD,
            "reason": preflight_reason,
            "checked_at": timezone.now().isoformat(),
        },
        "phases": phases or [],
    }
    (upgrade_dir / upgrade.STATUS_FILE).write_text(json.dumps(payload), encoding="utf-8")
    if create_request:
        (upgrade_dir / upgrade.REQUEST_FILE).write_text("", encoding="utf-8")
    if log_text:
        (upgrade_dir / upgrade.LOG_FILE).write_text(log_text, encoding="utf-8")


def _make_update_available(settings: Settings) -> UpdateCheckState:
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_OLD}"
    return UpdateCheckState.objects.create(
        pk=1,
        status=UpdateCheckState.Status.UPDATE_AVAILABLE,
        running_sha=SHA_OLD,
        target_sha=SHA_NEW,
        ahead_by=2,
        image_available=True,
        checked_at=timezone.now() - timedelta(minutes=2),
    )


@pytest.mark.django_db
def test_upgrade_views_auth_method_and_csrf(client: Client, settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_UPGRADE_DIR = tmp_path
    _write_upgrade_dir(tmp_path)
    _make_update_available(settings)

    # Anonymous redirects on GET and POST.
    assert client.get("/admin/upgrade/").status_code == 302
    assert "/admin/login/" in client.get("/admin/upgrade/")["Location"]
    assert client.post("/admin/upgrade/start/").status_code == 302
    assert (tmp_path / upgrade.REQUEST_FILE).read_text(encoding="utf-8") == ""

    # Anonymous htmx poll gets 204 + HX-Redirect + no-store.
    htmx_resp = client.get("/admin/upgrade/status/", headers={"HX-Request": "true"})
    assert htmx_resp.status_code == 204
    assert "/admin/login/" in htmx_resp["HX-Redirect"]
    assert "no-store" in htmx_resp["Cache-Control"]

    # Non-staff user is denied.
    plain = User.objects.create_user(username="viewer", password="x")
    client.force_login(plain)
    assert client.get("/admin/upgrade/").status_code == 302
    assert client.post("/admin/upgrade/start/").status_code == 302
    assert client.get("/admin/upgrade/status/", headers={"HX-Request": "true"}).status_code == 204

    # Staff user: GET to start endpoint returns 405.
    staff = User.objects.create_user(username="staffer", password="x", is_staff=True)
    client.force_login(staff)
    assert client.get("/admin/upgrade/start/").status_code == 405

    # CSRF is enforced on POST.
    csrf_client = Client(enforce_csrf_checks=True)
    csrf_client.force_login(staff)
    assert csrf_client.post("/admin/upgrade/start/").status_code == 403


@pytest.mark.django_db
def test_start_upgrade_preconditions_and_happy_path(client: Client, settings: Settings, tmp_path: Path) -> None:
    staff = User.objects.create_user(username="netadmin", password="x", is_staff=True)
    client.force_login(staff)

    # Unconfigured NETRECON_UPGRADE_DIR.
    settings.NETRECON_UPGRADE_DIR = None
    resp = client.post("/admin/upgrade/start/", follow=True)
    assert resp.redirect_chain[-1][0] == "/admin/health/"
    assert "Upgrade dir not configured" in resp.content.decode()

    # No update available.
    settings.NETRECON_UPGRADE_DIR = tmp_path
    _write_upgrade_dir(tmp_path)
    resp = client.post("/admin/upgrade/start/", follow=True)
    assert resp.redirect_chain[-1][0] == "/admin/health/"
    assert "No update available" in resp.content.decode()
    assert (tmp_path / upgrade.REQUEST_FILE).read_text(encoding="utf-8") == ""

    # Preflight failed.
    _make_update_available(settings)
    _write_upgrade_dir(tmp_path, preflight_ok=False, preflight_reason="checkout has uncommitted changes")
    resp = client.post("/admin/upgrade/start/", follow=True)
    assert resp.redirect_chain[-1][0] == "/admin/health/"
    assert "checkout has uncommitted changes" in resp.content.decode()
    assert (tmp_path / upgrade.REQUEST_FILE).read_text(encoding="utf-8") == ""

    # Missing request file -> OSError handled cleanly.
    _write_upgrade_dir(tmp_path, preflight_ok=True, create_request=False)
    (tmp_path / upgrade.REQUEST_FILE).unlink()
    resp = client.post("/admin/upgrade/start/", follow=True)
    assert resp.redirect_chain[-1][0] == "/admin/health/"
    assert "Could not request upgrade" in resp.content.decode()

    # Happy path: writes request file and redirects to /admin/upgrade/.
    _write_upgrade_dir(tmp_path, preflight_ok=True, create_request=True)
    resp = client.post("/admin/upgrade/start/")
    assert resp.status_code == 302
    assert resp["Location"] == "/admin/upgrade/"
    req_data = json.loads((tmp_path / upgrade.REQUEST_FILE).read_text(encoding="utf-8"))
    assert req_data["from_sha"] == SHA_OLD
    assert req_data["target_sha"] == SHA_NEW
    assert req_data["requested_by"] == "netadmin"
    assert req_data["requested_at"]

    # Second POST while already requested redirects to /admin/upgrade/ without overwriting.
    first_timestamp = req_data["requested_at"]
    resp = client.post("/admin/upgrade/start/", follow=True)
    assert resp.redirect_chain[-1][0] == "/admin/upgrade/"
    assert "Upgrade already running" in resp.content.decode()
    assert json.loads((tmp_path / upgrade.REQUEST_FILE).read_text(encoding="utf-8"))["requested_at"] == first_timestamp


@pytest.mark.django_db
def test_upgrade_page_and_status_partial(client: Client, settings: Settings, tmp_path: Path) -> None:
    staff = User.objects.create_user(username="netadmin", password="x", is_staff=True)
    client.force_login(staff)
    settings.NETRECON_UPGRADE_DIR = tmp_path
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_OLD}"

    now = timezone.now()
    UpgradeRun.objects.create(
        started_at=now - timedelta(hours=1),
        finished_at=now - timedelta(hours=1) + timedelta(seconds=120),
        duration_seconds=120.0,
        status=UpgradeRun.Status.OK,
        from_sha=SHA_OLD,
        to_sha=SHA_NEW,
        exit_code=0,
    )

    # Running state: polling attributes are present and log tail is shown.
    _write_upgrade_dir(
        tmp_path,
        state="running",
        from_sha=SHA_OLD,
        started_at=(now - timedelta(seconds=10)).isoformat(),
        log_text="pulling image...\nrestarting web...\n",
        phases=[
            {"name": "git", "started_at": (now - timedelta(seconds=9)).isoformat(), "seconds": 1.5},
            {"name": "image", "started_at": (now - timedelta(seconds=7)).isoformat(), "seconds": None},
        ],
    )
    page = client.get("/admin/upgrade/")
    assert page.status_code == 200
    html = page.content.decode()
    assert "core/vendor/htmx.min.js" in html
    assert "core/local_times.js" in html
    assert "core/upgrade.js" in html
    assert 'data-healthz-url="/healthz/"' in html
    assert 'data-down-threshold="240"' in html
    assert 'data-state="running"' in html
    assert 'hx-get="/admin/upgrade/status/"' in html
    assert "restarting web..." in html
    assert 'id="upgrade-phases"' in html
    assert "<td>image</td>" in html
    assert "(running)" in html

    partial = client.get("/admin/upgrade/status/", headers={"HX-Request": "true"})
    assert partial.status_code == 200
    assert "no-store" in partial["Cache-Control"]
    assert "HX-Request" in partial["Vary"]
    assert 'hx-get="/admin/upgrade/status/"' in partial.content.decode()

    # Terminal OK state with matching SHA: polling attributes omitted.
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{SHA_NEW}"
    _write_upgrade_dir(
        tmp_path,
        state="ok",
        from_sha=SHA_OLD,
        to_sha=SHA_NEW,
        started_at=(now - timedelta(seconds=45)).isoformat(),
        finished_at=(now - timedelta(seconds=5)).isoformat(),
        exit_code=0,
        log_text="done\n",
    )
    partial_ok = client.get("/admin/upgrade/status/", headers={"HX-Request": "true"})
    assert partial_ok.status_code == 200
    body_ok = partial_ok.content.decode()
    assert 'data-state="ok"' in body_ok
    assert 'data-active="0"' in body_ok
    assert "hx-trigger=" not in body_ok
