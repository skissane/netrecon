import dataclasses
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from django.test import Client

from netrecon.core import upgrade
from netrecon.core.upgrade import (
    DEFAULT_DOWN_TIMEOUT_SECONDS,
    MAX_DOWN_TIMEOUT_SECONDS,
    MIN_DOWN_TIMEOUT_SECONDS,
    HostUpgradeStatus,
    PreflightStatus,
    UpgradeRequestInfo,
    UpgradeState,
)
from netrecon.inventory.models import UpgradeRun

T0 = datetime(2026, 5, 1, 12, 0, 0, tzinfo=UTC)
SHA_OLD = "1111111111111111111111111111111111111111"
SHA_NEW = "2222222222222222222222222222222222222222"


def _status_payload(
    *,
    state: str = "idle",
    from_sha: str | None = None,
    to_sha: str | None = None,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    exit_code: int | None = None,
    preflight_ok: bool = True,
    preflight_reason: str | None = None,
) -> str:
    return json.dumps(
        {
            "state": state,
            "from_sha": from_sha,
            "to_sha": to_sha,
            "started_at": started_at.isoformat() if started_at else None,
            "finished_at": finished_at.isoformat() if finished_at else None,
            "exit_code": exit_code,
            "preflight": {
                "ok": preflight_ok,
                "branch": "master",
                "dirty": not preflight_ok,
                "head": SHA_OLD,
                "reason": preflight_reason,
                "checked_at": T0.isoformat(),
            },
        }
    )


def test_same_commit() -> None:
    assert upgrade.same_commit(SHA_OLD, SHA_OLD)
    assert upgrade.same_commit(SHA_OLD[:7], SHA_OLD)
    assert upgrade.same_commit(SHA_OLD, SHA_OLD[:7].upper())
    assert not upgrade.same_commit(SHA_OLD, SHA_NEW)
    assert not upgrade.same_commit(SHA_OLD[:6], SHA_OLD)
    assert not upgrade.same_commit("", SHA_OLD)
    assert not upgrade.same_commit("not-hex!", SHA_OLD)


def test_read_status_valid_missing_and_malformed(tmp_path: Path) -> None:
    assert upgrade.read_status(None) == (None, "upgrade dir not configured")
    assert upgrade.read_status(tmp_path) == (None, "status.json missing")

    status_path = tmp_path / upgrade.STATUS_FILE
    status_path.write_text("{not json", encoding="utf-8")
    assert upgrade.read_status(tmp_path) == (None, "invalid status.json")

    status_path.write_text(json.dumps({"state": "bogus"}), encoding="utf-8")
    assert upgrade.read_status(tmp_path) == (None, "invalid status.json")

    for state in ("idle", "running", "ok", "failed"):
        status_path.write_text(
            _status_payload(
                state=state,
                from_sha=SHA_OLD,
                to_sha=SHA_NEW if state == "ok" else None,
                started_at=T0 - timedelta(seconds=30),
                finished_at=T0 if state in ("ok", "failed") else None,
                exit_code=0 if state == "ok" else (1 if state == "failed" else None),
                preflight_ok=state != "failed",
                preflight_reason="dirty checkout" if state == "failed" else None,
            ),
            encoding="utf-8",
        )
        parsed, err = upgrade.read_status(tmp_path)
        assert err == ""
        assert parsed is not None
        assert parsed.state == state
        assert parsed.preflight is not None
        assert parsed.preflight.ok is (state != "failed")


def test_write_and_read_request_in_place_on_ro_dir(tmp_path: Path) -> None:
    req_path = tmp_path / upgrade.REQUEST_FILE
    req_path.write_text("", encoding="utf-8")
    original_inode = req_path.stat().st_ino

    assert upgrade.read_request(tmp_path) is None

    # Simulate production: /upgrade is read-only, /upgrade/request is writable.
    tmp_path.chmod(0o555)
    try:
        upgrade.write_request(
            tmp_path,
            from_sha=SHA_OLD,
            target_sha=SHA_NEW,
            requested_by="netadmin",
            requested_at=T0,
        )
        assert req_path.stat().st_ino == original_inode
        info = upgrade.read_request(tmp_path)
        assert info == UpgradeRequestInfo(
            requested_at=T0,
            from_sha=SHA_OLD,
            target_sha=SHA_NEW,
            requested_by="netadmin",
        )
    finally:
        tmp_path.chmod(0o755)

    # Malformed request file is tolerated.
    req_path.write_text("garbage", encoding="utf-8")
    assert upgrade.read_request(tmp_path) is None
    assert upgrade.read_request(None) is None


def test_read_log_tail_bounds_and_utf8(tmp_path: Path) -> None:
    assert upgrade.read_log_tail(None) == ("", False)
    assert upgrade.read_log_tail(tmp_path) == ("", False)

    log_path = tmp_path / upgrade.LOG_FILE
    log_path.write_bytes(b"")
    assert upgrade.read_log_tail(tmp_path) == ("", False)

    log_path.write_text("line1\nline2\nline3\n", encoding="utf-8")
    assert upgrade.read_log_tail(tmp_path, max_lines=5) == ("line1\nline2\nline3", False)

    # Line limit truncates to last N lines.
    log_path.write_text("\n".join(f"line-{i}" for i in range(10)) + "\n", encoding="utf-8")
    tail, truncated = upgrade.read_log_tail(tmp_path, max_lines=3)
    assert truncated is True
    assert tail == "line-7\nline-8\nline-9"

    # Byte limit drops partial leading line and replaces invalid UTF-8.
    log_path.write_bytes(b"first-very-long-line\nsecond\n\xffbad\nlast\n")
    tail, truncated = upgrade.read_log_tail(tmp_path, max_bytes=20, max_lines=10)
    assert truncated is True
    assert "first-very-long-line" not in tail
    assert tail.endswith("\ufffdbad\nlast")


def test_build_snapshot_state_machine() -> None:
    preflight_ok = PreflightStatus(ok=True, branch="master", dirty=False, head=SHA_OLD, reason=None, checked_at=T0)
    idle_status = HostUpgradeStatus(
        state="idle",
        from_sha=None,
        to_sha=None,
        started_at=None,
        finished_at=None,
        exit_code=None,
        preflight=preflight_ok,
    )

    # Idle
    snap = upgrade.build_snapshot(idle_status, None, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.IDLE
    assert snap.is_active is False

    # Requested (request newer than started_at)
    req = UpgradeRequestInfo(
        requested_at=T0 - timedelta(seconds=10), from_sha=SHA_OLD, target_sha=SHA_NEW, requested_by="admin"
    )
    snap = upgrade.build_snapshot(idle_status, req, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.REQUESTED
    assert snap.is_active is True
    assert snap.target_sha == SHA_NEW

    # Requested past pickup timeout -> FAILED
    stale_req = UpgradeRequestInfo(
        requested_at=T0 - timedelta(seconds=61), from_sha=SHA_OLD, target_sha=SHA_NEW, requested_by="admin"
    )
    snap = upgrade.build_snapshot(idle_status, stale_req, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.FAILED
    assert snap.summary == "request not picked up"
    assert snap.is_active is False

    # Running (picks up target_sha from matching request)
    running_status = HostUpgradeStatus(
        state="running",
        from_sha=SHA_OLD,
        to_sha=None,
        started_at=T0 - timedelta(seconds=5),
        finished_at=None,
        exit_code=None,
        preflight=preflight_ok,
    )
    snap = upgrade.build_snapshot(running_status, req, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.RUNNING
    assert snap.is_active is True
    assert snap.target_sha == SHA_NEW

    # OK with matching running SHA (short SHA supported too)
    ok_status = HostUpgradeStatus(
        state="ok",
        from_sha=SHA_OLD,
        to_sha=SHA_NEW,
        started_at=T0 - timedelta(seconds=40),
        finished_at=T0 - timedelta(seconds=5),
        exit_code=0,
        preflight=preflight_ok,
    )
    snap = upgrade.build_snapshot(ok_status, None, running_sha=SHA_NEW[:7], now=T0)
    assert snap.state == UpgradeState.OK
    assert snap.is_active is False
    assert snap.duration_label == "35s"

    # OK in status.json but running old SHA -> FAILED
    snap = upgrade.build_snapshot(ok_status, None, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.FAILED
    assert f"still on {SHA_OLD[:7]}" in snap.summary

    # Long after the run, a different running SHA means a later upgrade, not a failure.
    later = T0 + upgrade.VERIFY_WINDOW
    snap = upgrade.build_snapshot(ok_status, None, running_sha=SHA_OLD, now=later)
    assert snap.state == UpgradeState.OK
    assert snap.summary == f"ok ({SHA_NEW[:7]})"

    # A new request before the host picks it up is "requested", though status.json still says "ok".
    new_req = UpgradeRequestInfo(requested_at=T0, from_sha=SHA_NEW, target_sha=SHA_OLD, requested_by="admin")
    snap = upgrade.build_snapshot(ok_status, new_req, running_sha=SHA_NEW, now=T0)
    assert snap.state == UpgradeState.REQUESTED
    assert snap.is_active is True

    # The host's to_sha wins over an older target in the matching request.
    sha_newer = "3333333333333333333333333333333333333333"
    newer_status = HostUpgradeStatus(
        state="ok",
        from_sha=SHA_OLD,
        to_sha=sha_newer,
        started_at=T0 - timedelta(seconds=40),
        finished_at=T0 - timedelta(seconds=5),
        exit_code=0,
        preflight=preflight_ok,
    )
    early_req = UpgradeRequestInfo(
        requested_at=T0 - timedelta(seconds=45), from_sha=SHA_OLD, target_sha=SHA_NEW, requested_by="admin"
    )
    snap = upgrade.build_snapshot(newer_status, early_req, running_sha=sha_newer, now=T0)
    assert snap.state == UpgradeState.OK
    assert snap.target_sha == sha_newer

    # Failed in status.json
    failed_status = HostUpgradeStatus(
        state="failed",
        from_sha=SHA_OLD,
        to_sha=SHA_OLD,
        started_at=T0 - timedelta(seconds=20),
        finished_at=T0 - timedelta(seconds=5),
        exit_code=2,
        preflight=preflight_ok,
    )
    snap = upgrade.build_snapshot(failed_status, None, running_sha=SHA_OLD, now=T0)
    assert snap.state == UpgradeState.FAILED
    assert snap.summary == "failed (exit 2)"
    assert snap.exit_code == 2


@pytest.mark.django_db
def test_record_completed_run_and_down_timeout() -> None:
    assert upgrade.down_timeout_seconds([]) == DEFAULT_DOWN_TIMEOUT_SECONDS
    assert upgrade.down_timeout_seconds([10.0]) == MIN_DOWN_TIMEOUT_SECONDS
    assert upgrade.down_timeout_seconds([100.0, 150.0]) == 300
    assert upgrade.down_timeout_seconds([600.0]) == MAX_DOWN_TIMEOUT_SECONDS

    assert upgrade.current_down_timeout_seconds() == DEFAULT_DOWN_TIMEOUT_SECONDS

    ok_status = HostUpgradeStatus(
        state="ok",
        from_sha=SHA_OLD,
        to_sha=SHA_NEW,
        started_at=T0 - timedelta(seconds=100),
        finished_at=T0,
        exit_code=0,
        preflight=None,
    )
    first = upgrade.record_completed_run(ok_status)
    second = upgrade.record_completed_run(ok_status)
    assert first is not None
    assert second is not None
    assert first.pk == second.pk
    assert UpgradeRun.objects.count() == 1
    assert upgrade.current_down_timeout_seconds() == 200

    # Failed runs are recorded but do not affect down_timeout_seconds.
    failed_status = HostUpgradeStatus(
        state="failed",
        from_sha=SHA_OLD,
        to_sha=SHA_OLD,
        started_at=T0 + timedelta(minutes=1),
        finished_at=T0 + timedelta(minutes=10),
        exit_code=1,
        preflight=None,
    )
    upgrade.record_completed_run(failed_status)
    assert UpgradeRun.objects.count() == 2
    assert upgrade.current_down_timeout_seconds() == 200

    # Non-terminal or invalid timestamps are ignored.
    running_status = HostUpgradeStatus(
        state="running",
        from_sha=SHA_OLD,
        to_sha=None,
        started_at=T0 + timedelta(minutes=20),
        finished_at=None,
        exit_code=None,
        preflight=None,
    )
    assert upgrade.record_completed_run(running_status) is None
    assert os.fspath(upgrade.STATUS_FILE) == "status.json"


def test_build_snapshot_finished_without_times_or_target() -> None:
    preflight = PreflightStatus(ok=True, branch="master", dirty=False, head=SHA_OLD, reason=None, checked_at=T0)
    status = HostUpgradeStatus(
        state="failed", from_sha=None, to_sha=None, started_at=None, finished_at=T0, exit_code=2, preflight=preflight
    )
    snap = upgrade.build_snapshot(status, None, running_sha=SHA_OLD, now=T0)
    assert (snap.state, snap.summary) == (UpgradeState.FAILED, "failed (exit 2)")
    assert (snap.target_sha, snap.duration_label) == ("", "")


def test_phases_from_status_json() -> None:
    payload = json.loads(_status_payload(state="running", started_at=T0))
    payload["phases"] = [
        {"name": "git", "started_at": T0.isoformat(), "seconds": 2},
        {"name": "image", "started_at": (T0 + timedelta(seconds=2)).isoformat(), "seconds": None},
        {"name": "bad", "started_at": "not a time"},
        {"started_at": T0.isoformat()},
        "junk",
        {"name": "negative", "started_at": T0.isoformat(), "seconds": -1},
    ]
    status = upgrade.parse_status_json(json.dumps(payload))
    assert status is not None
    assert [(phase.name, phase.seconds) for phase in status.phases] == [
        ("git", 2.0),
        ("image", None),
        ("negative", None),
    ]
    idle = upgrade.parse_status_json(_status_payload())
    assert idle is not None
    assert idle.phases == ()

    # Running: the unfinished phase counts up to now.
    snapshot = upgrade.build_snapshot(status, None, running_sha=SHA_OLD, now=T0 + timedelta(seconds=32))
    assert [(row.name, row.label, row.running) for row in snapshot.phases] == [
        ("git", "2s", False),
        ("image", "30s", True),
        ("negative", "32s", True),
    ]

    # Interrupted: an unfinished phase's length is unknown.
    failed = dataclasses.replace(status, state="failed")
    rows = upgrade.build_snapshot(failed, None, running_sha=SHA_OLD, now=T0 + timedelta(minutes=5)).phases
    assert [(row.name, row.seconds, row.label, row.running) for row in rows][1] == ("image", None, "", False)

    # A newer request describes another run, so it has no phases yet.
    request = UpgradeRequestInfo(
        requested_at=T0 + timedelta(minutes=1), from_sha=SHA_OLD, target_sha=SHA_NEW, requested_by="netadmin"
    )
    requested = upgrade.build_snapshot(failed, request, running_sha=SHA_OLD, now=T0 + timedelta(minutes=1))
    assert (requested.state, requested.phases) == (UpgradeState.REQUESTED, ())


def test_phase_summary() -> None:
    phases = [{"name": "git", "seconds": 2.4}, {"name": "check", "seconds": 81}, {"name": "cut", "seconds": None}]
    assert upgrade.phase_summary(phases) == "git 2s, check 1m 21s, cut ?"
    assert upgrade.phase_summary([{"seconds": 1}, "junk"]) == ""
    assert upgrade.phase_summary(None) == ""


@pytest.mark.django_db
def test_record_completed_run_keeps_phases() -> None:
    status = HostUpgradeStatus(
        state="ok",
        from_sha=SHA_OLD,
        to_sha=SHA_NEW,
        started_at=T0,
        finished_at=T0 + timedelta(seconds=90),
        exit_code=0,
        preflight=None,
        phases=(upgrade.UpgradePhase("git", T0, 1.5), upgrade.UpgradePhase("check", T0 + timedelta(seconds=2), 88.0)),
    )
    run = upgrade.record_completed_run(status)
    assert run is not None
    run.refresh_from_db()
    assert run.phases == [{"name": "git", "seconds": 1.5}, {"name": "check", "seconds": 88.0}]


@pytest.mark.django_db
def test_upgrade_run_admin_shows_phases(admin_client: Client) -> None:
    UpgradeRun.objects.create(
        started_at=T0,
        finished_at=T0 + timedelta(seconds=90),
        duration_seconds=90.0,
        status=UpgradeRun.Status.OK,
        phases=[{"name": "restart", "seconds": 48.2}, {"name": "check", "seconds": 40.0}],
    )
    response = admin_client.get("/admin/inventory/upgraderun/")
    assert response.status_code == 200
    assert "restart 48s, check 40s" in response.content.decode()
