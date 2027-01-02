"""Screenshots of admin pages, for eyeballing UI changes.

Not part of the normal test suite (they're outside `testpaths`, need the
`screenshots` dependency group and a Playwright Chromium, and aren't measured
for coverage); run them with `just screenshots`, which writes the PNGs to the
gitignored `screenshots/` directory. Each page shows the made-up network in
fake_network.py.
"""

import base64
import dataclasses
import ipaddress
import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.conf import settings as django_settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import User
from django.utils import timezone
from playwright.sync_api import Page, sync_playwright
from pytest_django.fixtures import Settings
from pytest_django.live_server_helper import LiveServer

from netrecon.cloudflare import api
from netrecon.collector import adb_server, health, sshkey
from netrecon.collector.sources import fingerbank
from netrecon.core import cf_access, upgrade
from netrecon.core import views as core_views
from netrecon.core.management.commands.ensure_superuser import DEFAULT_USERNAME
from netrecon.core.models import APIToken, Jurisdiction, PublishedApp, PublishedAppToken, School, SchoolTerm
from netrecon.inventory.models import FingerbankState, Owner, UpdateCheckState, UpgradeRun
from screenshot_tests import fake_ai_usage, fake_network, fake_shared
from tests.cloudflare.fake_api import TOKEN, FakeAPI
from tests.core.test_school_days import CALENDAR

SCREENSHOT_DIR = Path(__file__).resolve().parent.parent / "screenshots"
PASSWORD = "password"
# Made-up commits: the one before this build, and a newer one on master.
PREVIOUS_SHA = "3f1c9a7e52d84b06e9a1c7d3b5f20e4a8c6d9b17"
NEWER_SHA = "9b2e4d7a1c6f83e05d9a2b4c7e1f6a3d8b5c0e92"
# The running commit when NETRECON_COMMIT_ID isn't set (just screenshots sets it).
FALLBACK_SHA = "c47d1e9b3a5f20d86e4b7a1c9f3e5d2b8a6c0f41"
PUBLIC_HOST = "netrecon.example.com"

# Reset the ID sequences, so the pages show the same IDs (such as "This machine"'s device) every run.
pytestmark = pytest.mark.django_db(transaction=True, reset_sequences=True)


@pytest.fixture
def now() -> datetime:
    return timezone.now().replace(microsecond=0)


@pytest.fixture
def commit(settings: Settings) -> str:
    """The running commit, shown in the header: the build's own, as in production."""
    sha = settings.NETRECON_COMMIT_ID or FALLBACK_SHA
    settings.NETRECON_COMMIT_ID = sha
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha}"
    return sha


@pytest.fixture
def host(settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Settings as install.py would write them for the made-up network, and the files the pages read.

    The files live under ``tmp_path``, but the pages show the paths they'd have in
    the container, so the screenshots don't change from run to run."""
    data = tmp_path / "data"
    data.mkdir()
    upgrade_dir = tmp_path / "upgrade"
    upgrade_dir.mkdir()
    oui_file = tmp_path / "ieee-oui.txt"
    oui_file.write_text("00005E\tICANN, IANA Department\n00000C\tExample Networks Inc.\n000001\tExample Corp.\n")
    settings.NETRECON_DATA_DIR = data
    settings.NETRECON_UPGRADE_DIR = upgrade_dir
    settings.NETRECON_OUI_FILE = oui_file
    settings.NETRECON_SSH_CLIENT_KEY_FILE = data / "ssh_client_key"
    settings.NETRECON_JWT_PRIVATE_KEY_FILE = data / "jwt_private_key.pem"
    settings.NETRECON_FINGERBANK_API_KEY_FILE = data / "fingerbank_api_key"
    settings.NETRECON_ADB_HOME = data / "adb"
    settings.NETRECON_HOST_MACS = frozenset({fake_network.HOST_MAC})
    settings.NETRECON_HOST_IPS = frozenset(ipaddress.ip_address(ip) for ip in fake_network.HOST_IPS)
    settings.NETRECON_LAN_SUBNET = ipaddress.ip_network("192.0.2.0/24")
    settings.NETRECON_LAN_SUBNET6 = ipaddress.ip_network("2001:db8:1::/64")
    settings.NETRECON_LAN_SUBNETS = [settings.NETRECON_LAN_SUBNET, settings.NETRECON_LAN_SUBNET6]
    settings.NETRECON_LAN_IP_RANGE = ipaddress.ip_network("192.0.2.11/32")
    settings.NETRECON_LAN_IP6 = ipaddress.ip_address("2001:db8:1::11")
    settings.NETRECON_LAN_GATEWAY = ipaddress.ip_address("192.0.2.1")
    settings.NETRECON_RDNS_RESOLVER = settings.NETRECON_LAN_GATEWAY
    settings.NETRECON_PUBLIC_HOSTS = (PUBLIC_HOST,)
    settings.ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]", PUBLIC_HOST]
    settings.CSRF_TRUSTED_ORIGINS = [f"https://{PUBLIC_HOST}"]
    settings.SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "0f3c" * 16
    settings.TIME_ZONE = "Australia/Sydney"
    _write_ssh_key(settings.NETRECON_SSH_CLIENT_KEY_FILE)
    _write_adb_key(adb_server.key_path(settings.NETRECON_ADB_HOME))
    fingerbank.write_api_key(settings.NETRECON_FINGERBANK_API_KEY_FILE, "screenshots-fake-key-7d2e")

    # No request to Cloudflare: the team's JWKS has its usual two keys.
    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", lambda: 2)
    # The test database isn't a file in the data directory, as it is in the container.
    monkeypatch.setattr(
        health,
        "check_files",
        lambda *_args: health.Check("Database files", health.Status.OK, "/data: modes and group OK"),
    )
    displayed = {
        str(oui_file): "/usr/share/arp-scan/ieee-oui.txt",
        str(data): "/data",
        str(upgrade_dir): "/upgrade",
        str(django_settings.DATABASES["default"]["NAME"]): "/data/netrecon.sqlite3",
    }

    def display(text: str) -> str:
        for real, shown in displayed.items():
            text = text.replace(real, shown)
        return text

    run_checks = health.run_checks
    settings_rows = core_views.settings_rows

    def displayed_checks(now: datetime | None = None) -> list[health.Check]:
        checks = run_checks(now)
        return [dataclasses.replace(check, detail=display(check.detail)) for check in checks]

    def displayed_settings_rows() -> list[tuple[str, str]]:
        return [(name, display(value)) for name, value in settings_rows()]

    monkeypatch.setattr(health, "run_checks", displayed_checks)
    monkeypatch.setattr(core_views, "settings_rows", displayed_settings_rows)
    return upgrade_dir


def _write_ssh_key(private: Path) -> None:
    """netrecon's SSH client key, as the collector creates it, but the same every run."""
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    private.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    private.chmod(sshkey.PRIVATE_MODE)
    sshkey.public_key_path(private).write_text(sshkey.public_line(sshkey.load_private_key(private)) + "\n")


def _write_adb_key(private: Path) -> None:
    """Files where netrecon's adb key goes; nothing here connects with it."""
    private.parent.mkdir(parents=True)
    private.touch(sshkey.PRIVATE_MODE)
    sshkey.public_key_path(private).write_text(f"{base64.b64encode(bytes(range(32))).decode()} netrecon@netrecon\n")


@pytest.fixture
def admin(transactional_db: None) -> User:
    user = get_user_model().objects.create_superuser(DEFAULT_USERNAME, "alex@example.com", PASSWORD)
    assert isinstance(user, User)
    return user


@pytest.fixture
def network(admin: User, host: Path, commit: str, now: datetime) -> fake_network.FakeNetwork:
    """The whole made-up network, so each page shows the same one."""
    network = fake_network.create_network(now)
    region, _ = Jurisdiction.objects.get_or_create(code="NSW", defaults={"name": "New South Wales"})
    school = School.objects.create(name="Example Primary", jurisdiction=region, time_zone="Australia/Sydney")
    Owner.objects.filter(name="Sam").update(school=school)
    SchoolTerm.objects.create(jurisdiction=region, year=2026, term=1, start_date="2026-01-27", end_date="2026-04-02")
    _create_api_tokens(admin, now)
    _create_published_apps()
    fake_shared.create_shared_dongle(network, now)
    fake_network.create_heartbeat(now)
    fake_network.create_events(network, now)
    fake_network.create_cast(network, now)
    fake_ai_usage.create_ai_usage(network.devices, now)
    fake_network.create_adb(network, now)
    fake_network.create_schedules(now)
    _create_upgrade_state(host, commit, now)
    FingerbankState.objects.create(
        pk=1,
        last_lookup_at=now - timedelta(minutes=7),
        last_status=FingerbankState.Status.OK,
        hour_window_start=now - timedelta(minutes=40),
        hour_request_count=3,
    )
    return network


def _create_api_tokens(admin: User, now: datetime) -> None:
    """One in use and one revoked: only the rows, as the list never shows the tokens."""
    for name, scope, revoked_at in (
        ("Laptop CLI", APIToken.Scope.READ, None),
        ("Old phone", APIToken.Scope.READ_WRITE, now - timedelta(days=3)),
    ):
        APIToken.objects.create(
            user=admin, name=name, jti=name, scope=scope, expires_at=now + timedelta(days=365), revoked_at=revoked_at
        )


def _create_published_apps() -> None:
    for name, port, emails, enabled in (
        ("Photos", 8081, "alex@example.com\nsam@example.com", True),
        ("Wiki", 8082, "alex@example.com", False),
    ):
        PublishedApp.objects.create(
            name=name, hostname=f"{name.lower()}.example.com", port=port, allowed_emails=emails, enabled=enabled
        )
    photos = PublishedApp.objects.get(name="Photos")
    PublishedAppToken.objects.create(app=photos, name="photo-sync", paths="/api/sync")
    PublishedAppToken.objects.create(app=photos, name="photo-backup")
    photos.sync_paths()


def _upgrade_phases(started: datetime) -> list[dict[str, object]]:
    """The phases of an upgrade that started at ``started`` and took 3m 41s."""
    phases = []
    offset = 0.0
    for name, seconds in (
        ("target", 0.8),
        ("release", 21.3),
        ("image", 0.4),
        ("setup", 1.2),
        ("restart", 47.9),
        ("prune", 0.6),
    ):
        start = started + timedelta(seconds=offset)
        phases.append({"name": name, "started_at": start.isoformat(), "seconds": seconds})
        offset += seconds
    check = {"name": "check", "started_at": (started + timedelta(seconds=offset)).isoformat(), "seconds": 221 - offset}
    return [*phases, check]


def _create_upgrade_state(upgrade_dir: Path, commit: str, now: datetime) -> None:
    """The last web upgrade (two days ago) worked, and master has moved on three commits since."""
    started = now - timedelta(days=2, minutes=3, seconds=41)
    finished = now - timedelta(days=2)
    preflight = {
        "ok": True,
        "head": commit,
        "reason": None,
        "checked_at": finished.isoformat(),
    }
    status = {
        "state": "ok",
        "from_sha": PREVIOUS_SHA,
        "to_sha": commit,
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "exit_code": 0,
        "preflight": preflight,
        "phases": _upgrade_phases(started),
    }
    (upgrade_dir / upgrade.STATUS_FILE).write_text(json.dumps(status))
    (upgrade_dir / upgrade.REQUEST_FILE).write_text("")
    image = f"ghcr.io/skissane/netrecon:sha-{commit}"
    checks = [f"OK       {name}" for name in ("Database", "Database files", "Admin user", "OUI database", "Collector")]
    lines = [
        (0.0, "phase git"),
        (1.8, f"Updating {PREVIOUS_SHA[:7]}..{commit[:7]}"),
        (1.8, "Fast-forward"),
        (1.8, " src/netrecon/inventory/views.py | 14 +++++++++-----"),
        (1.8, " 1 file changed, 9 insertions(+), 5 deletions(-)"),
        (2.1, "phase image"),
        (2.1, f"Pulling {image}"),
        (20.5, "phase setup"),
        (21.7, f"Restarting netrecon ({image})"),
        (21.7, "phase restart"),
        (69.6, "phase prune"),
        (70.0, f"Removed old image ghcr.io/skissane/netrecon:sha-{PREVIOUS_SHA}"),
        (70.2, "Web UI: http://127.0.0.1:8080/ (on this host)"),
        (70.2, f"Web UI: https://{PUBLIC_HOST}/"),
        (70.2, "Health check: sudo ./install/install.py --check"),
        (70.2, "phase check"),
        (71.0, "Waiting: web"),
        *((221.0, check) for check in checks),
        (221.0, "All 24 checks passed"),
    ]
    log = "".join(f"{started + timedelta(seconds=offset):%H:%M:%S} {line}\n" for offset, line in lines)
    (upgrade_dir / upgrade.LOG_FILE).write_text(log)
    for days, minutes in ((9, 4), (6, 3)):
        run_finished = now - timedelta(days=days)
        UpgradeRun.objects.create(
            started_at=run_finished - timedelta(minutes=minutes),
            finished_at=run_finished,
            duration_seconds=minutes * 60.0,
            status=UpgradeRun.Status.OK,
            from_sha=PREVIOUS_SHA,
            to_sha=commit,
            exit_code=0,
        )
    UpdateCheckState.objects.create(
        pk=1,
        status=UpdateCheckState.Status.UPDATE_AVAILABLE,
        running_sha=commit,
        target_sha=NEWER_SHA,
        ahead_by=3,
        image_available=True,
        checked_at=now - timedelta(minutes=18),
        attempted_at=now - timedelta(minutes=18),
    )


# transactional_db (through network) before live_server: otherwise, if
# live_server is the first thing a test needs from the DB, pytest starts the
# (session-scoped) server before the test database exists, so it can't share
# the in-memory SQLite connection. And the data must exist before the browser
# starts: Django refuses ORM calls while Playwright's event loop is running.
@pytest.fixture
def page(network: fake_network.FakeNetwork, admin: User, live_server: LiveServer) -> Iterator[Page]:
    SCREENSHOT_DIR.mkdir(exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            # A fixed browser time zone, other than UTC, so local times differ from UTC ones.
            page = browser.new_page(
                base_url=live_server.url,
                viewport={"width": 1280, "height": 800},
                timezone_id="Australia/Sydney",
            )
            page.goto("/admin/login/")
            page.fill("input[name=username]", admin.username)
            page.fill("input[name=password]", PASSWORD)
            page.click("input[type=submit]")
            page.wait_for_url("**/admin/")
            yield page
        finally:
            browser.close()


# Each page is captured in both colour schemes. Switching the emulated scheme
# re-renders the current page in place, so nothing needs reloading in between.
def _screenshot(page: Page, name: str) -> None:
    for color_scheme in ("light", "dark"):
        page.emulate_media(color_scheme=color_scheme)
        # Finishes the admin's colour transitions on links, which would
        # otherwise still show the previous scheme's colours.
        page.screenshot(path=SCREENSHOT_DIR / f"{name}-{color_scheme}.png", full_page=True, animations="disabled")


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("/admin/now/", "now"),
        ("/admin/inventory/device/merge-suggestions/", "merge-suggestions"),
        ("/admin/core/apitoken/", "api-tokens"),
        ("/admin/core/apitoken/create/", "create-api-token"),
        ("/admin/core/jurisdiction/", "jurisdictions"),
        ("/admin/core/publishedapp/", "published-apps"),
        ("/admin/core/publishedapp/add/", "add-published-app"),
        ("/admin/core/school/", "schools"),
        ("/admin/core/school/add/", "add-school"),
        ("/admin/inventory/owner/", "owners"),
        ("/admin/inventory/owner/add/", "add-owner"),
        ("/admin/inventory/snmpcredentials/add/", "add-snmp-credentials"),
        ("/admin/core/schoolterm/", "school-terms"),
        ("/admin/core/schoolterm/import/", "import-school-terms"),
        ("/admin/cast/", "cast"),
        ("/admin/inventory/activity/", "activities"),
        ("/admin/ai-usage/", "ai-usage"),
        ("/admin/ai-usage/?limits=all", "ai-usage-all-limits"),
        ("/admin/ai-usage/?hidden=1", "ai-usage-hidden-limits"),
        ("/admin/adb/", "adb"),
        ("/admin/events/", "events"),
        ("/admin/health/", "health"),
        ("/admin/settings/", "settings"),
        ("/admin/upgrade/", "upgrade"),
    ],
)
def test_page(page: Page, path: str, name: str) -> None:
    response = page.goto(path)
    # goto doesn't fail on an error page or a redirect to the login page.
    assert response is not None
    assert response.status == 200
    assert page.url.endswith(path)
    page.wait_for_load_state("networkidle")
    _screenshot(page, name)


def test_pages_menu(page: Page) -> None:
    """The top bar's Pages menu, open on the "Now" page."""
    page.goto("/admin/now/")
    page.locator("details.pages-menu > summary").click()
    _screenshot(page, "pages-menu")


def test_youtube_activity(page: Page) -> None:
    """A YouTube activity's page, which links to the video."""
    page.goto("/admin/inventory/activity/")
    page.locator("#result_list tr", has_text="How bridges are built").locator("th a").click()
    page.get_by_text(f"https://www.youtube.com/watch?v={fake_network.YOUTUBE_VIDEO_ID}").wait_for()
    _screenshot(page, "youtube-activity")


def test_cloudflare(page: Page, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """The Cloudflare page, showing the made-up account the netrecon-cf tests use.

    Its Access policy lets in netadmin, so netrecon's own check passes and the Photos app's fails.
    """
    settings.NETRECON_CF_API_TOKEN = TOKEN
    fake = FakeAPI()
    policies = next(v for k, v in fake.responses.items() if k.endswith("/app-1/policies"))
    policies[1]["include"] = [{"email": {"email": "alex@example.com"}}]
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    response = page.goto("/admin/cloudflare/")
    assert response is not None
    assert response.status == 200
    _screenshot(page, "cloudflare")


def test_mark_shared(page: Page, network: fake_network.FakeNetwork) -> None:
    """The preview of marking the dongle's MAC as shared, one row per session."""
    response = page.goto(f"/admin/interfaces/{network.interfaces[fake_shared.DONGLE_MAC].pk}/share/")
    assert response is not None
    assert response.status == 200
    _screenshot(page, "mark-shared")


def test_school_term_preview(page: Page) -> None:
    page.goto("/admin/core/schoolterm/")
    page.get_by_role("link", name="Import school terms").click()
    page.set_input_files(
        "#id_calendar", {"name": "terms.ics", "mimeType": "text/calendar", "buffer": CALENDAR.encode()}
    )
    page.get_by_role("button", name="Preview school terms").click()
    confirm = page.get_by_role("button", name="Import four terms")
    confirm.wait_for()
    _screenshot(page, "school-term-preview")
    confirm.click()
    page.get_by_text("Imported four school terms for NSW 2026.").wait_for()
