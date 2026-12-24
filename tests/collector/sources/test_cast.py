import ipaddress
import threading
import time
from collections.abc import Callable, Sequence
from datetime import timedelta
from types import SimpleNamespace

import pychromecast
import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from pychromecast.controllers.media import MediaStatus
from pychromecast.error import ChromecastConnectionError, RequestTimeout
from pychromecast.models import CastInfo

from netrecon.collector import lan
from netrecon.collector.sources import cast, neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import Activity, CastStatus, Fact, Interface, Owner, ScanRun
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_owner, make_sighting

LAN = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
)


def test_is_quiet_status() -> None:
    assert CastStatus.is_quiet(CastStatus.BACKDROP_APP_ID, "Backdrop", "PLAYING")
    assert CastStatus.is_quiet("e8c28d3c", "Anything", "PLAYING")
    assert CastStatus.is_quiet("1234", "Backdrop", "PLAYING")
    assert CastStatus.is_quiet("1234", "Ambient Mode", "PLAYING")
    assert CastStatus.is_quiet("1234", "", "PLAYING")
    assert CastStatus.is_quiet("233637DE", "YouTube", "IDLE")
    assert CastStatus.is_quiet("233637DE", "YouTube", "UNKNOWN")
    assert not CastStatus.is_quiet("233637DE", "YouTube", "PLAYING")
    assert not CastStatus.is_quiet("CA5E8412", "Netflix", "PAUSED")
    assert not CastStatus.is_quiet("CC32E753", "Spotify", "BUFFERING")


def test_parse_status_active_playback_with_series_and_artist() -> None:
    episode = cast.parse_status(
        cast.RawCastResponse(
            app_id="CA5E8412",
            app_name="  Netflix  ",
            player_state="playing",
            title="  Pilot\nEpisode  ",
            series_title="Space Show",
            season=1,
            episode=2,
        )
    )
    assert episode == cast.CastSnapshot(
        reachable=True,
        app_id="CA5E8412",
        app_name="Netflix",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Pilot Episode",
        subtitle="Space Show S01E02",
    )

    music = cast.parse_status(
        cast.RawCastResponse(
            app_id="CC32E753",
            app_name="Spotify",
            player_state="PAUSED",
            title="Blue Horizon",
            artist="The Synth Trio",
            album_artist="Ignored Fallback",
        )
    )
    assert music.player_state == CastStatus.PlayerState.PAUSED
    assert music.title == "Blue Horizon"
    assert music.subtitle == "The Synth Trio"

    album_only = cast.parse_status(
        cast.RawCastResponse(
            app_id="CC32E753",
            app_name="Spotify",
            player_state="BUFFERING",
            title="Track Two",
            album_artist="Various Artists",
        )
    )
    assert album_only.subtitle == "Various Artists"


def test_parse_status_clears_title_when_idle_or_backdrop() -> None:
    idle = cast.parse_status(
        cast.RawCastResponse(
            app_id="233637DE",
            app_name="YouTube",
            player_state="IDLE",
            title="Should Not Be Kept",
            series_title="Hidden Series",
        )
    )
    assert idle.reachable
    assert idle.app_name == "YouTube"
    assert idle.player_state == CastStatus.PlayerState.IDLE
    assert idle.title == ""
    assert idle.subtitle == ""

    backdrop = cast.parse_status(
        cast.RawCastResponse(
            app_id=CastStatus.BACKDROP_APP_ID,
            app_name="Backdrop",
            player_state="PLAYING",
            title="Photo Frame",
        )
    )
    assert backdrop.title == ""
    assert backdrop.subtitle == ""

    standby = cast.parse_status(
        cast.RawCastResponse(
            is_stand_by=True,
            player_state="BOGUS",
            title="Should Clear",
        )
    )
    assert standby.player_state == CastStatus.PlayerState.IDLE
    assert standby.title == ""

    unknown = cast.parse_status(
        cast.RawCastResponse(
            app_id="233637DE",
            app_name="YouTube",
            player_state="SOMETHING_NEW",
            title="Should Clear",
        )
    )
    assert unknown.player_state == CastStatus.PlayerState.UNKNOWN
    assert unknown.title == ""


def test_parse_status_keeps_content_id_only_while_active() -> None:
    playing = cast.parse_status(
        cast.RawCastResponse(
            app_id="2C6A6E3D", app_name="YouTube", player_state="PLAYING", content_id=" abcDEF12345 ", title="Video"
        )
    )
    assert playing.content_id == "abcDEF12345"
    assert playing.title == "Video"

    idle = cast.parse_status(
        cast.RawCastResponse(app_id="2C6A6E3D", app_name="YouTube", player_state="IDLE", content_id="abcDEF12345")
    )
    assert idle.content_id == ""


def test_parse_status_marks_untitled_youtube_as_possible_shorts() -> None:
    shorts = cast.parse_status(cast.RawCastResponse(app_id="2C6A6E3D", app_name="YouTube", player_state="PLAYING"))
    assert shorts.title == cast.UNKNOWN_YOUTUBE_TITLE
    assert shorts.content_id == ""

    with_id = cast.parse_status(
        cast.RawCastResponse(app_id="2C6A6E3D", app_name="YouTube", player_state="PLAYING", content_id="abcDEF12345")
    )
    assert with_id.title == ""

    other_app = cast.parse_status(cast.RawCastResponse(app_id="CA5E8412", app_name="Netflix", player_state="PLAYING"))
    assert other_app.title == ""

    idle = cast.parse_status(cast.RawCastResponse(app_id="2C6A6E3D", app_name="YouTube", player_state="IDLE"))
    assert idle.title == ""


def test_cast_activity_payload_records_content_id() -> None:
    playing = cast.CastSnapshot(
        reachable=True,
        app_id="2C6A6E3D",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.PLAYING,
        content_id="abcDEF12345",
        title="Video",
    )
    payload = cast.cast_activity_payload(playing)
    assert payload is not None
    subject, data = payload
    assert data["content_id"] == "abcDEF12345"
    assert cast.matches_cast_activity(subject, data, playing)
    assert not cast.matches_cast_activity(
        subject, data, cast.CastSnapshot(**{**playing.__dict__, "content_id": "zyxWVU98765"})
    )

    # Intervals recorded before content IDs were stored still match a snapshot without one.
    no_id = cast.CastSnapshot(**{**playing.__dict__, "content_id": ""})
    legacy = {key: value for key, value in data.items() if key != "content_id"}
    assert cast.matches_cast_activity(subject, legacy, no_id)
    assert not cast.matches_cast_activity(subject, legacy, playing)


def test_correlate_polls_uses_neighbour_table_and_handles_reassignment() -> None:
    ip1 = ipaddress.ip_address("192.0.2.21")
    ip2 = ipaddress.ip_address("192.0.2.22")
    targets = [
        cast.CastTarget(interface_id=1, mac="02:00:5e:00:00:21", address=ip1),
        cast.CastTarget(interface_id=2, mac="02:00:5e:00:00:22", address=ip2),
    ]
    playing = cast.CastSnapshot(
        reachable=True,
        app_id="233637DE",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Nature Documentary",
    )
    results = {
        ip1: playing,
        ip2: cast.CastSnapshot(reachable=False, error="Connection refused"),
    }
    # Neighbour table shows ip1 now belongs to a different MAC (DHCP reassignment).
    neighbours = {ip1: "02:00:5e:00:00:99"}
    known = {ip1: "02:00:5e:00:00:21", ip2: "02:00:5e:00:00:22"}

    updates, observations = cast.correlate_polls(targets, results, neighbours, known, T0)
    by_mac = {update.mac: update.snapshot for update in updates}
    assert by_mac["02:00:5e:00:00:99"] == playing
    assert not by_mac["02:00:5e:00:00:21"].reachable
    assert "reassigned" in by_mac["02:00:5e:00:00:21"].error
    assert not by_mac["02:00:5e:00:00:22"].reachable
    assert by_mac["02:00:5e:00:00:22"].error == "Connection refused"

    # Observations record only reachable devices, with no facts (never titles).
    assert len(observations) == 1
    assert observations[0].mac == "02:00:5e:00:00:99"
    assert observations[0].address == ip1
    assert observations[0].facts == ()


def test_probe_all_enforces_deadline_and_handles_errors() -> None:
    ip_ok = ipaddress.ip_address("192.0.2.30")
    ip_err = ipaddress.ip_address("192.0.2.31")
    ip_slow = ipaddress.ip_address("192.0.2.32")
    release = threading.Event()

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        assert port == cast.CAST_PORT
        if address == ip_ok:
            return cast.RawCastResponse(
                app_id="233637DE",
                app_name="YouTube",
                player_state="PLAYING",
                title="Fast Reply",
            )
        if address == ip_err:
            raise OSError("connection refused")
        release.wait(timeout=5.0)
        return cast.RawCastResponse()

    targets = [
        cast.CastTarget(1, "02:00:5e:00:00:30", ip_ok),
        cast.CastTarget(2, "02:00:5e:00:00:31", ip_err),
        cast.CastTarget(3, "02:00:5e:00:00:32", ip_slow),
    ]
    start = time.monotonic()
    try:
        results = cast.probe_all(targets, prober=fake_prober, timeout=0.5)
    finally:
        release.set()
    elapsed = time.monotonic() - start
    assert elapsed < 2.0
    assert results[ip_ok].reachable
    assert results[ip_ok].title == "Fast Reply"
    assert not results[ip_err].reachable
    assert results[ip_err].error == "connection refused"
    assert not results[ip_slow].reachable
    assert results[ip_slow].error == cast.NO_RESPONSE


def test_probe_all_reports_connection_failures_tersely() -> None:
    ip_refused = ipaddress.ip_address("192.0.2.33")
    ip_silent = ipaddress.ip_address("192.0.2.34")

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        if address == ip_refused:
            raise ChromecastConnectionError("Failed to connect")
        raise RequestTimeout("wait", timeout)

    targets = [
        cast.CastTarget(1, "02:00:5e:00:00:33", ip_refused),
        cast.CastTarget(2, "02:00:5e:00:00:34", ip_silent),
    ]
    results = cast.probe_all(targets, prober=fake_prober, timeout=1.0)
    assert results[ip_refused] == cast.CastSnapshot(reachable=False, error=cast.NO_RESPONSE)
    assert results[ip_silent] == cast.CastSnapshot(reachable=False, error=cast.NO_RESPONSE)


@pytest.mark.django_db
def test_candidate_targets_skips_ignored_devices() -> None:
    shown = make_interface("02:00:5e:00:00:35")
    make_fact(shown, "mdns", "service", cast.CAST_SERVICE)
    make_sighting(shown, "192.0.2.35")
    hidden = make_interface("02:00:5e:00:00:36")
    hidden.device.ignored = True
    hidden.device.save()
    make_fact(hidden, "mdns", "service", cast.CAST_SERVICE)
    make_sighting(hidden, "192.0.2.36")

    assert [target.mac for target in cast.candidate_targets()] == [shown.mac]


@pytest.mark.django_db
def test_run_with_no_cast_devices_succeeds() -> None:
    ok = cast.run(LAN, timeout=10.0, gap=timedelta(minutes=3), self_macs=set())
    assert ok
    scan = ScanRun.objects.get(source=cast.SOURCE)
    assert scan.status == ScanRun.Status.OK
    assert scan.observation_count == 0
    assert scan.get_raw_output() == ""
    assert not CastStatus.objects.exists()


@pytest.mark.django_db
def test_run_overwrites_status_clears_stopped_titles_and_keeps_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = timezone.now()
    tv = make_interface("02:00:5e:00:00:41", first_seen=now, last_seen=now)
    make_sighting(tv, "192.0.2.41", first_seen=now)
    make_fact(tv, "mdns", "service", "_googlecast._tcp", first_seen=now)

    speaker = make_interface("02:00:5e:00:00:42", first_seen=now, last_seen=now)
    make_sighting(speaker, "2001:db8::42", first_seen=now)
    make_fact(speaker, "mdns", "service", "_googlecast._tcp", first_seen=now)

    # Non-Cast device should not be polled.
    other = make_interface("02:00:5e:00:00:43", first_seen=now, last_seen=now)
    make_sighting(other, "192.0.2.43", first_seen=now)

    neigh_json = (
        '[{"dst": "192.0.2.41", "lladdr": "02:00:5e:00:00:41", "state": ["REACHABLE"]},'
        ' {"dst": "2001:db8::42", "lladdr": "02:00:5e:00:00:42", "state": ["REACHABLE"]}]'
    )
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: neigh_json)

    polled: list[IPAddress] = []
    responses: dict[IPAddress, cast.RawCastResponse | Exception] = {
        ipaddress.ip_address("192.0.2.41"): cast.RawCastResponse(
            app_id="233637DE",
            app_name="YouTube",
            player_state="PLAYING",
            content_id="abcDEF12345",
            title="Secret Video Title",
            artist="Channel One",
        ),
        ipaddress.ip_address("2001:db8::42"): cast.RawCastResponse(
            app_id=CastStatus.BACKDROP_APP_ID,
            app_name="Backdrop",
            player_state="IDLE",
        ),
    }

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        polled.append(address)
        outcome = responses[address]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    assert set(polled) == {ipaddress.ip_address("192.0.2.41"), ipaddress.ip_address("2001:db8::42")}

    tv_status = CastStatus.objects.get(interface=tv)
    assert tv_status.reachable
    assert tv_status.app_name == "YouTube"
    assert tv_status.player_state == CastStatus.PlayerState.PLAYING
    assert tv_status.title == "Secret Video Title"
    assert tv_status.content_id == "abcDEF12345"
    assert tv_status.subtitle == "Channel One"
    assert tv_status.last_reachable_at is not None
    first_reachable_at = tv_status.last_reachable_at

    speaker_status = CastStatus.objects.get(interface=speaker)
    assert speaker_status.reachable
    assert speaker_status.app_name == "Backdrop"
    assert speaker_status.title == ""

    # No title leaked into ScanRun.raw_output or Fact.
    first_scan = ScanRun.objects.get(source=cast.SOURCE)
    assert first_scan.status == ScanRun.Status.OK
    assert first_scan.observation_count == 2
    assert first_scan.get_raw_output() == ""
    assert not Fact.objects.filter(value__contains="Secret Video Title").exists()

    # Second poll: TV stops playing (becomes unreachable) and speaker goes idle -> title cleared, row overwritten.
    responses[ipaddress.ip_address("192.0.2.41")] = OSError("host unreachable")
    responses[ipaddress.ip_address("2001:db8::42")] = cast.RawCastResponse(
        app_id="CC32E753",
        app_name="Spotify",
        player_state="IDLE",
        title="Stale Track",
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)

    # Still exactly one row per Cast device (no history rows).
    assert CastStatus.objects.count() == 2
    tv_after = CastStatus.objects.get(interface=tv)
    assert not tv_after.reachable
    assert tv_after.app_name == ""
    assert tv_after.title == ""
    assert tv_after.content_id == ""
    assert tv_after.subtitle == ""
    assert tv_after.player_state == CastStatus.PlayerState.UNKNOWN
    assert tv_after.last_error == "host unreachable"
    assert tv_after.last_reachable_at == first_reachable_at

    speaker_after = CastStatus.objects.get(interface=speaker)
    assert speaker_after.reachable
    assert speaker_after.app_name == "Spotify"
    assert speaker_after.title == ""


@pytest.mark.django_db
def test_run_falls_back_when_neighbour_table_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    now = timezone.now()
    tv = make_interface("02:00:5e:00:00:44", first_seen=now, last_seen=now)
    make_sighting(tv, "192.0.2.44", first_seen=now)
    make_fact(tv, "mdns", "service", "_googlecast._tcp", first_seen=now)

    def fail_neigh(interface: str, *, timeout: float) -> str:
        raise ToolError("ip failed")

    monkeypatch.setattr(neigh, "run", fail_neigh)

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        return cast.RawCastResponse(app_id="233637DE", app_name="YouTube", player_state="PLAYING", title="Live")

    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    status = CastStatus.objects.get(interface=tv)
    assert status.reachable
    assert status.title == "Live"


@pytest.mark.django_db
def test_run_records_failed_scan_on_unexpected_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> list[cast.CastTarget]:
        raise RuntimeError("db exploded")

    monkeypatch.setattr(cast, "candidate_targets", boom)
    assert not cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set())
    scan = ScanRun.objects.get(source=cast.SOURCE)
    assert scan.status == ScanRun.Status.FAILED
    assert scan.error == "db exploded"
    assert Interface.objects.count() == 0


def test_cast_activity_payload_and_matching() -> None:
    playing = cast.CastSnapshot(
        reachable=True,
        app_id="233637DE",
        app_name="YouTube",
        player_state=CastStatus.PlayerState.PLAYING,
        title="Video One",
        subtitle="Channel A",
    )
    payload = cast.cast_activity_payload(playing)
    assert payload == (
        "YouTube",
        {
            "app_id": "233637DE",
            "app_name": "YouTube",
            "player_state": CastStatus.PlayerState.PLAYING,
            "content_id": None,
            "title": "Video One",
            "subtitle": "Channel A",
        },
    )
    subject, data = payload
    assert cast.matches_cast_activity(subject, data, playing)
    assert not cast.matches_cast_activity(
        subject, data, cast.CastSnapshot(**{**playing.__dict__, "player_state": CastStatus.PlayerState.PAUSED})
    )
    assert not cast.matches_cast_activity(subject, data, cast.CastSnapshot(**{**playing.__dict__, "title": "Other"}))
    assert not cast.matches_cast_activity(subject, data, cast.CastSnapshot(**{**playing.__dict__, "subtitle": "Other"}))

    quiet = cast.CastSnapshot(
        reachable=True,
        app_id=CastStatus.BACKDROP_APP_ID,
        app_name="Backdrop",
        player_state=CastStatus.PlayerState.IDLE,
    )
    unreachable = cast.CastSnapshot(reachable=False, error=cast.NO_RESPONSE)
    assert cast.cast_activity_payload(quiet) is None
    assert cast.cast_activity_payload(unreachable) is None
    assert not cast.matches_cast_activity(subject, data, quiet)
    assert not cast.matches_cast_activity(subject, data, unreachable)

    assert cast.resolve_device_snapshot([unreachable, quiet, playing]) == playing
    assert cast.resolve_device_snapshot([unreachable, quiet]) == quiet
    assert cast.resolve_device_snapshot([unreachable]) == unreachable


@pytest.mark.django_db
def test_run_records_activity_intervals_across_state_transitions(monkeypatch: pytest.MonkeyPatch) -> None:
    t1 = T0
    t2 = T0 + timedelta(minutes=1)
    t3 = T0 + timedelta(minutes=2)
    t4 = T0 + timedelta(minutes=3)
    t5 = T0 + timedelta(minutes=4)
    t6 = T0 + timedelta(minutes=5)
    t7 = T0 + timedelta(minutes=10)
    t8 = T0 + timedelta(minutes=15)

    current_time = [t1]
    monkeypatch.setattr(timezone, "now", lambda: current_time[0])

    tv = make_interface("02:00:5e:00:00:61", first_seen=t1, last_seen=t1)
    make_sighting(tv, "192.0.2.61", first_seen=t1)
    make_fact(tv, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)

    neigh_json = '[{"dst": "192.0.2.61", "lladdr": "02:00:5e:00:00:61", "state": ["REACHABLE"]}]'
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: neigh_json)

    response_box: list[cast.RawCastResponse | Exception] = [
        cast.RawCastResponse(
            app_id="233637DE",
            app_name="YouTube",
            player_state="PLAYING",
            title="Episode 1",
            artist="Creator A",
        )
    ]

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        outcome = response_box[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    # Poll 1 (t1): active playback opens an Activity interval.
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    [first] = list(Activity.objects.filter(device=tv.device))
    assert first.source == Activity.Source.CAST
    assert first.subject == "YouTube"
    assert first.start == t1
    assert first.end is None
    assert first.source_key is None
    assert first.data == {
        "app_id": "233637DE",
        "app_name": "YouTube",
        "player_state": "PLAYING",
        "content_id": None,
        "title": "Episode 1",
        "subtitle": "Creator A",
    }

    # Poll 2 (t2): identical state writes nothing to inventory_activity.
    current_time[0] = t2
    with CaptureQueriesContext(connection) as queries:
        assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    activity_writes = [
        q["sql"]
        for q in queries
        if "inventory_activity" in q["sql"] and q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
    ]
    assert activity_writes == []
    first.refresh_from_db()
    assert first.end is None
    assert Activity.objects.count() == 1

    # Poll 3 (t3): player state changes (PLAYING -> PAUSED) closes first and opens second.
    current_time[0] = t3
    response_box[0] = cast.RawCastResponse(
        app_id="233637DE",
        app_name="YouTube",
        player_state="PAUSED",
        title="Episode 1",
        artist="Creator A",
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    rows = list(Activity.objects.filter(device=tv.device).order_by("start", "pk"))
    assert len(rows) == 2
    assert rows[0].pk == first.pk
    assert rows[0].end == t3
    assert rows[1].start == t3
    assert rows[1].end is None
    assert rows[1].data["player_state"] == "PAUSED"

    # Poll 4 (t4): title changes -> closes paused interval and opens third.
    current_time[0] = t4
    response_box[0] = cast.RawCastResponse(
        app_id="CA5E8412",
        app_name="Netflix",
        player_state="PLAYING",
        title="Movie Night",
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    rows = list(Activity.objects.filter(device=tv.device).order_by("start", "pk"))
    assert len(rows) == 3
    assert rows[1].end == t4
    assert rows[2].subject == "Netflix"
    assert rows[2].start == t4
    assert rows[2].end is None

    # Poll 5 (t5): quiet / Backdrop closes open interval at t5 and opens nothing.
    current_time[0] = t5
    response_box[0] = cast.RawCastResponse(
        app_id=CastStatus.BACKDROP_APP_ID,
        app_name="Backdrop",
        player_state="IDLE",
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    rows = list(Activity.objects.filter(device=tv.device).order_by("start", "pk"))
    assert len(rows) == 3
    assert rows[2].end == t5

    # Poll 6 (t6): active again -> opens fourth interval.
    current_time[0] = t6
    response_box[0] = cast.RawCastResponse(
        app_id="CC32E753",
        app_name="Spotify",
        player_state="PLAYING",
        title="Track One",
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    fourth = Activity.objects.filter(device=tv.device).order_by("start", "pk").last()
    assert fourth is not None
    assert fourth.start == t6
    assert fourth.end is None

    # Poll 7 (t7): unreachable ("no response") closes interval at last_reachable_at (t6), not t7.
    current_time[0] = t7
    response_box[0] = ChromecastConnectionError("timeout")
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    fourth.refresh_from_db()
    assert fourth.end == t6

    # Poll 8 (t8): still unreachable -> writes nothing to Activity.
    current_time[0] = t8
    with CaptureQueriesContext(connection) as queries_offline:
        assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    offline_writes = [
        q["sql"]
        for q in queries_offline
        if "inventory_activity" in q["sql"] and q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))
    ]
    assert offline_writes == []
    assert CastStatus.objects.filter(interface=tv).count() == 1


@pytest.mark.django_db
def test_run_activity_reassignment_multi_interface_and_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    t1 = T0
    t2 = T0 + timedelta(minutes=2)
    t3 = T0 + timedelta(minutes=5)
    current_time = [t1]
    monkeypatch.setattr(timezone, "now", lambda: current_time[0])

    # Device A (single interface) and Device B (reassigned target).
    dev_a_iface = make_interface("02:00:5e:00:00:71", first_seen=t1, last_seen=t1)
    make_sighting(dev_a_iface, "192.0.2.71", first_seen=t1)
    make_fact(dev_a_iface, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)
    dev_b_iface = make_interface("02:00:5e:00:00:72", first_seen=t1, last_seen=t1)

    # Device C has two Cast interfaces: one active, one unreachable.
    dev_c_active = make_interface("02:00:5e:00:00:73", first_seen=t1, last_seen=t1)
    dev_c_offline = make_interface("02:00:5e:00:00:74", device=dev_c_active.device, first_seen=t1, last_seen=t1)
    make_sighting(dev_c_active, "192.0.2.73", first_seen=t1)
    make_sighting(dev_c_offline, "192.0.2.74", first_seen=t1)
    make_fact(dev_c_active, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)
    make_fact(dev_c_offline, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)
    # Seed a duplicate open Cast interval on Device C (as could happen after a merge).
    stale_open = make_activity(dev_c_active.device, subject="OldApp", start=t1 - timedelta(minutes=5), end=None)

    neigh_state = [
        '[{"dst": "192.0.2.71", "lladdr": "02:00:5e:00:00:71", "state": ["REACHABLE"]},'
        ' {"dst": "192.0.2.73", "lladdr": "02:00:5e:00:00:73", "state": ["REACHABLE"]}]'
    ]
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: neigh_state[0])

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        if address == ipaddress.ip_address("192.0.2.74"):
            raise ChromecastConnectionError("offline")
        return cast.RawCastResponse(app_id="233637DE", app_name="YouTube", player_state="PLAYING", title="Show")

    # Poll 1: Device A and Device C open intervals; Device C's stale open interval is closed
    # at its own start, since no earlier poll ever reached the device.
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    stale_open.refresh_from_db()
    assert stale_open.end == stale_open.start
    assert Activity.objects.filter(device=dev_c_active.device, end__isnull=True).count() == 1
    assert Activity.objects.filter(device=dev_a_iface.device, end__isnull=True).count() == 1

    # Poll 2 (t2): 192.0.2.71 reassigned to Device B -> Device A's interval closes at t1, Device B opens at t2.
    current_time[0] = t2
    neigh_state[0] = (
        '[{"dst": "192.0.2.71", "lladdr": "02:00:5e:00:00:72", "state": ["REACHABLE"]},'
        ' {"dst": "192.0.2.73", "lladdr": "02:00:5e:00:00:73", "state": ["REACHABLE"]}]'
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    dev_a_act = Activity.objects.get(device=dev_a_iface.device)
    assert dev_a_act.end == t1
    dev_b_act = Activity.objects.get(device=dev_b_iface.device)
    assert dev_b_act.start == t2
    assert dev_b_act.end is None

    # Poll 3 (t3): Device C is marked ignored -> its open interval is closed at its last_reachable_at (t2).
    dev_c_active.device.ignored = True
    dev_c_active.device.save(update_fields=["ignored"])
    current_time[0] = t3
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    dev_c_open = Activity.objects.filter(device=dev_c_active.device, subject="YouTube").get()
    assert dev_c_open.end == t2


@pytest.mark.django_db
def test_run_closes_intervals_after_collector_downtime(monkeypatch: pytest.MonkeyPatch) -> None:
    t1 = T0
    t2 = T0 + timedelta(hours=2)
    t3 = T0 + timedelta(hours=4)
    current_time = [t1]
    monkeypatch.setattr(timezone, "now", lambda: current_time[0])

    tv = make_interface("02:00:5e:00:00:81", first_seen=t1, last_seen=t1)
    make_sighting(tv, "192.0.2.81", first_seen=t1)
    make_fact(tv, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")
    response = [cast.RawCastResponse(app_id="233637DE", app_name="YouTube", player_state="PLAYING", title="Show")]

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        return response[0]

    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)

    # Same title after downtime: the interval ends at the last poll before it, and a new one starts.
    current_time[0] = t2
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    first, second = Activity.objects.filter(device=tv.device).order_by("start")
    assert (first.start, first.end) == (t1, t1)
    assert (second.start, second.end) == (t2, None)

    # Idle after downtime: the interval ends at the last poll that saw it playing, not at this poll.
    current_time[0] = t3
    response[0] = cast.RawCastResponse(app_id=CastStatus.BACKDROP_APP_ID, app_name="Backdrop", player_state="IDLE")
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    second.refresh_from_db()
    assert second.end == t2


@pytest.mark.django_db
def test_run_closes_intervals_of_devices_no_longer_polled(monkeypatch: pytest.MonkeyPatch) -> None:
    t1 = T0
    t2 = T0 + timedelta(minutes=1)
    current_time = [t2]
    monkeypatch.setattr(timezone, "now", lambda: current_time[0])
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")

    # A device left with an open interval but no Cast interface (e.g. after a split).
    orphan = make_interface("02:00:5e:00:00:82", first_seen=t1, last_seen=t1)
    orphan_open = make_activity(orphan.device, subject="YouTube", start=t1, end=None)
    # A device with no address, so it is not a target, but last reached at t1.
    unaddressed = make_interface("02:00:5e:00:00:83", first_seen=t1, last_seen=t1)
    CastStatus.objects.create(interface=unaddressed, reachable=True, polled_at=t1, last_reachable_at=t1)
    unaddressed_open = make_activity(unaddressed.device, subject="Netflix", start=t1 - timedelta(minutes=5), end=None)

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        raise AssertionError("no targets expected")

    assert cast.candidate_targets() == []
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    orphan_open.refresh_from_db()
    unaddressed_open.refresh_from_db()
    assert orphan_open.end == t1
    assert unaddressed_open.end == t1


@pytest.mark.django_db
def test_run_attributes_closed_cast_interval_on_person_owned_device(monkeypatch: pytest.MonkeyPatch) -> None:
    t1 = T0
    t2 = T0 + timedelta(minutes=1)
    t3 = T0 + timedelta(minutes=2)
    current_time = [t1]
    monkeypatch.setattr(timezone, "now", lambda: current_time[0])

    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    tv = make_interface("02:00:5e:00:00:91", first_seen=t1, last_seen=t1)
    tv.device.owner = alice
    tv.device.save(update_fields=["owner"])
    make_sighting(tv, "192.0.2.91", first_seen=t1)
    make_fact(tv, "mdns", "service", cast.CAST_SERVICE, first_seen=t1)
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")

    response_box = [
        cast.RawCastResponse(app_id="233637DE", app_name="YouTube", player_state="PLAYING", title="Video 1")
    ]

    def fake_prober(address: IPAddress, *, port: int, timeout: float) -> cast.RawCastResponse:
        return response_box[0]

    # Poll 1: open interval stays unattributed while playing.
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    [first] = list(Activity.objects.filter(device=tv.device))
    assert first.end is None
    assert first.attribution is None

    # Poll 2: title changes -> first closes and gets attributed by rule; second stays open and unattributed.
    current_time[0] = t2
    response_box[0] = cast.RawCastResponse(
        app_id="233637DE", app_name="YouTube", player_state="PLAYING", title="Video 2"
    )
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    first, second = list(Activity.objects.filter(device=tv.device).order_by("start", "pk"))
    assert first.end == t2
    assert (first.attributed_to, first.attributed_by, first.attributed_at, first.attribution_note) == (
        alice,
        Activity.AttributedBy.RULE,
        t2,
        {"rule": "device_owner"},
    )
    assert second.end is None
    assert second.attribution is None

    # Manually attribute the open interval as human before it closes; closing must preserve it.
    second.attribute_to(bob, by=Activity.AttributedBy.HUMAN, at=t2)
    second.save()

    current_time[0] = t3
    response_box[0] = cast.RawCastResponse(app_id=CastStatus.BACKDROP_APP_ID, app_name="Backdrop", player_state="IDLE")
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set(), prober=fake_prober)
    second.refresh_from_db()
    assert second.end == t3
    assert (second.attributed_to, second.attributed_by) == (bob, Activity.AttributedBy.HUMAN)


class FakeMediaController:
    """Becomes active after ``block_until_active`` unless told not to, and has a title once refreshed."""

    namespace = "urn:x-cast:com.google.cast.media"

    def __init__(self, *, activates: bool = True) -> None:
        self.activates = activates
        self.is_active = False
        self.status = MediaStatus()

    def block_until_active(self, timeout: float) -> None:
        assert 0 < timeout <= 2.0
        self.is_active = self.activates

    def update_status(self, *, callback_function: Callable[[bool, dict[str, object] | None], None]) -> None:
        self.status.media_metadata = {"title": "Example Show"}
        self.status.player_state = "PLAYING"
        callback_function(True, None)


@pytest.mark.parametrize(
    ("app_id", "activates", "timeout", "title"),
    [
        ("CC1AD845", True, 5.0, "Example Show"),
        # No media session, no app, and no time left.
        ("CC1AD845", False, 5.0, ""),
        ("", True, 5.0, ""),
        ("CC1AD845", True, 0.5, ""),
    ],
)
def test_probe_pychromecast_refreshes_media_status(
    monkeypatch: pytest.MonkeyPatch, app_id: str, activates: bool, timeout: float, title: str
) -> None:
    controller = FakeMediaController(activates=activates)
    clock = [100.0]
    disconnected: list[float] = []

    class FakeChromecast:
        media_controller = controller
        status = SimpleNamespace(
            app_id=app_id, display_name="Example App", is_stand_by=False, namespaces=[controller.namespace]
        )

        def __init__(self, cast_info: CastInfo, **_kwargs: object) -> None:
            assert (cast_info.host, cast_info.port) == ("192.0.2.71", 8009)

        def wait(self, timeout: float) -> None:
            clock[0] += 0.45

        def disconnect(self, timeout: float) -> None:
            disconnected.append(timeout)

    monkeypatch.setattr(pychromecast, "Chromecast", FakeChromecast)
    monkeypatch.setattr(cast, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    response = cast.probe_pychromecast(ipaddress.ip_address("192.0.2.71"), timeout=timeout)
    assert (response.app_id, response.app_name, response.title) == (app_id, "Example App", title)
    assert len(disconnected) == 1


@pytest.mark.django_db
def test_run_skips_an_interface_deleted_during_the_poll(monkeypatch: pytest.MonkeyPatch) -> None:
    iface = make_interface("02:00:5e:00:00:71")
    make_sighting(iface, "192.0.2.71")
    make_fact(iface, "mdns", "service", cast.CAST_SERVICE)
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")

    def delete_then_fail(targets: Sequence[cast.CastTarget], **_kwargs: object) -> dict[IPAddress, cast.CastSnapshot]:
        iface.delete()
        return {}

    monkeypatch.setattr(cast, "probe_all", delete_then_fail)
    monkeypatch.setattr(timezone, "now", lambda: T0)
    assert cast.run(LAN, timeout=15.0, gap=timedelta(minutes=3), self_macs=set())
    assert not CastStatus.objects.exists()
