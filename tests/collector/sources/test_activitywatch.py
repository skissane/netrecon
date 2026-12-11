import io
import ipaddress
import json
import socket
import stat
import threading
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import override

import paramiko
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.utils import timezone

from netrecon.collector import sshkey
from netrecon.collector.sources import activitywatch as aw
from netrecon.inventory.models import Activity, ActivityWatchTarget, Device, Owner, ScanRun
from tests.fixtures import read_fixture
from tests.inventory.factories import T0, make_activity, make_fact, make_interface, make_owner, make_sighting

BUCKETS = read_fixture("activitywatch_buckets.json")
WINDOW_EVENTS = read_fixture("activitywatch_events_window.json")
WINDOW = "aw-watcher-window_desktop"
AFK = "aw-watcher-afk_desktop"
API_KEY = "test-api-key"


def new_key() -> paramiko.Ed25519Key:
    pem = Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
    return paramiko.Ed25519Key(file_obj=io.StringIO(pem.decode()))


def pin(key: paramiko.PKey) -> str:
    fingerprint = aw.fingerprint(key.asbytes())
    assert fingerprint is not None
    return fingerprint


_macs = iter(f"02:00:5e:00:01:{n:02x}" for n in range(256))


def make_target(*, online: bool = True, **fields: object) -> ActivityWatchTarget:
    seen = timezone.now() if online else T0
    interface = make_interface(next(_macs), first_seen=seen)
    make_sighting(interface, "192.0.2.20", first_seen=seen)
    fields.setdefault("os_user", "alice")
    fields.setdefault("api_key", API_KEY)
    return ActivityWatchTarget.objects.create(device=interface.device, **fields)


# --- Parsing -----------------------------------------------------------------


def test_parse_buckets() -> None:
    assert aw.parse_buckets(BUCKETS) == [
        aw.Bucket(id=AFK, type="afkstatus", hostname="desktop"),
        aw.Bucket(id=WINDOW, type="currentwindow", hostname="desktop"),
    ]
    with pytest.raises(ValueError, match="not an object"):
        aw.parse_buckets("[]")


def test_parse_events() -> None:
    events = aw.parse_events(WINDOW_EVENTS)
    assert [event.id for event in events] == [103, 102, 101, 107]
    first = events[0]
    assert first.start == datetime(2026, 1, 1, 11, 50, tzinfo=UTC)
    assert first.end == datetime(2026, 1, 1, 11, 52, 0, 500000, tzinfo=UTC)
    assert first.data == {"app": "firefox", "title": "Example Domain - Mozilla Firefox"}
    # Nested values are dropped, negative durations become zero.
    assert events[2].data == {"app": "code", "title": "notes.txt - Visual Studio Code"}
    assert events[3].end == events[3].start
    with pytest.raises(ValueError, match="not a list"):
        aw.parse_events("{}")


def test_parse_events_cuts_long_strings() -> None:
    text = json.dumps([{"id": 1, "timestamp": "2026-01-01T00:00:00Z", "duration": 1, "data": {"title": "x" * 900}}])
    assert aw.parse_events(text)[0].data == {"title": "x" * 500}


def test_events_path_quotes_bucket() -> None:
    path = aw.events_path("a/b c", T0, T0 + timedelta(hours=1))
    assert path.startswith("/api/0/buckets/a%2Fb%20c/events?")
    assert "start=2026-01-01T12%3A00%3A00%2B00%3A00" in path
    assert "end=2026-01-01T13%3A00%3A00%2B00%3A00" in path
    assert f"limit={aw.PAGE_SIZE}" in path


def test_parse_http_response() -> None:
    plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
    assert aw.parse_http_response(plain) == (200, b"[]")
    chunked = b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    assert aw.parse_http_response(chunked) == (401, b"abc")
    with pytest.raises(aw.PullError, match="bad HTTP response"):
        aw.parse_http_response(b"garbage")


def test_build_request_rejects_bad_api_keys() -> None:
    assert b"Authorization: Bearer abc\r\n" in aw.build_request("/x", 5601, "abc")
    for key in ("", "a b", "a\r\nX-Evil: 1"):
        with pytest.raises(aw.PullError, match="bad api key"):
            aw.build_request("/x", 5601, key)


class FakeClient:
    """Serves events from a list, newest first, honouring start, end and limit like aw-server-rust."""

    def __init__(self, events: list[aw.AwEvent]) -> None:
        self.events = events
        self.paths: list[str] = []

    def get(self, path: str) -> bytes:
        self.paths.append(path)
        if path == "/api/0/buckets/":
            return BUCKETS.encode()
        from urllib.parse import parse_qs, urlsplit  # noqa: PLC0415

        query = {key: values[0] for key, values in parse_qs(urlsplit(path).query).items()}
        start = datetime.fromisoformat(query["start"])
        end = datetime.fromisoformat(query["end"]) if "end" in query else None
        matching = [e for e in self.events if e.end >= start and (end is None or e.start <= end)]
        matching.sort(key=lambda e: (e.start, -e.id), reverse=True)
        page = matching[: int(query["limit"])]
        return json.dumps(
            [
                {
                    "id": e.id,
                    "timestamp": e.start.isoformat(),
                    "duration": (e.end - e.start).total_seconds(),
                    "data": {},
                }
                for e in page
            ]
        ).encode()


def test_fetch_bucket_events_pages_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aw, "PAGE_SIZE", 3)
    events = [aw.AwEvent(i, T0 + timedelta(minutes=i), T0 + timedelta(minutes=i, seconds=30), {}) for i in range(8)]
    client = FakeClient(events)
    result = aw.fetch_bucket_events(client, WINDOW, T0 + timedelta(minutes=1))
    assert [event.id for event in result] == [1, 2, 3, 4, 5, 6, 7]
    assert len(client.paths) == 4


def test_fetch_bucket_events_stops_at_max_pages(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(aw, "PAGE_SIZE", 2)
    monkeypatch.setattr(aw, "MAX_PAGES", 2)
    events = [aw.AwEvent(i, T0 + timedelta(minutes=i), T0 + timedelta(minutes=i), {}) for i in range(5)]
    result = aw.fetch_bucket_events(FakeClient(events), WINDOW, T0)
    assert [event.id for event in result] == [2, 3, 4]
    assert "more than 4 events" in caplog.text


# --- Pins and addresses --------------------------------------------------------


@pytest.mark.django_db
def test_pinned_host_keys_newest_per_type() -> None:
    interface = make_interface()
    other = make_interface("02:00:5e:00:00:02", device=interface.device)
    make_fact(interface, "ssh", "hostkey_ed25519", "SHA256:old", first_seen=T0)
    make_fact(other, "ssh", "hostkey_ed25519", "SHA256:new", first_seen=T0 + timedelta(hours=1))
    make_fact(interface, "ssh", "hostkey_rsa", "SHA256:rsa")
    make_fact(interface, "ssh", "banner", "SSH-2.0-OpenSSH_9.6")
    make_fact(interface, "mdns", "hostkey_ed25519", "SHA256:wrong-source")
    assert aw.pinned_host_keys(interface.device) == {"ed25519": "SHA256:new", "rsa": "SHA256:rsa"}


@pytest.mark.django_db
def test_target_address_prefers_ipv4() -> None:
    interface = make_interface()
    assert aw.target_address(interface.device) is None
    make_sighting(interface, "fe80::1", first_seen=T0 + timedelta(hours=2))
    assert aw.target_address(interface.device) is None
    make_sighting(interface, "2001:db8::20", first_seen=T0 + timedelta(hours=1))
    assert aw.target_address(interface.device) == ipaddress.ip_address("2001:db8::20")
    make_sighting(interface, "192.0.2.20")
    assert aw.target_address(interface.device) == ipaddress.ip_address("192.0.2.20")


def test_key_type_fact() -> None:
    assert aw.key_type_fact("ssh-ed25519") == "ed25519"
    assert aw.key_type_fact("rsa-sha2-512") == "rsa"
    assert aw.key_type_fact("ecdsa-sha2-nistp256") == "ecdsa"
    assert aw.key_type_fact("ssh-ed25519-cert-v01@openssh.com") is None


# --- Storing -----------------------------------------------------------------


def window_pull(events: list[aw.AwEvent], afk: list[aw.AwEvent] | None = None) -> aw.Pull:
    return aw.Pull(buckets=aw.parse_buckets(BUCKETS), events={WINDOW: events, AFK: afk or []})


@pytest.mark.django_db
def test_store_upserts_by_event_id() -> None:
    target = make_target()
    events = aw.parse_events(WINDOW_EVENTS)
    afk = [aw.AwEvent(7, T0, T0 + timedelta(minutes=5), {"status": "not-afk"})]
    first = aw.store(target, window_pull(events, afk))
    assert (first.created, first.updated) == (5, 0)
    # The newest titled event ends at 11:52:00.5; event 107 (11:57) has a title too.
    assert first.last_window_at == datetime(2026, 1, 1, 11, 57, tzinfo=UTC)
    assert first.last_titled_window_at == datetime(2026, 1, 1, 11, 57, tzinfo=UTC)
    row = Activity.objects.get(source_key="103")
    assert row.subject == f"alice/{WINDOW}"
    assert row.source == Activity.Source.AW
    assert row.data == {"bucket_type": "currentwindow", "app": "firefox", "title": "Example Domain - Mozilla Firefox"}
    assert Activity.objects.get(source_key="7").data == {"bucket_type": "afkstatus", "status": "not-afk"}

    # A heartbeat extended event 103; the rest are unchanged.
    extended = [aw.AwEvent(e.id, e.start, e.end + timedelta(minutes=1), e.data) if e.id == 103 else e for e in events]
    second = aw.store(target, window_pull(extended, afk))
    assert (second.created, second.updated) == (0, 1)
    assert Activity.objects.get(source_key="103").end == datetime(2026, 1, 1, 11, 53, 0, 500000, tzinfo=UTC)
    assert Activity.objects.count() == 5


@pytest.mark.django_db
def test_store_keeps_other_devices_and_users_apart() -> None:
    target = make_target()
    other_user = ActivityWatchTarget.objects.create(device=target.device, os_user="bob", port=5602, api_key="k")
    make_activity(target.device, source=Activity.Source.AW, subject=f"bob/{WINDOW}", source_key="103")
    aw.store(target, window_pull(aw.parse_events(WINDOW_EVENTS)[:1]))
    assert Activity.objects.filter(source_key="103").count() == 2
    assert other_user.os_user == "bob"


@pytest.mark.django_db
def test_store_tracks_untitled_windows() -> None:
    target = make_target()
    untitled = [aw.AwEvent(1, T0, T0 + timedelta(minutes=1), {"app": "x", "title": "  "})]
    result = aw.store(target, window_pull(untitled))
    assert result.last_window_at == T0 + timedelta(minutes=1)
    assert result.last_titled_window_at is None


@pytest.mark.django_db
def test_store_attributes_by_target_and_device_owner_and_preserves_human() -> None:
    alice = make_owner("Alice", kind=Owner.Kind.PERSON)
    bob = make_owner("Bob", kind=Owner.Kind.PERSON)
    target = make_target(os_user="alice")
    target.owner = alice
    target.save(update_fields=["owner"])

    events = aw.parse_events(WINDOW_EVENTS)
    run_at = T0 + timedelta(hours=1)
    aw.store(target, window_pull(events), now=run_at)

    for row in Activity.objects.filter(device=target.device):
        assert (row.attributed_to, row.attributed_by, row.attributed_at, row.attribution_note) == (
            alice,
            Activity.AttributedBy.RULE,
            run_at,
            {"rule": "activitywatch_target", "os_user": "alice"},
        )

    # Human attribution on an event is preserved when a heartbeat extends it.
    row_103 = Activity.objects.get(device=target.device, source_key="103")
    row_103.attribute_to(bob, by=Activity.AttributedBy.HUMAN, at=run_at, note={"reason": "pair programming"})
    row_103.save()

    extended = [aw.AwEvent(e.id, e.start, e.end + timedelta(minutes=1), e.data) if e.id == 103 else e for e in events]
    aw.store(target, window_pull(extended), now=run_at + timedelta(minutes=5))
    row_103.refresh_from_db()
    assert row_103.end == datetime(2026, 1, 1, 11, 53, 0, 500000, tzinfo=UTC)
    assert (row_103.attributed_to, row_103.attributed_by, row_103.attribution_note) == (
        bob,
        Activity.AttributedBy.HUMAN,
        {"reason": "pair programming"},
    )

    # When target.owner is None, store() falls back to a person device.owner.
    dev_target = make_target(os_user="bob")
    dev_target.device.owner = bob
    dev_target.device.save(update_fields=["owner"])
    aw.store(dev_target, window_pull(events[:1]), now=run_at)
    fallback_row = Activity.objects.get(device=dev_target.device)
    assert (fallback_row.attributed_to, fallback_row.attributed_by, fallback_row.attribution_note) == (
        bob,
        Activity.AttributedBy.RULE,
        {"rule": "device_owner"},
    )


# --- Running -----------------------------------------------------------------


@pytest.mark.django_db
def test_run_without_targets_records_nothing() -> None:
    def puller(target: ActivityWatchTarget, since: datetime, deadline: float) -> aw.Pull:
        raise AssertionError("not called")

    assert aw.run(timeout=5, puller=puller)
    assert not ScanRun.objects.exists()
    make_target(enabled=False)
    ignored = make_target(os_user="bob")
    Device.objects.filter(pk=ignored.device_id).update(ignored=True)
    assert aw.run(timeout=5, puller=puller)
    assert not ScanRun.objects.exists()


@pytest.mark.django_db
def test_run_pulls_and_records() -> None:
    target = make_target()
    offline = make_target(online=False, os_user="bob")
    calls: list[tuple[int, datetime]] = []

    def puller(t: ActivityWatchTarget, since: datetime, deadline: float) -> aw.Pull:
        calls.append((t.pk, since))
        return window_pull(aw.parse_events(WINDOW_EVENTS))

    before = timezone.now()
    assert aw.run(timeout=5, puller=puller)
    assert [pk for pk, _ in calls] == [target.pk]
    # The first pull goes back INITIAL_LOOKBACK, plus the overlap.
    assert calls[0][1] <= before - aw.INITIAL_LOOKBACK - aw.OVERLAP + timedelta(seconds=5)
    scan = ScanRun.objects.get()
    assert scan.status == ScanRun.Status.OK
    assert scan.observation_count == 4
    raw = scan.get_raw_output()
    assert "2 buckets, 4 events, 4 new, 0 updated" in raw
    assert f"bob@{offline.device_id}:5601: offline" in raw
    assert "Firefox" not in raw
    target.refresh_from_db()
    assert target.last_success_at is not None
    assert target.last_error == ""
    assert target.last_titled_window_at is not None

    assert aw.run(timeout=5, puller=puller)
    # Later pulls start from the last one, less the overlap.
    assert calls[1][1] == target.last_success_at - aw.OVERLAP


@pytest.mark.django_db
def test_run_not_listening_is_not_a_failure() -> None:
    target = make_target()

    def puller(t: ActivityWatchTarget, since: datetime, deadline: float) -> aw.Pull:
        raise aw.NotListening(aw.NOT_LISTENING)

    assert aw.run(timeout=5, puller=puller)
    target.refresh_from_db()
    assert target.last_error == aw.NOT_LISTENING
    assert target.last_attempt_at is not None
    assert target.last_success_at is None
    assert ScanRun.objects.get().status == ScanRun.Status.OK


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("error", "message"),
    [
        (aw.PullError("host key mismatch (ssh-ed25519)"), "host key mismatch (ssh-ed25519)"),
        (ValueError("x"), "bad response: x"),
    ],
)
def test_run_records_failures(error: Exception, message: str) -> None:
    target = make_target()
    good = make_target(os_user="bob")
    pulled: list[int] = []

    def puller(t: ActivityWatchTarget, since: datetime, deadline: float) -> aw.Pull:
        if t.pk == target.pk:
            raise error
        pulled.append(t.pk)
        return window_pull([])

    assert not aw.run(timeout=5, puller=puller)
    assert pulled == [good.pk]
    target.refresh_from_db()
    assert target.last_error == message
    scan = ScanRun.objects.get()
    assert scan.status == ScanRun.Status.FAILED
    assert scan.error == f"alice@{target.device_id}:5601: {message}"


@pytest.mark.django_db
def test_run_records_unexpected_errors() -> None:
    make_target()

    def puller(t: ActivityWatchTarget, since: datetime, deadline: float) -> aw.Pull:
        raise RuntimeError("boom")

    assert not aw.run(timeout=5, puller=puller)
    scan = ScanRun.objects.get()
    assert (scan.status, scan.error) == (ScanRun.Status.FAILED, "boom")


# --- SSH, against an in-process paramiko server --------------------------------


class FakeSshServer(paramiko.ServerInterface):
    def __init__(self, client_key: paramiko.PKey, aw_port: int, respond: Callable[[bytes], bytes]) -> None:
        self.client_key = client_key
        self.aw_port = aw_port
        self.respond = respond
        self.destinations: list[tuple[str, int]] = []

    @override
    def get_allowed_auths(self, username: str) -> str:
        return "publickey"

    @override
    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        if username == "netrecon-aw" and key.asbytes() == self.client_key.asbytes():
            return paramiko.common.AUTH_SUCCESSFUL
        return paramiko.common.AUTH_FAILED

    @override
    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    @override
    def check_channel_direct_tcpip_request(
        self, chanid: int, origin: tuple[str, int], destination: tuple[str, int]
    ) -> int:
        self.destinations.append(destination)
        if destination == ("127.0.0.1", self.aw_port):
            return paramiko.common.OPEN_SUCCEEDED
        return paramiko.common.OPEN_FAILED_CONNECT_FAILED


def aw_http(request: bytes) -> bytes:
    """A tiny aw-server-rust: buckets and events, behind the API key."""
    head = request.decode()
    path = head.split(" ", 2)[1]
    if f"Authorization: Bearer {API_KEY}" not in head:
        body = b'{"message": "unauthorized"}'
        return b"HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
    if path == "/api/0/buckets/":
        body = BUCKETS.encode()
    elif path.startswith(f"/api/0/buckets/{WINDOW}/events?"):
        body = WINDOW_EVENTS.encode()
    else:
        body = b"[]"
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)


class SshFixture:
    def __init__(self, host_key: paramiko.PKey, client_key: paramiko.PKey) -> None:
        self.host_key = host_key
        self.client_key = client_key
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.server = FakeSshServer(client_key, 5601, aw_http)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.transports: list[paramiko.Transport] = []
        self.thread.start()

    def _serve(self) -> None:
        self.listener.settimeout(10)
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        transport = paramiko.Transport(conn)
        self.transports.append(transport)
        transport.add_server_key(self.host_key)
        try:
            transport.start_server(server=self.server)
        except paramiko.SSHException, EOFError, OSError:
            return
        while transport.is_active():
            channel = transport.accept(timeout=0.2)
            if channel is None:
                continue
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = channel.recv(4096)
                if not chunk:
                    break
                data += chunk
            channel.sendall(self.server.respond(data))
            channel.close()

    def close(self) -> None:
        self.listener.close()
        for transport in self.transports:
            transport.close()
        self.thread.join(5)


@pytest.fixture
def ssh_server() -> Iterator[SshFixture]:
    fixture = SshFixture(new_key(), new_key())
    yield fixture
    fixture.close()


def pull_over_ssh(fixture: SshFixture, *, pins: dict[str, str], api_key: str = API_KEY, port: int = 5601) -> aw.Pull:
    deadline = time.monotonic() + 10
    with aw.connect(
        ipaddress.ip_address("127.0.0.1"),
        username="netrecon-aw",
        key=fixture.client_key,
        pins=pins,
        deadline=deadline,
        port=fixture.port,
    ) as transport:
        return aw.pull(aw.SshHttp(transport, port, api_key, deadline), T0)


def test_ssh_pull(ssh_server: SshFixture) -> None:
    result = pull_over_ssh(ssh_server, pins={"ed25519": pin(ssh_server.host_key), "rsa": "SHA256:unused"})
    assert [bucket.id for bucket in result.buckets] == [AFK, WINDOW]
    assert [event.id for event in result.events[WINDOW]] == [101, 102, 103, 107]
    assert result.events[AFK] == []
    assert set(ssh_server.server.destinations) == {("127.0.0.1", 5601)}


def test_ssh_host_key_mismatch(ssh_server: SshFixture) -> None:
    with pytest.raises(aw.PullError, match=r"^host key mismatch \(ssh-ed25519\)$"):
        pull_over_ssh(ssh_server, pins={"ed25519": pin(new_key())})


def test_ssh_no_pins() -> None:
    with pytest.raises(aw.PullError, match="no pinned host key"):
        with aw.connect(
            ipaddress.ip_address("127.0.0.1"), username="u", key=new_key(), pins={}, deadline=time.monotonic() + 5
        ):
            pass


def test_ssh_pin_of_unknown_type_only() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    with listener, pytest.raises(aw.PullError, match="no usable pinned host key"):
        with aw.connect(
            ipaddress.ip_address("127.0.0.1"),
            username="u",
            key=new_key(),
            pins={"dsa": "SHA256:x"},
            deadline=time.monotonic() + 5,
            port=listener.getsockname()[1],
        ):
            pass


def test_ssh_auth_failed(ssh_server: SshFixture) -> None:
    ssh_server.server.client_key = new_key()
    with pytest.raises(aw.PullError, match="^auth failed$"):
        pull_over_ssh(ssh_server, pins={"ed25519": pin(ssh_server.host_key)})


def test_ssh_not_listening(ssh_server: SshFixture) -> None:
    with pytest.raises(aw.NotListening, match="not listening"):
        pull_over_ssh(ssh_server, pins={"ed25519": pin(ssh_server.host_key)}, port=5999)


def test_ssh_api_key_rejected(ssh_server: SshFixture) -> None:
    with pytest.raises(aw.PullError, match="api key rejected"):
        pull_over_ssh(ssh_server, pins={"ed25519": pin(ssh_server.host_key)}, api_key="wrong")


def test_ssh_connect_refused() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(aw.PullError, match="connect failed"):
        with aw.connect(
            ipaddress.ip_address("127.0.0.1"),
            username="u",
            key=new_key(),
            pins={"ed25519": "SHA256:x"},
            deadline=time.monotonic() + 5,
            port=port,
        ):
            pass


def test_ssh_deadline_closes_a_silent_server() -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    started = time.monotonic()
    with listener, pytest.raises(aw.PullError, match="ssh failed"):
        with aw.connect(
            ipaddress.ip_address("127.0.0.1"),
            username="u",
            key=new_key(),
            pins={"ed25519": "SHA256:x"},
            deadline=time.monotonic() + 0.5,
            port=listener.getsockname()[1],
        ):
            pass
    assert time.monotonic() - started < 5


@pytest.mark.django_db
def test_ssh_puller(ssh_server: SshFixture, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key_file = tmp_path / "ssh_client_key"
    key_file.write_text("")
    target = make_target()
    make_fact(target.device.interfaces.get(), "ssh", "hostkey_ed25519", pin(ssh_server.host_key))
    monkeypatch.setattr(aw, "SSH_PORT", ssh_server.port)
    monkeypatch.setattr(aw, "target_address", lambda device: ipaddress.ip_address("127.0.0.1"))
    monkeypatch.setattr(sshkey, "load_private_key", lambda path: ssh_server.client_key)
    result = aw.ssh_puller(key_file)(target, T0, time.monotonic() + 10)
    assert len(result.events[WINDOW]) == 4


@pytest.mark.django_db
def test_ssh_puller_errors(tmp_path: Path) -> None:
    target = make_target()
    puller = aw.ssh_puller(tmp_path / "missing")
    with pytest.raises(aw.PullError, match="client key"):
        puller(target, T0, time.monotonic() + 5)
    target.device.interfaces.get().address_sightings.all().delete()
    with pytest.raises(aw.PullError, match="no address"):
        puller(target, T0, time.monotonic() + 5)


# --- The client key ------------------------------------------------------------


def test_ensure_key(tmp_path: Path) -> None:
    private = tmp_path / "ssh_client_key"
    assert sshkey.read_public_key(private) is None
    assert sshkey.ensure_key(private)
    assert stat.S_IMODE(private.stat().st_mode) == 0o600
    public = sshkey.public_key_path(private)
    assert stat.S_IMODE(public.stat().st_mode) == 0o640
    line = sshkey.read_public_key(private)
    assert line is not None
    assert line.startswith("ssh-ed25519 ")
    assert line.endswith(" netrecon")
    assert line == sshkey.public_line(sshkey.load_private_key(private))
    assert not sshkey.ensure_key(private)
    public.unlink()
    assert not sshkey.ensure_key(private)
    assert sshkey.read_public_key(private) == line
