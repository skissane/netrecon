import json
import stat
import time
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, override

import pytest
from django.contrib.auth.models import User
from django.test import Client

from netrecon.collector.sources import fingerbank
from netrecon.inventory.models import Device, Fact, FingerbankCache, FingerbankState, Interface, ScanRun
from tests.collector.fakes import http_server
from tests.fixtures import read_fixture

T0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
MAC_A = "02:00:5e:00:00:10"
MAC_B = "02:00:5e:00:00:20"
MAC_C = "02:00:5e:00:00:30"
FP_IOS = "1,121,3,6,15,108,114,119,252"
FP_WIN = "1,3,6,15,31,33,43,44,46,47,119,121,249,252"
VC_WIN = "MSFT 5.0"
TEST_KEY = "test-fingerbank-secret-key-9876"


def _fixture(name: str) -> str:
    data = json.loads(read_fixture("fingerbank.json"))
    return json.dumps(data[name])


def _make_interface_with_dhcp(
    mac: str,
    dhcp_fingerprint: str,
    *,
    vendor_class: str = "",
    seen: datetime = T0,
) -> Interface:
    device = Device.objects.create(first_seen=seen, last_seen=seen)
    iface = Interface.objects.create(device=device, mac=mac, first_seen=seen, last_seen=seen)
    Fact.objects.create(
        interface=iface,
        source="dhcp",
        key="dhcp_fingerprint",
        value=dhcp_fingerprint,
        first_seen=seen,
        last_seen=seen,
    )
    if vendor_class:
        Fact.objects.create(
            interface=iface,
            source="dhcp",
            key="vendor_class",
            value=vendor_class,
            first_seen=seen,
            last_seen=seen,
        )
    return iface


def test_parse_response_and_match_facts() -> None:
    match = fingerbank.parse_response(_fixture("iphone"))
    assert match == fingerbank.FingerbankMatch(
        device_name="Apple iPhone",
        parents=("Apple iOS", "Operating System"),
        os_name="Apple iOS",
        version="17",
        score=65,
    )
    assert fingerbank.match_facts(match) == (
        ("device", "Operating System > Apple iOS > Apple iPhone"),
        ("os", "Apple iOS 17"),
        ("score", "65"),
    )

    minimal = fingerbank.parse_response(_fixture("minimal"))
    assert minimal == fingerbank.FingerbankMatch(device_name="Generic IoT Device", score=30)
    assert fingerbank.match_facts(minimal) == (("device", "Generic IoT Device"), ("score", "30"))

    # An empty operating_system name: the version belongs to the device.
    windows = fingerbank.parse_response(_fixture("windows"))
    assert windows is not None
    assert windows.os_name == ""
    assert fingerbank.match_facts(windows) == (
        (
            "device",
            "Operating System > Windows OS > Microsoft Windows Kernel 6.x > Microsoft Windows Kernel 6.0"
            " (Vista/Server 2008)",
        ),
        ("score", "75"),
    )


@pytest.mark.parametrize("bad_body", ["", "not json", "[]", "{}", '{"score": 50}', '{"device": {"name": ""}}'])
def test_parse_response_rejects_malformed_or_empty(bad_body: str) -> None:
    assert fingerbank.parse_response(bad_body) is None


def test_api_key_file_helpers(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    assert fingerbank.read_api_key(key_file) is None

    fingerbank.write_api_key(key_file, f"  {TEST_KEY}  ")
    assert fingerbank.read_api_key(key_file) == TEST_KEY
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o640
    assert fingerbank.mask_api_key(TEST_KEY) == "…9876"
    assert fingerbank.mask_api_key("short") == "set"

    fingerbank.delete_api_key(key_file)
    assert fingerbank.read_api_key(key_file) is None
    # Deleting again is a no-op.
    fingerbank.delete_api_key(key_file)


@pytest.mark.parametrize("bad_key", ["", "   ", "key with spaces", "key\nnewline", "key\x00nul"])
def test_validate_api_key_rejects_invalid(bad_key: str) -> None:
    with pytest.raises(ValueError, match="API key"):
        fingerbank.validate_api_key(bad_key)


@contextmanager
def _fake_api_server(
    handler_fn: Any,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    requests_seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length else b""
            parsed = urllib.parse.urlsplit(self.path)
            query = urllib.parse.parse_qs(parsed.query)
            requests_seen.append(
                {
                    "path": parsed.path,
                    "query": query,
                    "headers": dict(self.headers),
                    "body": json.loads(raw_body.decode("utf-8")) if raw_body else {},
                }
            )
            handler_fn(self)

        @override
        def log_message(self, format: str, *args: object) -> None:
            return

    with http_server(Handler) as url:
        yield f"{url}/api/v2/combinations/interrogate", requests_seen


def test_interrogate_success_and_privacy_payload() -> None:
    body = _fixture("windows").encode("utf-8")

    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    with _fake_api_server(reply) as (url, seen):
        resp = fingerbank.interrogate(FP_WIN, VC_WIN, TEST_KEY, timeout=5.0, api_url=url)

    assert resp.status == fingerbank.ApiStatus.OK
    assert resp.match is not None
    assert resp.match.device_name == "Microsoft Windows Kernel 6.0"
    assert len(seen) == 1
    assert seen[0]["query"] == {"key": [TEST_KEY]}
    # Privacy invariant: only dhcp_fingerprint and dhcp_vendor are ever transmitted.
    assert seen[0]["body"] == {"dhcp_fingerprint": FP_WIN, "dhcp_vendor": VC_WIN}


@pytest.mark.parametrize(
    ("http_status", "expected_status"),
    [
        (404, fingerbank.ApiStatus.ERROR),
        (429, fingerbank.ApiStatus.RATE_LIMITED),
        (401, fingerbank.ApiStatus.AUTH_ERROR),
        (403, fingerbank.ApiStatus.AUTH_ERROR),
        (302, fingerbank.ApiStatus.ERROR),
        (500, fingerbank.ApiStatus.ERROR),
    ],
)
def test_interrogate_http_status_mapping(http_status: int, expected_status: fingerbank.ApiStatus) -> None:
    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(http_status)
        if http_status == 302:
            handler.send_header("Location", "http://127.0.0.1/elsewhere")
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    with _fake_api_server(reply) as (url, _seen):
        resp = fingerbank.interrogate(FP_IOS, "", TEST_KEY, timeout=5.0, api_url=url)

    assert resp.status == expected_status
    assert TEST_KEY not in resp.error


@pytest.mark.parametrize(
    ("body", "expected_status"),
    [
        (b'{"errors": {"details": "No result found"}}', fingerbank.ApiStatus.NOT_FOUND),
        (b"<html>Not Found</html>", fingerbank.ApiStatus.ERROR),
        (b'{"message": "no route"}', fingerbank.ApiStatus.ERROR),
    ],
)
def test_interrogate_caches_only_fingerbanks_own_404(body: bytes, expected_status: fingerbank.ApiStatus) -> None:
    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(404)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    with _fake_api_server(reply) as (url, _seen):
        resp = fingerbank.interrogate(FP_IOS, "", TEST_KEY, timeout=5.0, api_url=url)

    assert resp.status == expected_status


def test_interrogate_invalid_json() -> None:
    def reply(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(b"<html>")

    with _fake_api_server(reply) as (url, _seen):
        resp = fingerbank.interrogate(FP_IOS, "", TEST_KEY, timeout=5.0, api_url=url)
    assert resp == fingerbank.ApiResponse(fingerbank.ApiStatus.ERROR, error="invalid JSON response")


def test_interrogate_enforces_max_bytes_and_timeout() -> None:
    big_body = b"{" + b" " * 1024 + b"}"

    def reply_big(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(big_body)))
        handler.end_headers()
        handler.wfile.write(big_body)

    with _fake_api_server(reply_big) as (url, _seen):
        resp = fingerbank.interrogate(FP_IOS, "", TEST_KEY, timeout=5.0, api_url=url, max_bytes=128)
    assert resp.status == fingerbank.ApiStatus.ERROR
    assert "exceeds" in resp.error

    def reply_slow(handler: BaseHTTPRequestHandler) -> None:
        time.sleep(0.6)
        handler.send_response(200)
        handler.end_headers()

    with _fake_api_server(reply_slow) as (url, _seen):
        resp_timeout = fingerbank.interrogate(FP_IOS, "", TEST_KEY, timeout=0.15, api_url=url)
    assert resp_timeout.status == fingerbank.ApiStatus.ERROR
    assert resp_timeout.error == "timed out"


@pytest.mark.django_db
def test_run_no_api_key_is_noop(tmp_path: Path) -> None:
    _make_interface_with_dhcp(MAC_A, FP_IOS)
    called: list[tuple[str, str]] = []

    def fake_fetch(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        called.append((fp, vc))
        return fingerbank.ApiResponse(fingerbank.ApiStatus.OK)

    assert fingerbank.run(
        tmp_path / "missing_key",
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=T0,
        fetch=fake_fetch,
    )
    assert called == []
    assert ScanRun.objects.count() == 0
    assert Fact.objects.filter(source="fingerbank").count() == 0


@pytest.mark.django_db
def test_run_deduplicates_caches_and_preserves_offline_timestamps(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)

    old_seen = T0 - timedelta(days=5)
    iface_a = _make_interface_with_dhcp(MAC_A, FP_IOS, seen=old_seen)
    iface_b = _make_interface_with_dhcp(MAC_B, FP_IOS, seen=old_seen)
    iface_c = _make_interface_with_dhcp(MAC_C, FP_WIN, vendor_class=VC_WIN, seen=T0)

    iphone_match = fingerbank.parse_response(_fixture("iphone"))
    win_match = fingerbank.parse_response(_fixture("windows"))
    assert iphone_match is not None
    assert win_match is not None

    calls: list[tuple[str, str]] = []

    def fake_fetch(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        assert key == TEST_KEY
        calls.append((fp, vc))
        if fp == FP_IOS:
            return fingerbank.ApiResponse(fingerbank.ApiStatus.OK, match=iphone_match)
        return fingerbank.ApiResponse(fingerbank.ApiStatus.OK, match=win_match)

    # First run: 2 unique combinations queried for 3 interfaces.
    assert fingerbank.run(key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=T0, fetch=fake_fetch)
    assert len(calls) == 2

    # Facts written to all 3 interfaces, and offline device timestamps are NOT bumped to T0.
    iface_a.device.refresh_from_db()
    iface_b.device.refresh_from_db()
    assert iface_a.device.last_seen == old_seen
    assert iface_b.device.last_seen == old_seen
    assert dict(Fact.objects.filter(interface=iface_a, source="fingerbank").values_list("key", "value")) == {
        "device": "Operating System > Apple iOS > Apple iPhone",
        "os": "Apple iOS 17",
        "score": "65",
    }
    assert dict(Fact.objects.filter(interface=iface_c, source="fingerbank").values_list("key", "value")) == {
        "device": "Operating System > Windows OS > Microsoft Windows Kernel 6.x > Microsoft Windows Kernel 6.0"
        " (Vista/Server 2008)",
        "score": "75",
    }

    # Second run within 30 days: 0 API calls (cache hit).
    calls.clear()
    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=T0 + timedelta(days=10),
        fetch=fake_fetch,
    )
    assert calls == []

    # Run after 30-day TTL: re-queries both combinations.
    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=T0 + timedelta(days=31),
        fetch=fake_fetch,
    )
    assert len(calls) == 2


@pytest.mark.django_db
def test_run_caches_not_found_and_handles_rate_limit_and_hourly_cap(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)

    _make_interface_with_dhcp(MAC_A, "1,2,3")
    _make_interface_with_dhcp(MAC_B, "4,5,6")

    calls: list[str] = []

    def fetch_not_found(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        calls.append(fp)
        return fingerbank.ApiResponse(fingerbank.ApiStatus.NOT_FOUND)

    # Hourly cap of 1 stops after the first combination.
    assert fingerbank.run(
        key_file, timeout=30.0, max_per_hour=1, gap=timedelta(minutes=45), now=T0, fetch=fetch_not_found
    )
    assert calls == ["1,2,3"]
    assert FingerbankCache.objects.get(dhcp_fingerprint="1,2,3").status == FingerbankCache.Status.NOT_FOUND

    # Next run in same hour hits hourly cap -> 0 calls.
    calls.clear()
    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=1,
        gap=timedelta(minutes=45),
        now=T0 + timedelta(minutes=20),
        fetch=fetch_not_found,
    )
    assert calls == []

    # Next hour: 429 rate limit pauses further lookups for 1 hour.
    def fetch_429(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        calls.append(fp)
        return fingerbank.ApiResponse(fingerbank.ApiStatus.RATE_LIMITED, error="HTTP 429 rate limited")

    t_next_hour = T0 + timedelta(hours=1, minutes=1)
    assert fingerbank.run(
        key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=t_next_hour, fetch=fetch_429
    )
    assert calls == ["4,5,6"]
    state = FingerbankState.objects.get(pk=1)
    assert state.last_status == FingerbankState.Status.RATE_LIMITED
    assert state.rate_limited_until == t_next_hour + timedelta(hours=1)

    # Within cooldown -> 0 calls.
    calls.clear()
    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=t_next_hour + timedelta(minutes=30),
        fetch=fetch_not_found,
    )
    assert calls == []


@pytest.mark.django_db
def test_run_auth_error_fails_scan_and_never_leaks_key(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)
    _make_interface_with_dhcp(MAC_A, FP_IOS)

    def fetch_auth_error(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        return fingerbank.ApiResponse(fingerbank.ApiStatus.AUTH_ERROR, error=f"bad key {key}")

    ok = fingerbank.run(
        key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=T0, fetch=fetch_auth_error
    )
    assert not ok
    scan = ScanRun.objects.get(source="fingerbank")
    assert scan.status == ScanRun.Status.FAILED
    assert TEST_KEY not in scan.error
    assert "[redacted]" in scan.error
    state = FingerbankState.objects.get(pk=1)
    assert state.last_status == FingerbankState.Status.AUTH_ERROR
    assert TEST_KEY not in state.last_error


@pytest.mark.django_db
def test_run_transient_error_exponential_backoff(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)
    _make_interface_with_dhcp(MAC_A, FP_IOS)

    calls = 0

    def fetch_error(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        nonlocal calls
        calls += 1
        return fingerbank.ApiResponse(fingerbank.ApiStatus.ERROR, error="connection reset")

    assert fingerbank.run(
        key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=T0, fetch=fetch_error
    )
    assert calls == 1
    entry = FingerbankCache.objects.get(dhcp_fingerprint=FP_IOS)
    assert entry.consecutive_errors == 1
    assert entry.next_retry_at == T0 + timedelta(minutes=15)

    # Before backoff expires -> skipped.
    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=T0 + timedelta(minutes=10),
        fetch=fetch_error,
    )
    assert calls == 1

    # After 15m -> retried, backoff doubles to 30m.
    t2 = T0 + timedelta(minutes=16)
    assert fingerbank.run(
        key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=t2, fetch=fetch_error
    )
    assert calls == 2
    entry.refresh_from_db()
    assert entry.consecutive_errors == 2
    assert entry.next_retry_at == t2 + timedelta(minutes=30)


@pytest.mark.django_db
def test_fingerbank_facts_render_on_device_detail_page(client: Client, tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)
    iface = _make_interface_with_dhcp(MAC_A, FP_IOS)
    iphone_match = fingerbank.parse_response(_fixture("iphone"))
    assert iphone_match is not None

    assert fingerbank.run(
        key_file,
        timeout=30.0,
        max_per_hour=500,
        gap=timedelta(minutes=45),
        now=T0,
        fetch=lambda _fp, _vc, _k, *, timeout: fingerbank.ApiResponse(fingerbank.ApiStatus.OK, match=iphone_match),
    )

    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    response = client.get(f"/admin/devices/{iface.device_id}/")
    assert response.status_code == 200
    html = response.content.decode()
    assert "fingerbank" in html
    assert "Operating System &gt; Apple iOS &gt; Apple iPhone" in html
    assert "Apple iOS 17" in html


@pytest.mark.django_db
def test_run_keeps_the_cached_answer_when_a_refresh_fails(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)
    _make_interface_with_dhcp(MAC_A, FP_IOS)
    match = fingerbank.parse_response(_fixture("iphone"))
    responses = [
        fingerbank.ApiResponse(fingerbank.ApiStatus.OK, match=match),
        fingerbank.ApiResponse(fingerbank.ApiStatus.ERROR, error="connection reset"),
    ]

    def fetch(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        return responses.pop(0)

    expired = T0 + timedelta(days=31)
    for now in (T0, expired):
        assert fingerbank.run(key_file, timeout=30.0, max_per_hour=500, gap=timedelta(minutes=45), now=now, fetch=fetch)
    entry = FingerbankCache.objects.get()
    assert (entry.status, entry.os_name) == (FingerbankCache.Status.OK, "Apple iOS")
    assert (entry.consecutive_errors, entry.last_error) == (1, "connection reset")
    assert entry.next_retry_at == expired + timedelta(minutes=15)


@pytest.mark.django_db
def test_run_without_time_or_a_useful_answer(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    fingerbank.write_api_key(key_file, TEST_KEY)
    _make_interface_with_dhcp(MAC_A, FP_IOS)
    calls: list[str] = []

    def fetch(fp: str, vc: str, key: str, *, timeout: float) -> fingerbank.ApiResponse:
        calls.append(fp)
        return fingerbank.ApiResponse(fingerbank.ApiStatus.OK, match=fingerbank.FingerbankMatch(device_name=""))

    for timeout, expected in ((0.0, []), (30.0, [FP_IOS])):
        assert fingerbank.run(
            key_file, timeout=timeout, max_per_hour=500, gap=timedelta(minutes=45), now=T0, fetch=fetch
        )
        assert calls == expected
    assert FingerbankCache.objects.get().status == FingerbankCache.Status.OK
    assert not Fact.objects.filter(source=fingerbank.SOURCE).exists()
