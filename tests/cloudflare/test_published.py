"""Tests for the apps file (cloudflare/published.py)."""

import json

import pytest

from netrecon.cloudflare import published
from netrecon.cloudflare.published import App, AppError

WIKI = App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki", "wiki-host")
PHOTOS = App("photos.example.com", 8081, ("a@example.com",), "Photos: \U0001f4f7 #1")


def entry(**changes: object) -> bytes:
    return json.dumps({"apps": [published.as_dict(WIKI) | changes]}).encode()


def test_round_trip() -> None:
    text = published.to_yaml([WIKI, PHOTOS])
    assert text.startswith("apps:\n  - name: Wiki\n    hostname: wiki.example.com\n    port: 8082\n")
    assert published.parse_apps(text.encode()) == [WIKI, PHOTOS]
    assert published.parse_apps(published.to_yaml([]).encode()) == []


def test_reads_the_api_response() -> None:
    # Escaped as surrogate pairs, which YAML doesn't combine.
    data = json.dumps({"apps": [published.as_dict(PHOTOS)]}).encode()
    assert b"\\ud83d" in data
    assert published.parse_apps(data) == [PHOTOS]


def test_normalizes() -> None:
    data = b"""
apps:
  - name: Wiki
    hostname: Wiki.Example.com.
    port: 80
    emails: [B@example.com, a@example.com, b@example.com]
"""
    assert published.parse_apps(data) == [App("wiki.example.com", 80, ("a@example.com", "b@example.com"), "Wiki")]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "expected an apps list"),
        (b"apps:", "expected an apps list"),
        (b"apps: []\nextra: 1", "expected an apps list"),
        (b"apps: [", "invalid YAML: line 1"),
        (b"\xff\xfe\x00", "invalid YAML"),
        (b"apps: [2026-99-99]", "invalid YAML"),
        (b"apps: !!python/object/apply:os.system [id]", "invalid YAML: line 1"),
        (b"[" * 200_000, "nested too deeply"),
        (b"apps: " + b"[" * 5000 + b"]" * 5000, "invalid YAML"),
        (b"apps: [wiki]", "app 1: not a mapping"),
        (entry(shell="x", **{"\x1b[2J": 1}), "app 1: unknown keys: '\\x1b[2J', shell"),
        (entry(name=""), "app 1: bad name: "),
        (entry(name="a\x1b[2K"), "app 1: bad name: 'a\\x1b[2K'"),
        (entry(hostname="*.example.com"), "app 1: bad hostname: *.example.com"),
        (entry(hostname=None), "app 1: bad hostname: None"),
        (entry(hostname=f"{'a.' * 130}com"), f"app 1: bad hostname: {'a.' * 130}com"),
        (entry(port="80"), "app 1: bad port: 80"),
        (entry(port=True), "app 1: bad port: True"),
        (entry(port=65536), "app 1: bad port: 65536"),
        (entry(origin="web/admin"), "app 1: bad origin host: web/admin"),
        (entry(origin=1), "app 1: bad origin host: 1"),
        (entry(emails="a@example.com"), "app 1: emails: expected a list"),
        (entry(emails=[]), "app 1: no emails"),
        (entry(emails=["*@example.com"]), "app 1: bad email: *@example.com"),
        (entry(emails=["\u0430@example.com"]), "app 1: bad email: \u0430@example.com"),
        (entry(emails=["a\x1b[2K@example.com"]), "app 1: bad email: 'a\\x1b[2K@example.com'"),
        (entry(emails=[1]), "app 1: bad email: 1"),
    ],
)
def test_rejects(data: bytes, message: str) -> None:
    with pytest.raises(AppError) as exc_info:
        published.parse_apps(data)
    assert str(exc_info.value) == message


def test_own_entry_needs_no_name() -> None:
    data = b"hostname: netrecon.example.com\nport: 8000\nemails: [a@example.com]\n"
    assert published.parse_app(data) == App("netrecon.example.com", 8000, ("a@example.com",))


def test_combine() -> None:
    own = App("netrecon.example.com", 8000, ("a@example.com",))
    assert published.combine(own, [WIKI, PHOTOS]) == [own, WIKI, PHOTOS]
    with pytest.raises(AppError, match=r"^netrecon\.example\.com is netrecon's own hostname$"):
        published.combine(own, [WIKI, own])
    with pytest.raises(AppError, match=r"^duplicate hostname: wiki\.example\.com$"):
        published.combine(own, [WIKI, PHOTOS, WIKI])
