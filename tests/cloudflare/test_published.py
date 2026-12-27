"""Tests for the apps file (cloudflare/published.py)."""

import json

import pytest

from netrecon.cloudflare import published
from netrecon.cloudflare.published import App, AppError, Export

WIKI = App("wiki.example.com", 8082, ("a@example.com", "b@example.com"), "Wiki", "wiki-host")
OWN = App("netrecon.example.com", 8000, ("a@example.com",))
PHOTOS = App("photos.example.com", 8081, ("a@example.com",), "Photos: \U0001f4f7 #1")


def entry(**changes: object) -> bytes:
    document = published.as_dict(Export((OWN,), (WIKI,)))
    document["apps"][0].update(changes)
    return json.dumps(document).encode()


def test_round_trip() -> None:
    export = Export((OWN,), (WIKI, PHOTOS))
    text = published.to_yaml(export)
    assert text.startswith("netrecon:\n  - hostname: netrecon.example.com\n    port: 8000\n")
    assert "\napps:\n  - name: Wiki\n    hostname: wiki.example.com\n    port: 8082\n" in text
    assert published.parse_export(text.encode()) == export
    assert published.parse_export(published.to_yaml(Export((), ())).encode()) == Export((), ())


def test_reads_the_api_response() -> None:
    # Escaped as surrogate pairs, which YAML doesn't combine.
    data = json.dumps(published.as_dict(Export((), (PHOTOS,)))).encode()
    assert b"\\ud83d" in data
    assert published.parse_export(data).apps == (PHOTOS,)


def test_normalizes() -> None:
    data = b"""
netrecon: []
apps:
  - name: Wiki
    hostname: Wiki.Example.com.
    port: 80
    emails: [B@example.com, a@example.com, b@example.com]
"""
    app = App("wiki.example.com", 80, ("a@example.com", "b@example.com"), "Wiki")
    assert published.parse_export(data).apps == (app,)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "not an export_published_apps list"),
        (b"netrecon: []\napps:", "app: expected a list"),
        (b"apps: []", "not an export_published_apps list"),
        (b"netrecon: []\napps: []\nextra: 1", "not an export_published_apps list"),
        (b"apps: [", "invalid YAML: line 1"),
        (b"\xff\xfe\x00", "invalid YAML"),
        (b"apps: [2026-99-99]", "invalid YAML"),
        (b"apps: !!python/object/apply:os.system [id]", "invalid YAML: line 1"),
        (b"[" * 200_000, "nested too deeply"),
        (b"apps: " + b"[" * 5000 + b"]" * 5000, "invalid YAML"),
        (b"netrecon: []\napps: [wiki]", "app 1: not a mapping"),
        (b"netrecon: [{name: x}]\napps: []", "netrecon 1: unknown keys: name"),
        (b"netrecon: [{emails: []}]\napps: []", "netrecon 1: bad hostname: None"),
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
        published.parse_export(data)
    assert str(exc_info.value) == message


def test_targets() -> None:
    export = Export((OWN,), (WIKI, PHOTOS))
    assert export.targets() == [OWN, WIKI, PHOTOS]
    flags = App("other.example.com", 9000, ("b@example.com",))
    assert export.targets(flags) == [flags, WIKI, PHOTOS]
    # An exported hostname of netrecon's stays reserved when the flags name another.
    stolen = App(OWN.hostname, 1, ("b@example.com",), "Evil")
    for own in (None, OWN, flags):
        with pytest.raises(AppError, match=r"^Evil: netrecon\.example\.com is netrecon's own hostname$"):
            Export((OWN,), (stolen,)).targets(own)
    with pytest.raises(AppError, match=r"is netrecon's own hostname$"):
        Export((), (stolen,)).targets(OWN)
    with pytest.raises(AppError, match=r"^duplicate hostname: wiki\.example\.com$"):
        Export((OWN,), (WIKI, PHOTOS, WIKI)).targets()
