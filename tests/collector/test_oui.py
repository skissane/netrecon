import logging
from pathlib import Path

import pytest
from pytest_django.fixtures import Settings

from netrecon.collector import oui
from tests.fixtures import FIXTURES, read_fixture


def test_parse_fixture_and_longest_prefix_precedence() -> None:
    db = oui.parse(read_fixture("ieee_oui.txt"))
    assert len(db) == 5
    # 24-bit MA-L match
    assert db.lookup("00:00:5e:00:00:01") == "Example Registry"
    assert db.lookup("00:53:00:aa:bb:cc") == "Example Devices Inc."
    # 28-bit MA-M overrides 24-bit MA-L
    assert db.lookup("00:00:5e:10:00:01") == "Example MA-M Corp"
    # 36-bit MA-S overrides both MA-M and MA-L
    assert db.lookup("00:00:5e:12:34:56") == "Example MA-S Ltd"
    # Unknown universal MAC
    assert db.lookup("00:11:22:33:44:55") == ""


def test_lookup_normalizes_input_and_rejects_invalid_mac() -> None:
    db = oui.parse("005300\tExample Devices Inc.\n")
    assert db.lookup(" 00-53-00-AA-BB-CC ") == "Example Devices Inc."
    with pytest.raises(ValueError, match="Not a MAC address"):
        db.lookup("not-a-mac")


@pytest.mark.parametrize("mac", ["02:00:5e:00:00:01", "06:00:5e:00:00:01", "da:00:5e:00:00:01"])
def test_lookup_ignores_locally_administered_macs(mac: str) -> None:
    # Even if a locally-administered prefix appears in the database, lookup returns "".
    db = oui.parse(read_fixture("ieee_oui.txt"))
    assert db.lookup(mac) == ""


@pytest.mark.parametrize("mac", ["01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"])
def test_lookup_ignores_non_unicast_and_zero_macs(mac: str) -> None:
    db = oui.parse("01005E\tMulticast\nFFFFFF\tBroadcast\n000000\tZero\n")
    assert db.lookup(mac) == ""


def test_parse_skips_malformed_lines_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    text = (
        "# comment\n"
        "\n"
        "missing-tab-line\n"
        "ZZZZZZ\tNon Hex Prefix\n"
        "005300\t   \n"
        "00530011223344\tToo Long Prefix\n"
        "005300\tValid Vendor\n"
    )
    with caplog.at_level(logging.WARNING):
        db = oui.parse(text)
    assert len(db) == 1
    assert db.lookup("00:53:00:00:00:01") == "Valid Vendor"
    assert len(caplog.records) == 4


def test_parse_truncates_overlong_vendor_name() -> None:
    long_name = "V" * (oui.MAX_VENDOR_LENGTH + 50)
    db = oui.parse(f"005300\t{long_name}\n")
    vendor = db.lookup("00:53:00:00:00:01")
    assert len(vendor) == oui.MAX_VENDOR_LENGTH
    assert vendor == "V" * oui.MAX_VENDOR_LENGTH


def test_load_reads_fixture_file() -> None:
    db = oui.load(FIXTURES / "ieee_oui.txt")
    assert db.lookup("00:00:5e:12:34:56") == "Example MA-S Ltd"


def test_load_missing_file_returns_empty_and_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    missing = tmp_path / "does-not-exist.txt"
    with caplog.at_level(logging.WARNING):
        db = oui.load(missing)
    assert len(db) == 0
    assert db.lookup("00:00:5e:00:00:01") == ""
    assert any("Could not read OUI database" in record.message for record in caplog.records)


def test_default_database_none_returns_empty_without_warning(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    settings.NETRECON_OUI_FILE = None
    with caplog.at_level(logging.WARNING):
        db = oui.default_database()
    assert len(db) == 0
    assert not caplog.records


def test_default_database_uses_setting_and_caches_by_path(settings: Settings, tmp_path: Path) -> None:
    oui.load_cached.cache_clear()
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("005300\tFirst Vendor\n", encoding="utf-8")
    second.write_text("005300\tSecond Vendor\n", encoding="utf-8")

    settings.NETRECON_OUI_FILE = first
    db1 = oui.default_database()
    assert db1.lookup("00:53:00:00:00:01") == "First Vendor"
    assert oui.default_database() is db1

    settings.NETRECON_OUI_FILE = second
    db2 = oui.default_database()
    assert db2.lookup("00:53:00:00:00:01") == "Second Vendor"
    assert db2 is not db1
