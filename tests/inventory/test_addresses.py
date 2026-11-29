import ipaddress

import pytest

from netrecon.inventory.addresses import (
    Scope,
    address_scope,
    is_locally_administered,
    is_unicast_mac,
    normalize_mac,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("02:00:5e:00:00:01", "02:00:5e:00:00:01"),
        ("02:00:5E:00:00:0A", "02:00:5e:00:00:0a"),
        (" 02-00-5e-00-00-01 ", "02:00:5e:00:00:01"),
    ],
)
def test_normalize_mac(raw: str, expected: str) -> None:
    assert normalize_mac(raw) == expected


@pytest.mark.parametrize("raw", ["", "02:00:5e:00:00", "02:00:5e:00:00:01:02", "02:00:5e:00:00:zz", "0200.5e00.0001"])
def test_normalize_mac_rejects(raw: str) -> None:
    with pytest.raises(ValueError, match="Not a MAC address"):
        normalize_mac(raw)


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("02:00:5e:00:00:01", True),
        ("00:00:5e:00:00:01", True),
        ("01:00:5e:00:00:fb", False),
        ("33:33:00:00:00:01", False),
        ("ff:ff:ff:ff:ff:ff", False),
        ("00:00:00:00:00:00", False),
    ],
)
def test_is_unicast_mac(mac: str, expected: bool) -> None:
    assert is_unicast_mac(mac) is expected


def test_is_locally_administered() -> None:
    assert is_locally_administered("02:00:5e:00:00:01")
    assert is_locally_administered("da:00:5e:00:00:01")
    assert not is_locally_administered("00:00:5e:00:00:01")


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("192.0.2.10", Scope.GLOBAL),
        ("169.254.1.1", Scope.LINK_LOCAL),
        ("2001:db8::1", Scope.GLOBAL),
        ("fe80::1", Scope.LINK_LOCAL),
        ("fd00:db8::1", Scope.ULA),
    ],
)
def test_address_scope(address: str, expected: Scope) -> None:
    assert address_scope(ipaddress.ip_address(address)) is expected
