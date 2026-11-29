import pytest

from netrecon.inventory.addresses import Scope, address_family, address_scope, is_locally_administered, normalize_mac


@pytest.mark.parametrize(
    "mac",
    ["02:00:5e:00:00:01", "02:00:5E:00:00:01", " 02-00-5e-00-00-01 ", "2:0:5e:0:0:1", "0200.5e00.0001", "02005e000001"],
)
def test_normalize_mac(mac: str) -> None:
    assert normalize_mac(mac) == "02:00:5e:00:00:01"


@pytest.mark.parametrize(
    "mac", ["", "02:00:5e:00:00", "02:00:5e:00:00:01:02", "02:00-5e:00:00:01", "02:00:5e:00:00:0g", "123:0:0:0:0:0"]
)
def test_normalize_mac_rejects(mac: str) -> None:
    with pytest.raises(ValueError, match="Not a MAC address"):
        normalize_mac(mac)


@pytest.mark.parametrize(
    ("mac", "expected"),
    [
        ("02:00:5e:00:00:01", True),
        ("06:00:5e:00:00:01", True),
        ("00:00:5e:00:00:01", False),
        ("01:00:5e:00:00:01", False),
    ],
)
def test_is_locally_administered(mac: str, expected: bool) -> None:
    assert is_locally_administered(mac) is expected


@pytest.mark.parametrize(
    ("address", "family", "scope"),
    [
        ("192.0.2.10", 4, Scope.GLOBAL),
        ("169.254.1.1", 4, Scope.LINK_LOCAL),
        ("2001:db8::10", 6, Scope.GLOBAL),
        ("fe80::200:5eff:fe00:1", 6, Scope.LINK_LOCAL),
        ("fd00:db8::1", 6, Scope.ULA),
    ],
)
def test_address_family_and_scope(address: str, family: int, scope: Scope) -> None:
    assert address_family(address) == family
    assert address_scope(address) is scope


def test_address_rejects() -> None:
    with pytest.raises(ValueError):
        address_scope("not an address")
