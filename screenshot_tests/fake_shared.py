"""A USB-Ethernet dongle that Alex moves between two laptops (#315), for the
screenshot tests. Same rules as ``fake_network``: documentation addresses,
IANA documentation MACs and invented names only."""

from datetime import datetime, timedelta

from netrecon.inventory.models import Device, Interface
from screenshot_tests.fake_network import FakeNetwork
from tests.inventory.factories import make_fact, make_interface, make_sighting

DONGLE_MAC = "00:00:5e:00:53:70"
WORK_LAPTOP_MAC = "02:00:5e:00:53:33"
LAPTOP_HOSTKEY = "SHA256:Kp7mQ2vX9sLr4TnB8yWc3HfJ6dZa1GeU5oNiR0tMbVk"
WORK_LAPTOP_HOSTKEY = "SHA256:Xe4Rb9LwT2nVq7KsP1mZc6HyD8fJa3GuE5oWiN0tQrY"


def create_shared_dongle(network: FakeNetwork, now: datetime) -> Interface:
    """The dongle, merged into Alex's laptop although the work laptop uses it too."""
    laptop = network.devices["00:00:5e:00:53:31"]
    make_fact(network.interfaces["00:00:5e:00:53:31"], "ssh", "hostkey_ed25519", LAPTOP_HOSTKEY, first_seen=now)
    start = now - timedelta(days=2)
    work = Device.objects.create(
        friendly_name="Alex's work laptop", owner=laptop.owner, category="computer", first_seen=start, last_seen=now
    )
    work_wifi = make_interface(WORK_LAPTOP_MAC, device=work, first_seen=start, last_seen=now)
    make_sighting(work_wifi, "192.0.2.33", first_seen=now - timedelta(hours=6), duration=timedelta(hours=6))
    make_fact(work_wifi, "mdns", "hostname", "alex-work.local", first_seen=now)
    network.devices[WORK_LAPTOP_MAC] = work
    network.interfaces[WORK_LAPTOP_MAC] = work_wifi
    dongle = make_interface(
        DONGLE_MAC, device=laptop, first_seen=start, last_seen=now, vendor="Example USB Ethernet (Realtek)"
    )
    uses = (
        (timedelta(days=2), timedelta(hours=9), "alex-work", WORK_LAPTOP_HOSTKEY),
        (timedelta(hours=20), timedelta(hours=3), "alex-laptop", LAPTOP_HOSTKEY),
        (timedelta(hours=6), timedelta(hours=6), "alex-work", WORK_LAPTOP_HOSTKEY),
    )
    for ago, length, hostname, hostkey in uses:
        first = now - ago
        make_sighting(dongle, "192.0.2.70", first_seen=first, duration=length)
        for source, key, value in (("dhcp", "hostname", hostname), ("ssh", "hostkey_ed25519", hostkey)):
            fact = make_fact(dongle, source, key, value, first_seen=first)
            fact.last_seen = first + length
            fact.save(update_fields=["last_seen"])
    network.interfaces[DONGLE_MAC] = dongle
    return dongle
