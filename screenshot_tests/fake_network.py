"""A made-up home network for the screenshot tests to show.

Documentation addresses (192.0.2.0/24, 2001:db8::/32), MACs from IANA's
documentation block (00:00:5e:00:53:xx) or locally administered ones, and
invented names only (see AGENTS.md). Times are relative to ``now``, so the
pages' "ago" columns read the same on every run.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.conf import settings

from netrecon.collector import health
from netrecon.inventory.models import (
    Activity,
    AdbRequest,
    AdbTarget,
    CastStatus,
    CollectorHeartbeat,
    Device,
    Event,
    Interface,
    Owner,
    ScanRun,
    SourceSchedule,
)
from tests.inventory.factories import (
    make_activity,
    make_fact,
    make_interface,
    make_owner,
    make_sighting,
)

HOST_MAC = "00:00:5e:00:53:01"
TV_MAC = "00:00:5e:00:53:10"
BEDROOM_TV_MAC = "00:00:5e:00:53:11"
HOST_IPS = ("192.0.2.10", "2001:db8:1::10")
# A USB-Ethernet dongle that Alex moves between two laptops (#315).
DONGLE_MAC = "00:00:5e:00:53:70"
LAPTOP_HOSTKEY = "SHA256:Kp7mQ2vX9sLr4TnB8yWc3HfJ6dZa1GeU5oNiR0tMbVk"
WORK_LAPTOP_HOSTKEY = "SHA256:Xe4Rb9LwT2nVq7KsP1mZc6HyD8fJa3GuE5oWiN0tQrY"


@dataclass(frozen=True)
class FakeDevice:
    """One device to create: its name, owner, category and one interface."""

    name: str
    owner: str
    category: str
    mac: str
    vendor: str
    ipv4: str = ""
    ipv6: tuple[str, ...] = ()
    facts: tuple[tuple[str, str, str], ...] = ()
    # How long ago it was last seen; over the online window means offline.
    last_seen_ago: timedelta = timedelta(seconds=20)
    first_seen_ago: timedelta = timedelta(days=40)


@dataclass
class FakeNetwork:
    devices: dict[str, Device] = field(default_factory=dict)
    interfaces: dict[str, Interface] = field(default_factory=dict)


DEVICES: tuple[FakeDevice, ...] = (
    FakeDevice(
        "",
        "",
        "infrastructure",
        HOST_MAC,
        "Example Mini PC Co.",
        HOST_IPS[0],
        (HOST_IPS[1],),
    ),
    FakeDevice(
        "Router",
        "Household",
        "infrastructure",
        "00:00:5e:00:53:02",
        "Example Networks Inc.",
        "192.0.2.1",
        ("fe80::1", "2001:db8:1::1"),
        (("ssdp", "model", "Example AX3000"),),
        first_seen_ago=timedelta(days=60),
    ),
    FakeDevice(
        "Living room TV",
        "Living room",
        "TV",
        TV_MAC,
        "Google, Inc.",
        "192.0.2.21",
        ("2001:db8:1::21",),
        (("mdns", "friendly_name", "Living Room TV"), ("mdns", "model", "Chromecast")),
    ),
    FakeDevice(
        "Bedroom TV",
        "Alex",
        "TV",
        BEDROOM_TV_MAC,
        "Google, Inc.",
        "192.0.2.22",
        (),
        (("mdns", "friendly_name", "Bedroom TV"), ("mdns", "model", "Google TV Streamer")),
    ),
    FakeDevice(
        "Kitchen speaker",
        "Household",
        "speaker",
        "00:00:5e:00:53:12",
        "Google, Inc.",
        "192.0.2.23",
        ("2001:db8:1::23",),
        (("mdns", "friendly_name", "Kitchen speaker"), ("mdns", "model", "Nest Audio")),
        last_seen_ago=timedelta(minutes=40),
    ),
    FakeDevice(
        "Alex's phone",
        "Alex",
        "phone",
        "02:00:5e:00:53:30",
        "",
        "192.0.2.30",
        ("2001:db8:1:0:4c2a:91ff:fe3e:7b10",),
        (("mdns", "hostname", "Alexs-iPhone.local"), ("lockdownd", "model", "iPhone16,1")),
    ),
    FakeDevice(
        "Alex's laptop",
        "Alex",
        "computer",
        "00:00:5e:00:53:31",
        "Example Laptops Ltd",
        "192.0.2.31",
        ("2001:db8:1::31",),
        (
            ("mdns", "hostname", "alex-laptop.local"),
            ("ssh", "banner", "SSH-2.0-OpenSSH_10.2"),
            ("ssh", "hostkey_ed25519", LAPTOP_HOSTKEY),
        ),
    ),
    FakeDevice(
        "Alex laptop Ethernet",
        "Alex",
        "computer",
        "02:00:5e:00:00:fe",
        "Example Laptops Ltd",
        "192.0.2.32",
        (),
        (("wsd", "hostname", "ALEX-LAPTOP"),),
    ),
    FakeDevice(
        "Alex's work laptop",
        "Alex",
        "computer",
        "02:00:5e:00:53:33",
        "",
        "192.0.2.33",
        (),
        (("mdns", "hostname", "alex-work.local"),),
    ),
    FakeDevice(
        "Sam's phone",
        "Sam",
        "phone",
        "02:00:5e:00:53:40",
        "",
        "",
        ("2001:db8:1:0:a8f1:2cff:fe90:1d44",),
        (("passive", "hostname", "Sams-Pixel"),),
    ),
    FakeDevice(
        "Sam's tablet",
        "Sam",
        "tablet",
        "02:00:5e:00:53:41",
        "",
        "192.0.2.41",
        (),
        (("mdns", "hostname", "Sams-iPad.local"),),
        last_seen_ago=timedelta(minutes=3),
    ),
    FakeDevice(
        "Desktop",
        "Sam",
        "computer",
        "00:00:5e:00:53:42",
        "Example Boards Corp.",
        "192.0.2.42",
        ("2001:db8:1::42",),
        (("netbios", "hostname", "DESKTOP-SAM"), ("wsd", "model", "Example Desktop")),
    ),
    FakeDevice(
        "Printer",
        "Household",
        "IoT",
        "00:00:5e:00:53:50",
        "Example Imaging Corp.",
        "192.0.2.50",
        (),
        (("ssdp", "model", "Example LaserJet 400"), ("mdns", "friendly_name", "Example LaserJet")),
    ),
    FakeDevice(
        "Smart plug",
        "Household",
        "IoT",
        "00:00:5e:00:53:51",
        "Example Smart Home Ltd",
        "192.0.2.51",
        (),
        (("tuya", "model", "Smart plug 16A"),),
    ),
    # Seen for the first time a few minutes ago, so nobody has named it yet.
    FakeDevice(
        "",
        "",
        "",
        "02:00:5e:00:53:60",
        "",
        "192.0.2.60",
        ("2001:db8:1:0:1c3b:7aff:fe41:9e02",),
        (("passive", "hostname", "Galaxy-Watch"),),
        first_seen_ago=timedelta(minutes=12),
    ),
    FakeDevice(
        "",
        "",
        "",
        "00:00:5e:00:53:61",
        "Example Electronics Co.",
        "192.0.2.61",
        (),
        (),
        first_seen_ago=timedelta(hours=5),
    ),
)

OWNERS: tuple[tuple[str, str], ...] = (
    ("Alex", Owner.Kind.PERSON),
    ("Sam", Owner.Kind.PERSON),
    ("Living room", Owner.Kind.ROOM),
    ("Household", Owner.Kind.HOUSEHOLD),
)


def create_network(now: datetime) -> FakeNetwork:
    """Owners, devices, interfaces, address sightings and facts."""
    owners = {name: make_owner(name, kind=kind) for name, kind in OWNERS}
    network = FakeNetwork()
    for fake in DEVICES:
        first_seen = now - fake.first_seen_ago
        last_seen = now - fake.last_seen_ago
        device = Device.objects.create(
            friendly_name=fake.name,
            owner=owners.get(fake.owner),
            category=fake.category,
            first_seen=first_seen,
            last_seen=last_seen,
        )
        interface = make_interface(
            fake.mac,
            device=device,
            first_seen=first_seen,
            last_seen=last_seen,
            vendor=fake.vendor,
            is_self=fake.mac == HOST_MAC,
        )
        recent = max(first_seen, last_seen - timedelta(hours=6))
        for address in (fake.ipv4, *fake.ipv6):
            if address:
                make_sighting(interface, address, first_seen=recent, duration=last_seen - recent)
        for source, key, value in fake.facts:
            fact = make_fact(interface, source, key, value, first_seen=first_seen)
            fact.last_seen = last_seen
            fact.save(update_fields=["last_seen"])
        network.devices[fake.mac] = device
        network.interfaces[fake.mac] = interface
    return network


def create_shared_dongle(network: FakeNetwork, now: datetime) -> Interface:
    """The dongle, merged into Alex's laptop although the work laptop uses it too."""
    laptop = network.devices["00:00:5e:00:53:31"]
    start = now - timedelta(days=2)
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


def create_heartbeat(now: datetime) -> None:
    CollectorHeartbeat.objects.create(pk=1, last_alive=now - timedelta(seconds=8), started=now - timedelta(days=2))


def create_events(network: FakeNetwork, now: datetime) -> None:
    """New interfaces (two still to look at), an IPv6-only phone and a failing source."""
    for mac, ago, acknowledged in (
        ("02:00:5e:00:53:60", timedelta(minutes=12), False),
        ("00:00:5e:00:53:61", timedelta(hours=5), False),
        ("00:00:5e:00:53:42", timedelta(days=3), True),
        ("00:00:5e:00:53:51", timedelta(days=9), True),
    ):
        interface = network.interfaces[mac]
        label = "randomised MAC" if interface.locally_administered else interface.vendor
        source = "passive" if interface.locally_administered else "arp-scan"
        Event.objects.create(
            kind=Event.Kind.NEW_INTERFACE,
            interface=interface,
            device=interface.device,
            detail=f"{mac} ({label}) via {source}",
            created=now - ago,
            acknowledged=acknowledged,
        )
    phone = network.interfaces["02:00:5e:00:53:40"]
    Event.objects.create(
        kind=Event.Kind.AUTO_MERGED,
        device=phone.device,
        detail=f"merged Device 99 into Device {phone.device_id}: SSH host key SHA256:synthetic",
        created=now - timedelta(minutes=40),
    )
    Event.objects.create(
        kind=Event.Kind.IPV6_ONLY,
        interface=phone,
        device=phone.device,
        detail=f"{phone.mac}: no IPv4 for 24h (2001:db8:1:0:a8f1:2cff:fe90:1d44)",
        created=now - timedelta(hours=2, minutes=14),
    )
    Event.objects.create(
        kind=Event.Kind.COLLECTOR_ERROR,
        detail="tuya: failed 3 times in a row: timed out after 30s",
        created=now - timedelta(days=1, hours=4),
        acknowledged=True,
    )
    Event.objects.create(
        kind=Event.Kind.PREFIX_MISMATCH,
        detail="2001:db8:2::/64 not in NETRECON_LAN_SUBNET6 (2001:db8:1::/64); run install.py --reconfigure",
        created=now - timedelta(days=6),
        acknowledged=True,
    )


# Per source: how many observations its last run made, how long it took, and
# any error; the first run of every source succeeded.
_RUNS: dict[str, tuple[int, timedelta, str]] = {
    "neigh": (24, timedelta(milliseconds=180), ""),
    "arp-scan": (14, timedelta(seconds=4.2), ""),
    "ipv6_sweep": (19, timedelta(seconds=3.1), ""),
    "mdns": (31, timedelta(seconds=10.4), ""),
    "ssdp": (6, timedelta(seconds=5.2), ""),
    "wsd": (2, timedelta(seconds=4.1), ""),
    "netbios": (3, timedelta(seconds=6.8), ""),
    "rdns": (12, timedelta(seconds=1.3), ""),
    "lockdownd": (2, timedelta(seconds=3.6), ""),
    "mld": (17, timedelta(seconds=10.2), ""),
    "ssh": (3, timedelta(seconds=2.4), ""),
    "tuya": (0, timedelta(seconds=30), "timed out after 30s"),
    "cast": (3, timedelta(seconds=1.9), ""),
    "ai_usage": (3, timedelta(seconds=21.5), ""),
    "adb": (1, timedelta(seconds=0.4), ""),
    "passive": (88, timedelta(minutes=4, seconds=59), ""),
}


def create_adb(network: FakeNetwork, now: datetime) -> None:
    """The living room TV answering over adb, and the bedroom TV switched off."""
    AdbTarget.objects.create(
        device=network.devices[TV_MAC],
        transport=AdbTarget.Transport.TCP,
        serial="EXAMPLE0001",
        last_attempt_at=now - timedelta(seconds=25),
        last_success_at=now - timedelta(seconds=25),
    )
    AdbTarget.objects.create(
        device=network.devices[BEDROOM_TV_MAC],
        transport=AdbTarget.Transport.TLS,
        serial="EXAMPLE0002",
        last_attempt_at=now - timedelta(seconds=25),
        last_success_at=now - timedelta(hours=9),
        last_error="wireless debugging not advertised",
        consecutive_failures=540,
    )
    AdbRequest.objects.create(
        kind=AdbRequest.Kind.FIND,
        status=AdbRequest.Status.OK,
        found=[["192.0.2.22", 37123]],
        created=now - timedelta(seconds=12),
        finished=now - timedelta(seconds=5),
    )


def create_schedules(now: datetime) -> None:
    """A schedule and recent run per source, as the collector would leave them mid-afternoon."""
    for source in health.sources():
        observations, duration, error = _RUNS.get(source.name, (5, timedelta(seconds=2), ""))
        continuous = source.name == "passive"
        if continuous:
            interval = settings.NETRECON_PASSIVE_REPORT_INTERVAL
        else:
            interval = source.interval
        # Each source last ran part of the way through its interval, so their next runs differ.
        offset = interval * ((sum(map(ord, source.name)) % 7 + 1) / 9)
        finished = now - offset
        run = ScanRun.objects.create(
            source=source.name,
            started=finished - duration,
            finished=finished,
            status=ScanRun.Status.FAILED if error else ScanRun.Status.OK,
            error=error,
            observation_count=observations,
        )
        SourceSchedule.objects.create(
            source=source.name,
            interval=interval,
            continuous=continuous,
            running=continuous,
            started_at=now - timedelta(days=2) if continuous else None,
            next_due=None if continuous else finished + interval,
            consecutive_failures=2 if error else 0,
            backoff_seconds=120.0 if error else 0.0,
            last_run=run,
            updated_at=finished,
        )


# A made-up YouTube video ID: 11 characters of letters, digits, "-" and "_".
YOUTUBE_VIDEO_ID = "Exampl3_v1d"


def _cast_activity(
    device: Device,
    now: datetime,
    app: str,
    title: str,
    subtitle: str,
    start_ago: timedelta,
    length: timedelta | None,
    player_state: str = CastStatus.PlayerState.PLAYING,
    content_id: str | None = None,
) -> Activity:
    start = now - start_ago
    return make_activity(
        device,
        subject=app,
        start=start,
        end=start + length if length is not None else None,
        data={
            "app_name": app,
            "player_state": player_state,
            "content_id": content_id,
            "title": title,
            "subtitle": subtitle,
        },
    )


def create_cast(network: FakeNetwork, now: datetime) -> None:
    """The living room TV playing a show, the bedroom TV on its screensaver, and the speaker gone."""
    tv = network.interfaces[TV_MAC]
    bedroom = network.interfaces[BEDROOM_TV_MAC]
    speaker = network.interfaces["00:00:5e:00:53:12"]
    polled = now - timedelta(seconds=14)
    CastStatus.objects.create(
        interface=tv,
        app_id="CC32E753",
        app_name="Example TV+",
        player_state=CastStatus.PlayerState.PLAYING,
        content_id="episode-0412",
        title="The Lighthouse Keepers — S2 E4: Low Tide",
        subtitle="The Lighthouse Keepers",
        polled_at=polled,
        last_reachable_at=polled,
    )
    CastStatus.objects.create(
        interface=bedroom,
        app_id=CastStatus.BACKDROP_APP_ID,
        app_name="Backdrop",
        player_state=CastStatus.PlayerState.UNKNOWN,
        polled_at=polled,
        last_reachable_at=polled,
    )
    CastStatus.objects.create(
        interface=speaker,
        reachable=False,
        player_state=CastStatus.PlayerState.UNKNOWN,
        polled_at=polled,
        last_reachable_at=now - timedelta(minutes=41),
        last_error="no response",
    )
    living, bed, kitchen = tv.device, bedroom.device, speaker.device
    minutes = timedelta(minutes=1)
    _cast_activity(living, now, "Example TV+", "The Lighthouse Keepers — S2 E4: Low Tide", "", 23 * minutes, None)
    _cast_activity(
        living, now, "Example TV+", "The Lighthouse Keepers — S2 E3: Fog Signal", "", 75 * minutes, 49 * minutes
    )
    _cast_activity(
        living,
        now,
        "Example TV+",
        "The Lighthouse Keepers — S2 E3: Fog Signal",
        "",
        81 * minutes,
        6 * minutes,
        CastStatus.PlayerState.PAUSED,
    )
    _cast_activity(
        living,
        now,
        "YouTube",
        "How bridges are built",
        "Example Engineering",
        26 * 60 * minutes,
        18 * minutes,
        content_id=YOUTUBE_VIDEO_ID,
    )
    _cast_activity(
        living, now, "YouTube", "[Unknown title: possibly YouTube Shorts?]", "", 27 * 60 * minutes, 11 * minutes
    )
    _cast_activity(bed, now, "Example Music", "Rain on a Tin Roof", "Quiet Weather", 9 * 60 * minutes, 42 * minutes)
    _cast_activity(bed, now, "Example Stream", "Night Train — Part 1", "", 22 * 60 * minutes, 95 * minutes)
    _cast_activity(kitchen, now, "Example Radio", "Morning News", "Example FM", 5 * 60 * minutes, 64 * minutes)
    _cast_activity(kitchen, now, "Example Music", "Cooking Jazz", "Example Trio", 29 * 60 * minutes, 37 * minutes)
