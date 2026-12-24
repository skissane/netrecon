"""The collector: its jobs, and the scheduler that runs them.

Each discovery source is a scheduler Job (see ``jobs``) that finds the LAN
interface, runs the source's tool, and ingests what it parses into the
inventory, recording a ScanRun. The scheduler updates the heartbeat on every
pass and stops cleanly on SIGTERM or SIGINT (as ``docker compose down`` sends).
"""

import dataclasses
import ipaddress
import logging
import math
import signal
import threading
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from types import FrameType

from django.conf import settings
from django.utils import timezone

from netrecon.collector import events, ingest, lan, sshkey
from netrecon.collector.adb_server import AdbServer
from netrecon.collector.scheduler import MAX_SLEEP, Job, JobSnapshot, Scheduler
from netrecon.collector.sources import (
    activitywatch,
    adb,
    adb_pair,
    ai_usage,
    arp_scan,
    cast,
    fingerbank,
    ipv6_sweep,
    lockdownd,
    mdns,
    mld,
    neigh,
    netbios,
    nmap,
    passive,
    rdns,
    ssdp,
    ssh,
    tuya,
    update_check,
    wsd,
)
from netrecon.collector.tools import ToolError
from netrecon.core import version
from netrecon.inventory.addresses import IPAddress, Scope, address_scope
from netrecon.inventory.models import AdbRequest, CollectorHeartbeat, ScanRequest, ScanRun, SourceSchedule, online_since

logger = logging.getLogger(__name__)

# How long the neighbour table may take to read (``ip`` answers at once).
NEIGH_TIMEOUT = 30.0

# How long arp-scan may take: a few seconds for a /24 at its default rate and
# retries, but longer for a bigger subnet.
ARP_SCAN_TIMEOUT = 120.0

# How long the IPv6 sweep may take (two 2-second pings, then the neighbour table).
IPV6_SWEEP_TIMEOUT = 30.0

# How long active mDNS discovery may take (service-type query, browse window,
# instance resolution, and the neighbour table).
MDNS_TIMEOUT = 60.0

# How long active SSDP/UPnP discovery may take (M-SEARCH window, bounded
# description XML fetches, and the neighbour table).
SSDP_TIMEOUT = 60.0

# How long active WS-Discovery may take (Probe window, bounded WS-Transfer
# Get fetches, and the neighbour table).
WSD_TIMEOUT = 60.0

# How long active NetBIOS NBSTAT discovery may take (UDP query window and the
# neighbour table).
NETBIOS_TIMEOUT = 30.0

# How long reverse DNS (PTR) lookups against the resolver may take.
RDNS_TIMEOUT = 30.0

# How long Apple lockdownd probes may take (concurrent TCP probes and the
# neighbour table).
LOCKDOWND_TIMEOUT = 30.0

# How long an active MLD general query and report capture may take.
MLD_TIMEOUT = 30.0

# How long SSH banner, KEXINIT and host key probes may take.
SSH_TIMEOUT = 60.0

# How long Tuya TCP 6668 probes and the neighbour table lookup may take.
TUYA_TIMEOUT = 30.0

# How long Google Cast TCP 8009 polls and the neighbour table lookup may take.
CAST_TIMEOUT = 30.0

# How long Fingerbank API lookups may take in one run.
FINGERBANK_TIMEOUT = 60.0

# How long pulling every ActivityWatch target over SSH may take.
AW_TIMEOUT = 120.0

# How long polling every AI usage target over SSH may take (a Claude Code poll
# starts mitmdump and three CLI commands; the first one also downloads mitmproxy).
AI_USAGE_TIMEOUT = 300.0

# How long checking every adb connection may take.
ADB_TIMEOUT = 45.0

# How long pairing with or connecting to an Android device may take, most of it
# waiting for someone to accept the prompt on the device.
ADB_PAIR_TIMEOUT = 90.0

# How long checking GitHub and GHCR for a newer version may take.
UPDATE_CHECK_TIMEOUT = 30.0

# Retry delay after a passive sniffer failure before exponential backoff.
PASSIVE_RETRY_INTERVAL = 60.0

# How often the scheduler wakes to check for web-initiated "Run now" requests.
REQUEST_POLL_INTERVAL = 2.0


# The collector's own MAC, once a job has found the LAN interface. It is kept
# on the host's Device, since the collector runs on the host.
_collector_mac: str | None = None

# Last outcome of find_host_gateway(), used to log changes without repeating
# the same message on every SSH/NetBIOS run. The SSH, NetBIOS and nmap jobs
# all call it, so the lock keeps one change from being logged twice.
_last_host_gateway_state: tuple[str, object] | None = None
_host_gateway_lock = threading.Lock()


def sync_host_device(now: datetime | None = None) -> None:
    """Ensure the host's own Device and interfaces exist and stay fresh."""
    extra = (_collector_mac,) if _collector_mac else ()
    ingest.sync_host(settings.NETRECON_HOST_MACS, settings.NETRECON_HOST_IPS, extra_macs=extra, now=now)


def beat() -> None:
    """Record that the collector is alive and keep the host device fresh."""
    now = timezone.now()
    CollectorHeartbeat.objects.update_or_create(pk=1, defaults={"last_alive": now})
    sync_host_device(now)


def report_collector_error(detail: str) -> None:
    """Log ``detail`` and raise a collector_error Event for it, unless the same
    one is already waiting to be acknowledged."""
    events.report_collector_error(detail)


def find_lan_interface() -> lan.Link | None:
    """The LAN interface, or None (with a collector_error Event) if there isn't one."""
    global _collector_mac
    try:
        link = lan.detect_lan_interface(settings.NETRECON_LAN_SUBNETS)
    except (lan.LanInterfaceNotFound, ToolError) as e:
        report_collector_error(f"Could not find the LAN interface: {e}")
        return None
    if link.mac:
        _collector_mac = link.mac
    return link


def _log_host_gateway(state: tuple[str, object], level: int, message: str, *args: object) -> None:
    """Log ``message`` only when the host gateway's state has changed."""
    global _last_host_gateway_state
    with _host_gateway_lock:
        if state == _last_host_gateway_state:
            return
        _last_host_gateway_state = state
    logger.log(level, message, *args)


def find_host_gateway(interface: lan.Link) -> lan.HostGateway | None:
    """The host's IPv4 bridge gateway, or ``None`` if unavailable or disabled.

    Best-effort: failures are logged on state change rather than raising a
    ``collector_error`` or failing the calling job.
    """
    if not settings.NETRECON_HOST_MACS:
        return None
    try:
        gateway = lan.detect_host_gateway(
            interface,
            settings.NETRECON_LAN_SUBNETS,
            settings.NETRECON_LAN_GATEWAY,
        )
    except ToolError as e:
        _log_host_gateway(("error", str(e)), logging.WARNING, "host gateway: %s", e)
        return None
    if gateway is None:
        _log_host_gateway(("none", None), logging.INFO, "no bridge gateway; host probes off")
        return None
    _log_host_gateway(("ok", gateway), logging.INFO, "host probes via %s on %s", gateway.address, gateway.interface)
    return gateway


def scan(
    source: str,
    interface: lan.Link,
    gap: timedelta,
    run: Callable[[str], str],
    parse: Callable[[str, datetime], list[ingest.Observation]],
) -> ScanRun:
    """Run one source on ``interface`` and ingest what it found, recording a
    ScanRun. ``run`` takes the interface's name and returns the tool's output,
    which ``parse`` turns into observations. A failure is recorded, not raised."""
    scan = ScanRun.objects.create(source=source, started=timezone.now())
    try:
        raw = run(interface.name)
        scan.set_raw_output(raw)
        self_macs = set(settings.NETRECON_HOST_MACS)
        subnet4 = settings.NETRECON_LAN_SUBNET
        if not isinstance(subnet4, ipaddress.IPv4Network):
            subnet4 = None
        if interface.mac:
            self_macs.add(interface.mac)
        result = ingest.ingest(parse(raw, scan.started), gap=gap, self_macs=self_macs)
    except Exception as e:
        logger.exception("Source %s failed", source)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(e) or type(e).__name__
    else:
        scan.status = ScanRun.Status.OK
        scan.observation_count = result.observations
        scan.new_interface_count = result.new_interfaces
        if result.interface_ids:
            scan.interfaces.set(result.interface_ids)
        logger.info("Source %s: %d observations, %d new interfaces", source, result.observations, result.new_interfaces)
    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(source)
    return scan


def neigh_job() -> Job:
    """Read the kernel's neighbour table."""
    interval = settings.NETRECON_NEIGH_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        observed_addresses: list[IPAddress] = []

        def parse(text: str, seen: datetime) -> list[ingest.Observation]:
            # STALE entries can outlive a device's departure by days.
            observations = neigh.parse(text, seen, include_stale=False)
            observed_addresses.extend(obs.address for obs in observations if obs.address is not None)
            return observations

        result = scan(neigh.SOURCE, interface, gap, lambda name: neigh.run(name, timeout=timeout), parse)
        if result.status == ScanRun.Status.OK:
            addresses: list[IPAddress] = [addr.ip for addr in interface.addresses] + observed_addresses
            events.check_prefix_mismatch(settings.NETRECON_LAN_SUBNET6, addresses)
            events.check_ipv6_only()
        return result.status == ScanRun.Status.OK

    return Job(name=neigh.SOURCE, interval=interval.total_seconds(), timeout=NEIGH_TIMEOUT, run=run)


def arp_scan_job() -> Job:
    """Send ARP requests to every address in the LAN's IPv4 subnet."""
    interval = settings.NETRECON_ARP_SCAN_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        result = scan(arp_scan.SOURCE, interface, gap, lambda name: arp_scan.run(name, timeout=timeout), arp_scan.parse)
        return result.status == ScanRun.Status.OK

    return Job(name=arp_scan.SOURCE, interval=interval.total_seconds(), timeout=ARP_SCAN_TIMEOUT, run=run)


def sweep_source_address(interface: lan.Link) -> ipaddress.IPv6Address | None:
    """The address the IPv6 sweep pings from the second time: NETRECON_LAN_IP6,
    else the LAN interface's first global IPv6 address, else None."""
    if settings.NETRECON_LAN_IP6 is not None:
        return settings.NETRECON_LAN_IP6
    for address in interface.addresses:
        if isinstance(address.ip, ipaddress.IPv6Address) and address_scope(address.ip) == Scope.GLOBAL:
            return address.ip
    return None


def ipv6_sweep_job() -> Job:
    """Ping all IPv6 nodes, then read the neighbour table for their MACs."""
    interval = settings.NETRECON_IPV6_SWEEP_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        source = sweep_source_address(interface)
        if source is None:
            logger.info("The LAN interface has no global IPv6 address, so the IPv6 sweep pings only once")

        def sweep(name: str) -> str:
            return ipv6_sweep.run(name, source, timeout=timeout)

        result = scan(ipv6_sweep.SOURCE, interface, gap, sweep, ipv6_sweep.parse)
        if result.status == ScanRun.Status.OK:
            events.check_ipv6_only()
        return result.status == ScanRun.Status.OK

    return Job(name=ipv6_sweep.SOURCE, interval=interval.total_seconds(), timeout=IPV6_SWEEP_TIMEOUT, run=run)


def mdns_job() -> Job:
    """Browse mDNS services on the LAN and resolve their hosts and TXT facts."""
    interval = settings.NETRECON_MDNS_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        result = scan(mdns.SOURCE, interface, gap, lambda _name: mdns.run(interface, timeout=timeout), parse)
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        # The collector's neighbour table rarely has IPv4 entries (arp-scan
        # doesn't add any), so fall back to addresses other sources saw recently.
        return mdns.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=mdns.SOURCE, interval=interval.total_seconds(), timeout=MDNS_TIMEOUT, run=run)


def ssdp_job() -> Job:
    """Send SSDP M-SEARCH queries on the LAN and fetch UPnP device descriptions."""
    interval = settings.NETRECON_SSDP_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        result = scan(ssdp.SOURCE, interface, gap, lambda _name: ssdp.run(interface, timeout=timeout), parse)
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        # Fall back to addresses other sources saw recently if a device replied
        # without an XML fetch or expired from the neighbour table.
        return ssdp.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=ssdp.SOURCE, interval=interval.total_seconds(), timeout=SSDP_TIMEOUT, run=run)


def wsd_job() -> Job:
    """Send WS-Discovery Probe queries on the LAN and fetch device metadata."""
    interval = settings.NETRECON_WSD_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        result = scan(wsd.SOURCE, interface, gap, lambda _name: wsd.run(interface, timeout=timeout), parse)
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        # Fall back to addresses other sources saw recently if a device replied
        # without a metadata fetch or expired from the neighbour table.
        return wsd.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=wsd.SOURCE, interval=interval.total_seconds(), timeout=WSD_TIMEOUT, run=run)


def netbios_job() -> Job:
    """Send NetBIOS NBSTAT queries to known IPv4 addresses on the LAN."""
    interval = settings.NETRECON_NETBIOS_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        targets = ingest.recent_ipv4(online_since(timezone.now()))
        host = find_host_gateway(interface)
        result = scan(
            netbios.SOURCE,
            interface,
            gap,
            lambda _name: netbios.run(interface, targets, host=host.address if host else None, timeout=timeout),
            parse,
        )
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        return netbios.parse(
            text,
            seen,
            ingest.recent_macs(online_since(seen)),
            host_mac=ingest.host_primary_mac(settings.NETRECON_HOST_MACS),
        )

    return Job(name=netbios.SOURCE, interval=interval.total_seconds(), timeout=NETBIOS_TIMEOUT, run=run)


def rdns_job() -> Job:
    """Look up PTR records for known IPv4 addresses against the configured DNS
    resolver. IPv6 addresses are left out: home routers rarely hold PTRs for
    them, and they would be forwarded to the ISP's resolver."""
    interval = settings.NETRECON_RDNS_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        targets = ingest.recent_ipv4(online_since(timezone.now()))
        result = scan(
            rdns.SOURCE,
            interface,
            gap,
            lambda _name: rdns.run(interface, settings.NETRECON_RDNS_RESOLVER, targets, timeout=timeout),
            parse,
        )
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        return rdns.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=rdns.SOURCE, interval=interval.total_seconds(), timeout=RDNS_TIMEOUT, run=run)


def lockdownd_job() -> Job:
    """Query Apple lockdownd (TCP 62078) on known IPv4 addresses on the LAN."""
    interval = settings.NETRECON_LOCKDOWND_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        targets = ingest.recent_ipv4(online_since(timezone.now()))
        result = scan(
            lockdownd.SOURCE,
            interface,
            gap,
            lambda _name: lockdownd.run(interface, targets, timeout=timeout),
            parse,
        )
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        return lockdownd.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=lockdownd.SOURCE, interval=interval.total_seconds(), timeout=LOCKDOWND_TIMEOUT, run=run)


def mld_job(stop: threading.Event | None = None) -> Job:
    """Send an MLDv2 General Query to ``ff02::1`` and capture MLD reports."""
    interval = settings.NETRECON_MLD_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        result = scan(
            mld.SOURCE,
            interface,
            gap,
            lambda _name: mld.run(interface, timeout=timeout, stop=stop),
            mld.parse,
        )
        if result.status == ScanRun.Status.OK:
            events.check_ipv6_only()
        return result.status == ScanRun.Status.OK

    return Job(name=mld.SOURCE, interval=interval.total_seconds(), timeout=MLD_TIMEOUT, run=run)


def ssh_job() -> Job:
    """Probe SSH (TCP 22) on recently seen non-self LAN addresses for banners,
    KEXINIT algorithm lists and host key fingerprints."""
    interval = settings.NETRECON_SSH_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        targets = ingest.recent_targets(online_since(timezone.now()))
        host = find_host_gateway(interface)
        result = scan(
            ssh.SOURCE,
            interface,
            gap,
            lambda _name: ssh.run(interface, targets, host=host.address if host else None, timeout=timeout),
            parse,
        )
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        return ssh.parse(
            text,
            seen,
            ingest.recent_macs(online_since(seen)),
            host_mac=ingest.host_primary_mac(settings.NETRECON_HOST_MACS),
        )

    return Job(name=ssh.SOURCE, interval=interval.total_seconds(), timeout=SSH_TIMEOUT, run=run)


def tuya_job() -> Job:
    """Probe Tuya devices (TCP 6668) on recently seen non-self IPv4 addresses."""
    interval = settings.NETRECON_TUYA_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        targets = ingest.recent_ipv4(online_since(timezone.now()), exclude_self=True)
        result = scan(
            tuya.SOURCE,
            interface,
            gap,
            lambda _name: tuya.run(interface, targets, timeout=timeout),
            parse,
        )
        return result.status == ScanRun.Status.OK

    def parse(text: str, seen: datetime) -> list[ingest.Observation]:
        return tuya.parse(text, seen, ingest.recent_macs(online_since(seen)))

    return Job(name=tuya.SOURCE, interval=interval.total_seconds(), timeout=TUYA_TIMEOUT, run=run)


def cast_job() -> Job:
    """Poll discovered Google Cast devices on TCP 8009 for current playback status."""
    interval = settings.NETRECON_CAST_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        self_macs = set(settings.NETRECON_HOST_MACS)
        if interface.mac:
            self_macs.add(interface.mac)
        return cast.run(interface, timeout=timeout, gap=gap, self_macs=self_macs)

    return Job(name=cast.SOURCE, interval=interval.total_seconds(), timeout=CAST_TIMEOUT, run=run)


def fingerbank_job() -> Job:
    """Identify devices from DHCP fingerprints via the Fingerbank API."""
    interval = settings.NETRECON_FINGERBANK_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        return fingerbank.run(
            settings.NETRECON_FINGERBANK_API_KEY_FILE,
            timeout=timeout,
            max_per_hour=settings.NETRECON_FINGERBANK_MAX_PER_HOUR,
            gap=gap,
        )

    return Job(name=fingerbank.SOURCE, interval=interval.total_seconds(), timeout=FINGERBANK_TIMEOUT, run=run)


def activitywatch_job() -> Job:
    """Pull desktop usage from ActivityWatch targets over SSH."""
    interval = settings.NETRECON_AW_INTERVAL

    def run(timeout: float) -> bool:
        puller = activitywatch.ssh_puller(settings.NETRECON_SSH_CLIENT_KEY_FILE)
        return activitywatch.run(timeout=timeout, puller=puller)

    return Job(name=activitywatch.SOURCE, interval=interval.total_seconds(), timeout=AW_TIMEOUT, run=run)


def ai_usage_job() -> Job:
    """Poll Claude Code, Codex and Antigravity usage limits from AI usage targets over SSH."""
    interval = settings.NETRECON_AI_USAGE_INTERVAL

    def host_address() -> ipaddress.IPv4Address:
        interface = find_lan_interface()
        if interface is None:
            raise activitywatch.PullError("this machine: no LAN interface")
        gateway = find_host_gateway(interface)
        if gateway is None:
            raise activitywatch.PullError("this machine: no bridge gateway")
        return gateway.address

    def run(timeout: float) -> bool:
        prober = ai_usage.ssh_prober(settings.NETRECON_SSH_CLIENT_KEY_FILE, host_address)
        return ai_usage.run(timeout=timeout, prober=prober)

    return Job(name=ai_usage.SOURCE, interval=interval.total_seconds(), timeout=AI_USAGE_TIMEOUT, run=run)


def discover_adb(window: float, service_type: str = adb.TLS_SERVICE_TYPE) -> list[adb.TlsService]:
    """The Android devices advertising ``service_type`` on the LAN."""
    interface = find_lan_interface()
    return adb.discover_tls(interface, window, service_type) if interface is not None else []


def adb_job(server: AdbServer) -> Job:
    """Check netrecon's adb connection to each paired Android device."""
    interval = settings.NETRECON_ADB_INTERVAL
    gap = interval * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        return adb.run(server, timeout=timeout, gap=gap, discover=discover_adb)

    return Job(name=adb.SOURCE, interval=interval.total_seconds(), timeout=ADB_TIMEOUT, run=run)


def adb_pair_job(server: AdbServer) -> Job:
    """Poll for requests from the Android page to find, pair with or connect to a device."""
    gap = settings.NETRECON_ADB_INTERVAL * settings.NETRECON_GAP_INTERVALS

    def run(timeout: float) -> bool:
        adb_pair.process_one(server, timeout=timeout, gap=gap, discover=discover_adb)
        # A device that can't be reached shouldn't hold up the next request.
        return True

    return Job(
        name=adb_pair.NAME,
        interval=REQUEST_POLL_INTERVAL,
        timeout=ADB_PAIR_TIMEOUT,
        run=run,
        jitter=0.0,
        on_demand=True,
    )


def update_check_job() -> Job:
    """Check GitHub and GHCR for a newer published image."""
    interval = settings.NETRECON_UPDATE_CHECK_INTERVAL

    def run(timeout: float) -> bool:
        repo = settings.NETRECON_GITHUB_REPO
        ghcr_repo = version.parse_ghcr_repo(settings.NETRECON_IMAGE) or repo
        return update_check.run(
            version.running_sha(),
            repo=repo,
            ghcr_repo=ghcr_repo,
            timeout=timeout,
        )

    return Job(name=update_check.SOURCE, interval=interval.total_seconds(), timeout=UPDATE_CHECK_TIMEOUT, run=run)


def ensure_ssh_client_key() -> None:
    """Create netrecon's SSH client key if it doesn't exist yet."""
    path = settings.NETRECON_SSH_CLIENT_KEY_FILE
    try:
        if sshkey.ensure_key(path):
            logger.info("Created SSH client key %s", path)
    except (OSError, ValueError) as e:
        report_collector_error(f"Could not create SSH client key {path}: {e}")


def passive_job(stop: threading.Event) -> Job:
    """Capture broadcast and multicast LAN traffic continuously until ``stop`` is set."""
    flush_interval = settings.NETRECON_PASSIVE_FLUSH_INTERVAL
    report_interval = settings.NETRECON_PASSIVE_REPORT_INTERVAL
    gap = settings.NETRECON_PASSIVE_GAP

    def run(_timeout: float) -> bool:
        interface = find_lan_interface()
        if interface is None:
            return False
        self_macs = set(settings.NETRECON_HOST_MACS)
        subnet4 = settings.NETRECON_LAN_SUBNET
        if not isinstance(subnet4, ipaddress.IPv4Network):
            subnet4 = None
        if interface.mac:
            self_macs.add(interface.mac)
        return passive.run(
            interface,
            stop,
            flush_interval=flush_interval,
            report_interval=report_interval,
            gap=gap,
            self_macs=self_macs,
            configured_subnet6=settings.NETRECON_LAN_SUBNET6,
            subnet4=subnet4,
        )

    return Job(
        name=passive.SOURCE,
        interval=PASSIVE_RETRY_INTERVAL,
        timeout=math.inf,
        run=run,
        jitter=0.0,
    )


def process_one_nmap_request(timeout: float) -> bool:
    """Process the oldest pending on-demand nmap ``ScanRequest``, if any.

    Returns ``True`` even when an individual target scan fails so the polling
    job does not enter exponential backoff because one device was unreachable.
    """
    req = (
        ScanRequest.objects.select_related("interface")
        .filter(source=nmap.SOURCE, status=ScanRequest.Status.PENDING)
        .exclude(target="")
        .order_by("created", "pk")
        .first()
    )
    if req is None:
        return True

    now = timezone.now()
    req.status = ScanRequest.Status.RUNNING
    req.started = now
    req.handled = now
    req.outcome = ScanRequest.Outcome.TRIGGERED
    req.save(update_fields=["status", "started", "handled", "outcome"])
    try:
        _run_nmap_request(req, now, timeout)
    except Exception as e:
        # Anything that escaped _run_nmap_request's own handling, such as a
        # database error; without this the request would stay running.
        logger.exception("On-demand nmap scan for %s failed", req.target)
        ScanRequest.objects.filter(pk=req.pk, status=ScanRequest.Status.RUNNING).update(
            status=ScanRequest.Status.FAILED, finished=timezone.now(), result_summary=str(e) or type(e).__name__
        )
    return True


def _fail_nmap_request(req: ScanRequest, summary: str) -> None:
    req.status = ScanRequest.Status.FAILED
    req.finished = timezone.now()
    req.result_summary = summary
    req.save(update_fields=["status", "finished", "result_summary"])


@dataclasses.dataclass(frozen=True)
class _NmapTarget:
    """What to scan and from which interface."""

    lan_interface: lan.Link
    scan_interface: str
    address: IPAddress
    # Set when scanning the host through its bridge, whose MAC and address aren't the host's own.
    host_mac: str | None = None


def _resolve_nmap_target(raw_target: str) -> _NmapTarget | str:
    """What ``ScanRequest.target`` asks to scan, or why it can't be."""
    if raw_target != nmap.HOST_TARGET:
        try:
            address = nmap.validate_target(
                raw_target,
                settings.NETRECON_LAN_SUBNETS,
                host_ips=settings.NETRECON_HOST_IPS,
            )
        except ValueError as e:
            return str(e)
        interface = find_lan_interface()
        if interface is None:
            return "no LAN interface"
        return _NmapTarget(interface, interface.name, address)

    host_mac = ingest.host_primary_mac(settings.NETRECON_HOST_MACS)
    if host_mac is None:
        return "NETRECON_HOST_MACS not set"
    interface = find_lan_interface()
    if interface is None:
        return "no LAN interface"
    host = find_host_gateway(interface)
    if host is None:
        return "no bridge gateway to this machine"
    return _NmapTarget(interface, host.interface, host.address, host_mac)


def _run_nmap_request(req: ScanRequest, now: datetime, timeout: float) -> None:
    """Scan ``req``'s target and record the outcome on ``req``."""
    target = _resolve_nmap_target(req.target)
    if isinstance(target, str):
        _fail_nmap_request(req, target)
        return

    scan_run = ScanRun.objects.create(source=nmap.SOURCE, started=now)
    profile = req.profile or nmap.PROFILE_STANDARD
    fallback_mac = req.interface.mac if req.interface is not None else None
    try:
        raw = nmap.run(target.scan_interface, target.address, profile=profile, timeout=timeout)
        scan_run.set_raw_output(raw)
        parsed = nmap.parse(
            raw,
            scan_run.started,
            fallback_mac=fallback_mac,
            known_macs=ingest.recent_macs(online_since(scan_run.started)),
            force_mac=target.host_mac,
            drop_addresses=target.host_mac is not None,
        )
        self_macs = set(settings.NETRECON_HOST_MACS)
        if target.lan_interface.mac:
            self_macs.add(target.lan_interface.mac)
        result = ingest.ingest(
            parsed.observations,
            gap=settings.NETRECON_ONLINE_WINDOW,
            self_macs=self_macs,
        )
    except Exception as e:
        logger.exception("On-demand nmap scan for %s failed", req.target)
        error_text = str(e) or type(e).__name__
        scan_run.status = ScanRun.Status.FAILED
        scan_run.error = error_text
        scan_run.finished = timezone.now()
        scan_run.save()
        req.status = ScanRequest.Status.FAILED
        req.finished = scan_run.finished
        req.scan_run = scan_run
        req.result_summary = error_text
        req.save(update_fields=["status", "finished", "scan_run", "result_summary"])
        return

    scan_run.status = ScanRun.Status.OK
    scan_run.observation_count = result.observations
    scan_run.new_interface_count = result.new_interfaces
    if result.interface_ids:
        scan_run.interfaces.set(result.interface_ids)
    scan_run.finished = timezone.now()
    scan_run.save()
    logger.info(
        "On-demand nmap scan for %s: %d observations, %d new interfaces (%s)",
        req.target,
        result.observations,
        result.new_interfaces,
        parsed.summary,
    )
    req.status = ScanRequest.Status.OK
    req.finished = scan_run.finished
    req.scan_run = scan_run
    req.result_summary = parsed.summary
    req.save(update_fields=["status", "finished", "scan_run", "result_summary"])


def nmap_job() -> Job:
    """Poll for user-requested on-demand nmap scans and run them one at a time."""
    interval = settings.NETRECON_NMAP_POLL_INTERVAL
    timeout = float(settings.NETRECON_NMAP_TIMEOUT)
    return Job(
        name=nmap.SOURCE,
        interval=interval.total_seconds(),
        timeout=timeout,
        run=process_one_nmap_request,
        jitter=0.0,
        on_demand=True,
    )


def jobs(stop: threading.Event | None = None) -> list[Job]:
    """The jobs to run. Each new source adds a job here, with its interval
    from settings. Continuous and on-demand polling jobs are included only when
    ``stop`` is given."""
    if not settings.NETRECON_LAN_SUBNETS:
        logger.warning("Neither NETRECON_LAN_SUBNET nor NETRECON_LAN_SUBNET6 is set, so there's nothing to discover")
        return []
    adb_server = AdbServer(settings.NETRECON_ADB_HOME)
    result = [
        neigh_job(),
        arp_scan_job(),
        ipv6_sweep_job(),
        mdns_job(),
        ssdp_job(),
        wsd_job(),
        netbios_job(),
        rdns_job(),
        lockdownd_job(),
        mld_job(stop),
        ssh_job(),
        tuya_job(),
        cast_job(),
        fingerbank_job(),
        activitywatch_job(),
        ai_usage_job(),
        adb_job(adb_server),
        update_check_job(),
    ]
    if stop is not None:
        if settings.NETRECON_PASSIVE_ENABLED:
            result.append(passive_job(stop))
        result.append(nmap_job())
        result.append(adb_pair_job(adb_server))
    return result


def run_once() -> None:
    """Run every job once, one after the other (``collector --once``)."""
    beat()
    for job in jobs():
        try:
            job.run(job.timeout)
        except Exception:
            logger.exception("Job %s failed", job.name)


def report_timeout(job: Job) -> None:
    report_collector_error(f"Source {job.name} has run for over {job.timeout:g}s")


def mark_unfinished_runs() -> None:
    """Close the ScanRuns and running ScanRequests a previous collector left unfinished."""
    now = timezone.now()
    count = ScanRun.objects.filter(status=ScanRun.Status.RUNNING).update(
        status=ScanRun.Status.FAILED, error="The collector stopped before the run finished", finished=now
    )
    if count:
        logger.warning("Marked %d unfinished scan runs as failed", count)
    req_count = ScanRequest.objects.filter(status=ScanRequest.Status.RUNNING).update(
        status=ScanRequest.Status.FAILED,
        result_summary="The collector stopped before the scan finished",
        finished=now,
    )
    if req_count:
        logger.warning("Marked %d unfinished scan requests as failed", req_count)
    # Pending ones too: their pairing codes are no longer on screen.
    AdbRequest.objects.filter(status__in=AdbRequest.ACTIVE).update(
        status=AdbRequest.Status.FAILED, message="collector restarted", code="", finished=now
    )


def record_start() -> None:
    """Record that the collector has just started (see health.py)."""
    now = timezone.now()
    CollectorHeartbeat.objects.update_or_create(pk=1, defaults={"last_alive": now, "started": now})
    sync_host_device(now)


def sync_schedule(snapshots: Sequence[JobSnapshot]) -> None:
    """Persist changed scheduler snapshots to SourceSchedule."""
    if not snapshots:
        return
    now = timezone.now()
    for snap in snapshots:
        last_run = ScanRun.objects.filter(source=snap.name).order_by("-started", "-pk").first()
        SourceSchedule.objects.update_or_create(
            source=snap.name,
            defaults={
                "interval": snap.interval,
                "continuous": snap.continuous,
                "running": snap.running,
                "started_at": snap.started_at,
                "next_due": snap.next_due,
                "consecutive_failures": snap.failures,
                "backoff_seconds": snap.backoff_seconds,
                "last_run": last_run,
                "updated_at": now,
            },
        )


def poll_scan_requests(scheduler: Scheduler) -> int:
    """Process pending whole-source ScanRequests (``target == ""``).

    A request for a job that is running stays pending until the job finishes,
    unless that run started after the request was made. Returns the number of
    requests handled. Makes no database writes when no requests are pending.
    """
    pending = list(ScanRequest.objects.filter(handled__isnull=True, target="").order_by("created", "pk"))
    if not pending:
        return 0
    now = timezone.now()
    handled_sources: set[str] = set()
    handled: list[ScanRequest] = []
    for req in pending:
        since = scheduler.running_since(req.source)
        if since is not None:
            if since < req.created:
                continue
            # The run that is going started after the request, so it serves it.
            outcome = ScanRequest.Outcome.TRIGGERED
        elif req.source in handled_sources:
            outcome = ScanRequest.Outcome.IGNORED
        elif scheduler.trigger_now(req.source):
            outcome = ScanRequest.Outcome.TRIGGERED
        else:
            outcome = ScanRequest.Outcome.IGNORED
        handled_sources.add(req.source)
        req.handled = now
        req.outcome = outcome
        req.status = ScanRequest.Status.OK if outcome == ScanRequest.Outcome.TRIGGERED else ScanRequest.Status.IGNORED
        handled.append(req)
    ScanRequest.objects.bulk_update(handled, ["handled", "outcome", "status"])
    return len(handled)


def drop_stale_scan_requests() -> None:
    """Ignore whole-source requests left from before the collector started."""
    ScanRequest.objects.filter(handled__isnull=True, target="").update(
        handled=timezone.now(), outcome=ScanRequest.Outcome.IGNORED, status=ScanRequest.Status.IGNORED
    )


def run(stop: threading.Event, scheduler: Scheduler | None = None) -> None:
    """Run the jobs on their schedule until ``stop`` is set."""
    record_start()
    ensure_ssh_client_key()
    mark_unfinished_runs()
    drop_stale_scan_requests()
    if scheduler is None:
        scheduled_jobs = jobs(stop)
        SourceSchedule.objects.exclude(source__in=[job.name for job in scheduled_jobs if not job.on_demand]).delete()
        last_beat = time.monotonic()

        def on_tick() -> None:
            nonlocal last_beat
            assert scheduler is not None
            poll_scan_requests(scheduler)
            now_mono = time.monotonic()
            if now_mono - last_beat >= MAX_SLEEP:
                beat()
                last_beat = now_mono

        scheduler = Scheduler(
            scheduled_jobs,
            on_tick=on_tick,
            on_timeout=report_timeout,
            on_state_change=sync_schedule,
            request_poll_interval=REQUEST_POLL_INTERVAL,
        )
    scheduler.run(stop)
    logger.info("Collector stopped")


def stop_on_signals(stop: threading.Event) -> None:
    """Set ``stop`` on SIGTERM or SIGINT."""

    def handler(signum: int, frame: FrameType | None) -> None:
        logger.info("Received %s, stopping", signal.Signals(signum).name)
        stop.set()

    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
