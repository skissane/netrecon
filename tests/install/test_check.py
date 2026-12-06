"""Tests for install.py --check. Documentation addresses and made-up MACs only (see AGENTS.md)."""

import contextlib
import io
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, override

import pytest

from install import install

MAC = "02:00:5e:00:00:02"
IP6 = "2001:db8:0:1:1f2e:3d4c:5b6a:7988"
VALUES = {
    "NETRECON_LAN_MAC": MAC,
    "NETRECON_LAN_IP6": IP6,
    "NETRECON_LAN_IP_RANGE": "192.0.2.250/32",
    "NETRECON_WEB_PORT": "8000",
}


def container(service: str, state: str = "running", health: str = "", exit_code: int = 0) -> dict[str, Any]:
    return {
        "Service": service,
        "Name": f"netrecon-{service}-1",
        "State": state,
        "Health": health,
        "ExitCode": exit_code,
    }


HEALTHY = [container("migrate", "exited"), container("web", health="healthy"), container("collector")]


def ps(containers: Sequence[dict[str, Any]]) -> str:
    return "".join(json.dumps(c) + "\n" for c in containers)


def ip_addr(mac: str = MAC, addresses: Sequence[str] = ("192.0.2.250", IP6, "fe80::2")) -> str:
    return json.dumps(
        [
            {"ifname": "lo", "address": "00:00:00:00:00:00", "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
            {
                "ifname": "eth0",
                "address": "02:42:ac:11:00:02",
                "addr_info": [{"family": "inet", "local": "172.18.0.2"}],
            },
            {
                "ifname": "eth1",
                "address": mac,
                "addr_info": [{"family": "inet6" if ":" in a else "inet", "local": a} for a in addresses],
            },
        ]
    )


SS = """LISTEN 0      4096       127.0.0.1:8000       0.0.0.0:*
LISTEN 0      4096         0.0.0.0:22         0.0.0.0:*
LISTEN 0      4096       127.0.0.53%lo:53     0.0.0.0:*
"""

APP_OK = json.dumps([{"name": "Database", "status": "ok", "detail": "Fine"}])
APP_PENDING = json.dumps([{"name": "Source arp-scan", "status": "pending", "detail": "Hasn't run yet"}])


class CheckSystem(install.System):
    """A host with an installed stack, whose commands give canned output."""

    def __init__(
        self,
        *,
        values: dict[str, str] | None = VALUES,
        containers: Sequence[Sequence[dict[str, Any]]] = (HEALTHY,),
        addresses: str | None = None,
        ss: str = SS,
        log: str = "INFO netrecon.collector.runner: Source neigh: 3 observations, 0 new interfaces\n",
        app: Sequence[str] = (APP_OK,),
        http: tuple[int, str] = (200, '{"status": "ok"}'),
        active: bool = True,
        failing: Sequence[str] = (),
    ) -> None:
        self.values = values
        self.containers = list(containers)
        self.addresses = ip_addr() if addresses is None else addresses
        self.ss = ss
        self.log = log
        self.app = list(app)
        self.http = http
        self.active = active
        self.failing = failing
        self.clock = 0.0
        self.commands: list[str] = []

    def _next(self, outputs: list[Any]) -> Any:
        """Each round takes the next output, and the last repeats."""
        return outputs.pop(0) if len(outputs) > 1 else outputs[0]

    @override
    def run(self, args: Sequence[str], *, timeout: float = 60, show_output: bool = False) -> str:
        command = " ".join(args).removeprefix("/usr/bin/")
        self.commands.append(command)
        if any(part in command for part in self.failing):
            raise install.InstallError(f"`{command}` failed")
        match command.split():
            case ["docker", "compose", *_, "ps", "--all", "--format", "json"]:
                return ps(self._next(self.containers))
            case ["docker", "compose", *_, "exec", "-T", "collector", "ip", "-j", "addr"]:
                return self.addresses
            case ["docker", "inspect", *_]:
                return "2026-01-01T12:00:00.123456789Z\n"
            case ["docker", "compose", *_, "logs", "--no-color", "--no-log-prefix", "--since", _, "collector"]:
                return self.log
            case ["ss", "-Hltn"]:
                return self.ss
            case ["docker", "compose", *_, "exec", "-T", "web", "python", "manage.py", "healthcheck", "--json"]:
                return str(self._next(self.app))
            case _:
                raise AssertionError(command)

    @override
    def succeeds(self, args: Sequence[str]) -> bool:
        assert list(args) == ["systemctl", "is-active", "--quiet", "netrecon"]
        return self.active

    @override
    def which(self, command: str) -> str | None:
        return f"/usr/bin/{command}"

    @override
    def is_root(self) -> bool:
        return True

    @override
    def read_env_file(self, path: Path) -> dict[str, str] | None:
        return self.values

    @override
    def now(self) -> float:
        return self.clock

    @override
    def sleep(self, seconds: float) -> None:
        self.clock += seconds

    @override
    def http_get(self, url: str) -> tuple[int, str]:
        assert url == "http://127.0.0.1:8000/healthz/"
        return self.http


def run_check(system: CheckSystem, *args: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = install.main(["--check", *args], system, install.Paths())
    return status, stdout.getvalue(), stderr.getvalue()


def test_check_passes() -> None:
    status, stdout, stderr = run_check(CheckSystem())
    assert status == 0, stderr
    assert stdout.splitlines() == [
        "OK       Service: netrecon is active",
        "OK       Containers: migrate exited 0, web is healthy, collector is running",
        "OK       Collector addresses: eth1 has the MAC, IPv6 address and IPv4 range from the env file",
        "OK       Collector log: No errors since it started",
        "OK       Web port: Port 8000 listens only on loopback",
        "OK       Web UI: http://127.0.0.1:8000/healthz/ answers",
        "OK       Database: Fine",
        "All 7 checks passed",
    ]


def test_check_waits_for_pending_checks() -> None:
    starting = [container("migrate", "running"), container("web", health="starting"), container("collector")]
    system = CheckSystem(containers=[starting, HEALTHY], app=[APP_PENDING, APP_PENDING, APP_OK])
    status, stdout, stderr = run_check(system)
    assert status == 0, stderr
    assert stdout.splitlines()[:2] == ["Waiting for: Containers, Source arp-scan", "Waiting for: Source arp-scan"]
    assert system.clock == 2 * install.CHECK_POLL


def test_check_gives_up_waiting() -> None:
    system = CheckSystem(app=[APP_PENDING])
    status, stdout, stderr = run_check(system, "--wait", "40")
    assert status == 1
    assert "PENDING  Source arp-scan: Hasn't run yet" in stdout
    assert stderr == "install.py: error: 1 of 7 checks didn't pass\n"
    assert system.clock == 45


def test_check_stops_waiting_at_a_failure() -> None:
    system = CheckSystem(app=[APP_PENDING], active=False)
    status, stdout, _ = run_check(system)
    assert status == 1
    assert "FAILED   Service: netrecon is not active" in stdout
    assert system.clock == 0


def test_check_with_the_stack_down() -> None:
    down = [container("migrate", "exited", exit_code=1)]
    system = CheckSystem(containers=[down], http=(0, "Connection refused"))
    status, stdout, _ = run_check(system)
    assert status == 1
    assert "FAILED   Containers: migrate is exited with exit status 1; web is missing; collector is missing" in stdout
    assert "FAILED   Web UI: http://127.0.0.1:8000/healthz/ doesn't answer: Connection refused" in stdout
    # Nothing to exec into.
    assert not any("exec" in command for command in system.commands)


def test_check_when_commands_fail() -> None:
    system = CheckSystem(failing=["ps --all", "ss -Hltn"])
    status, stdout, _ = run_check(system)
    assert status == 1
    assert "FAILED   Containers: Couldn't list them:" in stdout
    assert "FAILED   Web port: Couldn't list the listening sockets:" in stdout

    system = CheckSystem(failing=["ip -j addr", "inspect", "healthcheck"])
    status, stdout, _ = run_check(system)
    assert "FAILED   Collector addresses: Couldn't read them:" in stdout
    assert "FAILED   Collector log: Couldn't read it:" in stdout
    assert "FAILED   App checks: Couldn't run them:" in stdout


def test_check_needs_an_install() -> None:
    status, _, stderr = run_check(CheckSystem(values=None))
    assert status == 1
    assert "netrecon isn't installed here" in stderr


@pytest.mark.parametrize("flag", ["--uninstall", "--dry-run"])
def test_check_alone(flag: str) -> None:
    status, _, stderr = run_check(CheckSystem(), flag)
    assert status == 1
    assert "--check doesn't go with --uninstall or --dry-run" in stderr


def test_parse_compose_ps_list() -> None:
    assert install.parse_compose_ps(json.dumps(HEALTHY)).keys() == {"migrate", "web", "collector"}


@pytest.mark.parametrize(
    ("containers", "status", "detail"),
    [
        (HEALTHY, install.OK, "migrate exited 0, web is healthy, collector is running"),
        (
            [
                container("migrate", "exited"),
                container("web", health="unhealthy"),
                container("collector", "restarting"),
            ],
            install.FAILED,
            "web is unhealthy; collector is restarting",
        ),
        (
            [container("migrate", "exited"), container("web"), container("collector")],
            install.FAILED,
            "web is without a health check",
        ),
        (
            [container("migrate", "running"), container("web", "created"), container("collector", "created")],
            install.FAILED,
            "web is created; collector is created",
        ),
    ],
)
def test_check_containers(containers: list[dict[str, Any]], status: str, detail: str) -> None:
    result = install.check_containers({c["Service"]: c for c in containers})
    assert (result.status, result.detail) == (status, detail)


def test_check_collector_addresses() -> None:
    result = install.check_collector_addresses(ip_addr(addresses=["192.0.2.9", "fe80::2"]), VALUES)
    assert result.status == install.FAILED
    assert result.detail == (
        f"The interface with MAC {MAC} is there, but it hasn't the IPv6 address {IP6} "
        "and it has no IPv4 address in 192.0.2.250/32"
    )
    result = install.check_collector_addresses(ip_addr(mac="02:00:5e:00:00:09"), VALUES)
    assert result.detail == f"No interface has the MAC {MAC}"
    # The env file's MAC may be in either case.
    assert (
        install.check_collector_addresses(ip_addr(), {**VALUES, "NETRECON_LAN_MAC": MAC.upper()}).status == install.OK
    )


def test_web_port() -> None:
    assert install.listening_hosts(SS, 8000) == ["127.0.0.1"]
    assert install.listening_hosts("LISTEN 0 4096 [::1]:8000 [::]:*\nLISTEN 0 4096 *:8000 *:*\nshort\n", 8000) == [
        "::1",
        "*",
    ]
    assert install.check_web_port(["127.0.0.1", "::1"], 8000).status == install.OK
    assert install.check_web_port([], 8000).status == install.OK
    result = install.check_web_port(["127.0.0.1", "0.0.0.0", "*"], 8000)
    assert result.detail == "Port 8000 listens on 0.0.0.0, *, not only on loopback"


def test_check_web() -> None:
    assert install.check_web(503, '{"status": "error"}', "url").detail == 'url answered 503: {"status": "error"}'


def test_check_log() -> None:
    log = "INFO x: fine\nERROR netrecon.collector.runner: Source arp-scan failed\nTraceback (most recent call last):\n"
    result = install.check_log(log)
    assert result.status == install.FAILED
    assert (
        result.detail == "2 errors since it started; the first: ERROR netrecon.collector.runner: Source arp-scan failed"
    )


def test_system_http_get() -> None:
    system = install.System()
    status, reason = system.http_get("http://127.0.0.1:9/")
    assert status == 0
    assert reason
