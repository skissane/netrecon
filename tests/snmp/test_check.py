import argparse

import pytest

from netrecon.snmp import check, cli, message
from netrecon.snmp.client import SnmpError, Transport
from netrecon.snmp.message import Value
from tests.snmp.agent import AUTH, PRIV, AgentTransport, FakeAgent

HOST = "192.0.2.10"


def args(*extra: str, auth: str = AUTH, priv: str = PRIV) -> argparse.Namespace:
    return cli.parse_args(["check", HOST, "--authpass", auth, "--privpass", priv, "--timeout", "0.1", *extra])


def test_check_prints_the_system_group(capsys: pytest.CaptureFixture[str]) -> None:
    agent = FakeAgent()
    transports: list[AgentTransport] = []

    def connect(host: str, port: int) -> Transport:
        assert (host, port) == (HOST, 1161)
        transports.append(AgentTransport(agent))
        return transports[-1]

    assert check.main(args("--port", "1161"), connect) == 0
    out = capsys.readouterr().out
    assert "Engine 80001f888002005e00000100000000, booted 3 times, up 1000 s." in out
    assert "Authenticated as netrecon" in out
    assert "sysName: lab-nas\n" in out
    assert "sysDescr: Linux lab-nas 6.8.0 x86_64\n" in out
    assert "sysObjectID: 1.3.6.1.4.1.8072.3.2.10\n" in out
    assert "sysUpTime: 1d 01:01:00.42\n" in out
    assert transports[0].closed


@pytest.mark.parametrize(
    ("auth", "priv", "error"),
    [
        ("wrong-pass", PRIV, "wrong authentication passphrase"),
        (AUTH, "wrong-pass", "no reply to the authenticated request: wrong privacy passphrase?"),
    ],
)
def test_check_reports_failure(auth: str, priv: str, error: str, capsys: pytest.CaptureFixture[str]) -> None:
    agent = FakeAgent()
    assert check.main(args(auth=auth, priv=priv), lambda _host, _port: AgentTransport(agent)) == 1
    assert f"netrecon-snmp: {error}\n" in capsys.readouterr().err


def test_check_reports_discovery_timeout(capsys: pytest.CaptureFixture[str]) -> None:
    agent = FakeAgent()
    assert check.main(args(), lambda _host, _port: AgentTransport(agent, drop=9)) == 1
    assert "netrecon-snmp: no reply from the agent\n" in capsys.readouterr().err


def test_check_reports_connection_failure(capsys: pytest.CaptureFixture[str]) -> None:
    def connect(_host: str, _port: int) -> Transport:
        raise SnmpError("can't resolve nowhere")

    assert check.main(args(), connect) == 1
    assert "netrecon-snmp: can't resolve nowhere\n" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (Value(message.NO_SUCH_OBJECT, None), "(noSuchObject)"),
        (Value(message.TIMETICKS, 123), "0d 00:00:01.23"),
        (Value(0x04, b"caf\xe9"), "caf\\xe9"),
        (Value(0x06, (1, 3, 6)), "1.3.6"),
        (Value(0x02, -7), "-7"),
    ],
)
def test_format_value(value: Value, text: str) -> None:
    assert check.format_value(value) == text
