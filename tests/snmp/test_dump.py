import argparse

import pytest

from netrecon.snmp import ber, cli, dump, message, saved
from netrecon.snmp.client import SnmpError, Transport
from netrecon.snmp.message import Value, VarBind
from netrecon.snmp.oids import OidInfo, OidTable
from tests.snmp.agent import AUTH, PRIV, SYS_DESCR, SYS_NAME, AgentTransport, FakeAgent

HOST = "192.0.2.10"
IF_ENTRY = (1, 3, 6, 1, 2, 1, 2, 2, 1)
VENDOR_ENTRY = (1, 3, 6, 1, 4, 1, 64999, 1, 1)
TABLE = OidTable(
    {
        (1, 3, 6, 1, 4, 1): OidInfo((1, 3, 6, 1, 4, 1), "enterprises", "node"),
        SYS_DESCR[:-1]: OidInfo(SYS_DESCR[:-1], "sysDescr", "scalar", "String", "DisplayString"),
        SYS_NAME[:-1]: OidInfo(SYS_NAME[:-1], "sysName", "scalar", "String", "DisplayString"),
        (*IF_ENTRY, 8): OidInfo((*IF_ENTRY, 8), "ifOperStatus", "column", "EnumVal", "", {1: "up", 2: "down"}),
    }
)


def agent() -> FakeAgent:
    fake = FakeAgent()
    fake.values = {
        SYS_DESCR: Value(ber.OCTET_STRING, b"Linux lab-nas 6.8.0 x86_64"),
        SYS_NAME: Value(ber.OCTET_STRING, b"lab-nas"),
        (*IF_ENTRY, 8, 1): Value(ber.INTEGER, 1),
        (*IF_ENTRY, 8, 2): Value(ber.INTEGER, 2),
        (*VENDOR_ENTRY, 1, 1): Value(ber.INTEGER, 1),
        (*VENDOR_ENTRY, 1, 2): Value(ber.INTEGER, 2),
        (*VENDOR_ENTRY, 2, 1): Value(message.GAUGE32, 40),
        (*VENDOR_ENTRY, 2, 2): Value(message.GAUGE32, 41),
    }
    return fake


def args(*extra: str) -> argparse.Namespace:
    return saved.resolve(
        cli.parse_args(["dump", HOST, "--authpass", AUTH, "--privpass", PRIV, "--timeout", "0.1", *extra])
    )


def run(capsys: pytest.CaptureFixture[str], *extra: str, fake: FakeAgent | None = None) -> tuple[int, list[str]]:
    target = fake or agent()
    status = dump.main(args(*extra), lambda _host, _port: AgentTransport(target), TABLE)
    return status, capsys.readouterr().out.splitlines()


def test_values(capsys: pytest.CaptureFixture[str]) -> None:
    status, lines = run(capsys, "--max-repetitions", "3")
    assert status == 0
    assert lines == [
        '1.3.6.1.2.1.1.1.0\tsysDescr.0\tSTRING\t"Linux lab-nas 6.8.0 x86_64"',
        '1.3.6.1.2.1.1.5.0\tsysName.0\tSTRING\t"lab-nas"',
        "1.3.6.1.2.1.2.2.1.8.1\tifOperStatus.1\tINTEGER\tup(1)",
        "1.3.6.1.2.1.2.2.1.8.2\tifOperStatus.2\tINTEGER\tdown(2)",
        "1.3.6.1.4.1.64999.1.1.1.1\tenterprises.64999.1.1.1.1\tINTEGER\t1",
        "1.3.6.1.4.1.64999.1.1.1.2\tenterprises.64999.1.1.1.2\tINTEGER\t2",
        "1.3.6.1.4.1.64999.1.1.2.1\tenterprises.64999.1.1.2.1\tGauge32\t40",
        "1.3.6.1.4.1.64999.1.1.2.2\tenterprises.64999.1.1.2.2\tGauge32\t41",
    ]


def test_names_of_a_subtree(capsys: pytest.CaptureFixture[str]) -> None:
    _, lines = run(capsys, "1.3.6.1.2.1", "--show", "names")
    assert lines == [
        "1.3.6.1.2.1.1.1.0\tsysDescr.0\tSTRING",
        "1.3.6.1.2.1.1.5.0\tsysName.0\tSTRING",
        "1.3.6.1.2.1.2.2.1.8.1\tifOperStatus.1\tINTEGER",
        "1.3.6.1.2.1.2.2.1.8.2\tifOperStatus.2\tINTEGER",
    ]


def test_summary(capsys: pytest.CaptureFixture[str]) -> None:
    _, lines = run(capsys, "--show", "summary")
    assert lines == [
        "1.3.6.1.2.1.1.1\tsysDescr\tSTRING\t1",
        "1.3.6.1.2.1.1.5\tsysName\tSTRING\t1",
        "1.3.6.1.2.1.2.2.1.8\tifOperStatus\tINTEGER\t2",
        "1.3.6.1.4.1.64999.1.1.1\tenterprises.64999.1.1.1\tINTEGER\t2",
        "1.3.6.1.4.1.64999.1.1.2\tenterprises.64999.1.1.2\tGauge32\t2",
    ]


def test_summary_of_unknown_only(capsys: pytest.CaptureFixture[str]) -> None:
    _, lines = run(capsys, "--show", "summary", "--unknown-only")
    assert lines == [
        "1.3.6.1.4.1.64999.1.1.1\tenterprises.64999.1.1.1\tINTEGER\t2",
        "1.3.6.1.4.1.64999.1.1.2\tenterprises.64999.1.1.2\tGauge32\t2",
    ]


def test_mixed_types_in_a_column(capsys: pytest.CaptureFixture[str]) -> None:
    fake = agent()
    fake.values[(*IF_ENTRY, 8, 2)] = Value(message.NO_SUCH_INSTANCE, None)
    _, lines = run(capsys, "1.3.6.1.2.1.2", "--show", "summary", fake=fake)
    assert lines == ["1.3.6.1.2.1.2.2.1.8\tifOperStatus\tINTEGER,noSuchInstance\t2"]


def test_shows_what_it_walked_before_an_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = agent()
    original = fake.answer
    calls = []

    def answer(pdu: message.Pdu) -> tuple[VarBind, ...]:
        calls.append(pdu)
        return original(pdu) if len(calls) == 1 else ()

    monkeypatch.setattr(fake, "answer", answer)
    status = dump.main(args("--max-repetitions", "2"), lambda _host, _port: AgentTransport(fake), TABLE)
    captured = capsys.readouterr()
    assert status == 1
    assert len(captured.out.splitlines()) == 2
    assert "GetBulkRequest is empty" in captured.err
    assert "showing the 2 variables walked before the error" in captured.err


def test_reports_a_failure_with_nothing_walked(capsys: pytest.CaptureFixture[str]) -> None:
    def connect(_host: str, _port: int) -> Transport:
        raise SnmpError("can't resolve nowhere")

    assert dump.main(args(), connect, TABLE) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "netrecon-snmp: can't resolve nowhere\n" in captured.err


def test_rejects_a_bad_root(capsys: pytest.CaptureFixture[str]) -> None:
    status, lines = run(capsys, "1.x")
    assert (status, lines) == (1, [])


def test_uses_the_bundled_table(capsys: pytest.CaptureFixture[str]) -> None:
    fake = agent()
    assert dump.main(args("1.3.6.1.2.1.1"), lambda _host, _port: AgentTransport(fake)) == 0
    assert capsys.readouterr().out.splitlines()[0].split("\t")[1] == "sysDescr.0"
