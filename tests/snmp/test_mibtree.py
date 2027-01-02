import subprocess
from pathlib import Path
from typing import Any

import pytest

from netrecon.snmp import ber, mibtree, oids

# The shape of `snmptranslate -Tp` output, trimmed to a few MIB objects.
TREE = """\
  Index: orphan
+--iso(1)
   |
   +--org(3)
      |
      +--dod(6)
         |
         +--internet(1)
            |
            +--mgmt(2)
               |
               +--mib-2(1)
                  |
                  +--system(1)
                  |  |
                  |  +-- -R-- String    sysDescr(1)
                  |  |        Textual Convention: DisplayString
                  |  |        Size: 0..255
                  |  +--sysUpTimeInstance(3)
                  |
                  +--interfaces(2)
                  |  |
                  |  +-- -R-- Integer32 ifNumber(1)
                  |  |
                  |  +--ifTable(2)
                  |     |
                  |     +--ifEntry(1)
                  |        |  Index: ifIndex
                  |        |
                  |        +-- -R-- Integer32 ifIndex(1)
                  |        +-- -R-- EnumVal   ifOperStatus(8)
                  |        |        Values: up(1), down(2), if-gsn(145)
                  |
                  +--ifMIB(31)
                     |
                     +--ifXTable(1)
                        |
                        +--ifXEntry(1)
                           |
                           +-- CR-- String    ifName(1)
                           +--something unexpected
"""


def test_parse_tree() -> None:
    nodes = {ber.format_oid(node.oid): node for node in mibtree.parse_tree(TREE)}
    assert nodes["1.3.6.1.2.1.1.1"].kind == "scalar"
    assert (nodes["1.3.6.1.2.1.1.1"].syntax, nodes["1.3.6.1.2.1.1.1"].tc) == ("String", "DisplayString")
    assert nodes["1.3.6.1.2.1.1.3"].kind == "node"
    assert nodes["1.3.6.1.2.1.2.1"].kind == "scalar"
    assert nodes["1.3.6.1.2.1.2.2.1.8"].kind == "column"
    assert nodes["1.3.6.1.2.1.2.2.1.8"].enums == "1=up 2=down 145=if-gsn"
    # An augmenting entry has no Index line, but its objects are still columns.
    assert nodes["1.3.6.1.2.1.31.1.1.1"].kind == "column"
    assert nodes["1.3.6.1.2.1.31.1.1.1"].name == "ifName"


def test_format_table_round_trips() -> None:
    text = mibtree.format_table(mibtree.parse_tree(TREE))
    assert text.startswith(mibtree.HEADER)
    table = oids.parse_table(text.splitlines())
    assert table[(1, 3, 6, 1, 2, 1, 2, 2, 1, 8)].enums == {1: "up", 2: "down", 145: "if-gsn"}


def test_main_writes_the_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commands = []

    def run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=TREE)

    monkeypatch.setattr(subprocess, "run", run)
    output = tmp_path / "oids.tsv"
    assert mibtree.main(["--output", str(output), "--mib-dir", "/a", "--mib-dir", "/b"]) == 0
    assert commands == [["snmptranslate", "-M", "+/a:/b", "-Tp", "-m", "ALL"]]
    assert "\tifOperStatus\tEnumVal\t\t1=up 2=down 145=if-gsn\tcolumn\n" in output.read_text()


def test_main_reports_a_missing_snmptranslate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def run(_command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("snmptranslate")

    monkeypatch.setattr(subprocess, "run", run)
    assert mibtree.main(["--output", str(tmp_path / "oids.tsv")]) == 1
    assert "snmptranslate -Tp -m ALL failed" in capsys.readouterr().err


def test_bundled_table_is_current_format() -> None:
    text = mibtree.DEFAULT_OUTPUT.read_text()
    assert text.startswith(mibtree.HEADER)
    table = oids.bundled()
    assert table.entries[(1, 3, 6, 1, 2, 1, 1, 1)].name == "sysDescr"
    assert table.entries[(1, 3, 6, 1, 2, 1, 25, 4, 2, 1, 5)].name == "hrSWRunParameters"
