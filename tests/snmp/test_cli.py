import argparse

import pytest

from netrecon.cloudflare.published import AppError
from netrecon.snmp import check, cli, dump, saved, setup

CREDENTIALS = ["--authpass", "auth-pass-1", "--privpass", "priv-pass-2"]


@pytest.mark.parametrize(("command", "module"), [("setup", setup), ("check", check), ("dump", dump)])
def test_dispatches_subcommand(command: str, module: object, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[argparse.Namespace] = []

    def fake_main(args: argparse.Namespace) -> int:
        seen.append(args)
        return 0

    monkeypatch.setattr(module, "main", fake_main)
    assert cli.main([command, "198.51.100.7", *CREDENTIALS]) == 0
    assert seen[0].command == command


def test_requires_a_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        cli.parse_args([])
    assert exit_info.value.code == 2
    assert "required: command" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["setup", "check"])
def test_rejects_a_short_passphrase(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.parse_args([command, "198.51.100.7", "--authpass", "short", "--privpass", "priv-pass-2"])
    assert "--authpass: must be at least 8 characters" in capsys.readouterr().err


def test_check_defaults() -> None:
    args = saved.resolve(cli.parse_args(["check", "198.51.100.7", *CREDENTIALS]))
    assert (args.host, args.port, args.user, args.timeout, args.retries) == ("198.51.100.7", 161, "netrecon", 2.0, 1)


def test_dump_defaults() -> None:
    args = cli.parse_args(["dump", "198.51.100.7", *CREDENTIALS])
    assert (args.root, args.show, args.unknown_only, args.max_repetitions) == ("1.3", "values", False, 25)


def test_reports_credentials_netrecon_cant_give(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(host: str | None, manage: object) -> saved.Saved:
        raise AppError("netrecon: reading the SNMPv3 credentials failed (exit 1)")

    monkeypatch.setattr(saved, "fetch", fail)
    assert cli.main(["check", "198.51.100.7"]) == 1
    assert capsys.readouterr().err == "netrecon-snmp: netrecon: reading the SNMPv3 credentials failed (exit 1)\n"
