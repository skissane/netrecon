import argparse

import pytest

from netrecon.snmp import check, cli, dump, setup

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
    args = cli.parse_args(["check", "198.51.100.7", *CREDENTIALS])
    assert (args.host, args.port, args.user, args.timeout, args.retries) == ("198.51.100.7", 161, "netrecon", 2.0, 1)


def test_dump_defaults() -> None:
    args = cli.parse_args(["dump", "198.51.100.7", *CREDENTIALS])
    assert (args.root, args.show, args.unknown_only, args.max_repetitions) == ("1.3", "values", False, 25)
