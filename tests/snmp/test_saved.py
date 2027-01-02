import json
from collections.abc import Sequence

import pytest

from netrecon.cloudflare import host
from netrecon.snmp import cli, saved

SAVED = {"user": "collector", "authpass": "saved-auth-1", "privpass": "saved-priv-2"}


class FakeManage:
    def __init__(self, output: bytes = json.dumps(SAVED).encode()) -> None:
        self.output = output
        self.calls: list[tuple[str | None, tuple[str, ...]]] = []

    def __call__(self, host: str | None, argv: Sequence[str], what: str) -> bytes:
        self.calls.append((host, tuple(argv)))
        return self.output


def resolve(argv: list[str], manage: FakeManage) -> tuple[str, str, str]:
    args = saved.resolve(cli.parse_args(["check", "192.0.2.10", *argv]), manage)
    return args.user, args.authpass, args.privpass


def test_given_passphrases_need_nothing_from_netrecon() -> None:
    manage = FakeManage()
    assert resolve(["--authpass", "given-auth", "--privpass", "given-priv"], manage) == (
        "netrecon",
        "given-auth",
        "given-priv",
    )
    assert manage.calls == []


def test_fetches_whatever_is_left_out_from_this_machine() -> None:
    manage = FakeManage()
    assert resolve([], manage) == ("collector", "saved-auth-1", "saved-priv-2")
    assert manage.calls == [(None, ("snmp_credentials",))]


def test_the_command_line_wins_over_the_saved_credentials() -> None:
    manage = FakeManage()
    assert resolve(["--user", "other", "--authpass", "given-auth"], manage) == ("other", "given-auth", "saved-priv-2")


def test_netrecon_host_fetches_over_ssh_even_with_both_passphrases() -> None:
    manage = FakeManage()
    argv = ["--netrecon", "admin@198.51.100.7", "--authpass", "given-auth", "--privpass", "given-priv"]
    assert resolve(argv, manage) == ("collector", "given-auth", "given-priv")
    assert manage.calls == [("admin@198.51.100.7", ("snmp_credentials",))]


@pytest.mark.parametrize(
    ("output", "message"),
    [
        (b"not json", "didn't print JSON"),
        (b"[]", "didn't print user, authpass, privpass"),
        (json.dumps({"user": "netrecon", "authpass": "saved-auth-1"}).encode(), "didn't print user"),
    ],
)
def test_rejects_output_that_isnt_credentials(output: bytes, message: str) -> None:
    with pytest.raises(saved.SavedCredentialsError, match=message):
        saved.fetch(None, FakeManage(output))


def test_runs_manage_py_with_its_own_option_in_the_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str | None, tuple[str, ...], str]] = []

    def fake_manage(host: str | None, argv: Sequence[str], what: str, ssh_option: str) -> bytes:
        calls.append((host, tuple(argv), ssh_option))
        return json.dumps(SAVED).encode()

    monkeypatch.setattr(host, "manage", fake_manage)
    assert saved.fetch(None) == saved.Saved("collector", "saved-auth-1", "saved-priv-2")
    assert calls == [(None, ("snmp_credentials",), "--netrecon")]
