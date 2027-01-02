import shlex
import subprocess
from collections.abc import Callable
from typing import Any

import pytest

from netrecon.snmp import cli, setup

TARGET = "admin@198.51.100.7"
AUTH = "auth-pass-1"
PRIV = "priv pass 'two'"


class FakeRun:
    def __init__(self, uname: str = "Linux\n", returncode: int = 0) -> None:
        self.uname = uname
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if args[-1] == "uname -s":
            return subprocess.CompletedProcess(args, 0, stdout=self.uname)
        if self.returncode and kwargs.get("check"):
            raise subprocess.CalledProcessError(self.returncode, args)
        return subprocess.CompletedProcess(args, self.returncode)


def run_setup(extra: list[str], run: FakeRun) -> int:
    return setup.main(cli.parse_args(["setup", TARGET, *extra]), run)


def remote_script(run: FakeRun) -> str:
    ssh, flag, target, command = run.calls[-1]
    assert (ssh, flag, target) == ("ssh", "-t", TARGET)
    bash, dash_c, script = shlex.split(command)
    assert (bash, dash_c) == ("bash", "-c")
    return script


@pytest.mark.parametrize(
    ("uname", "marker"),
    [("Linux\n", "systemctl enable --now snmpd"), ("Darwin\n", "launchctl load -w")],
)
def test_configures_detected_os(uname: str, marker: str) -> None:
    run = FakeRun(uname)
    assert run_setup(["--authpass", AUTH, "--privpass", PRIV], run) == 0
    script = remote_script(run)
    assert marker in script
    # The passphrase's single quotes survive both layers of shell quoting.
    echo = next(line for line in script.splitlines() if line.startswith("echo 'createUser"))
    assert shlex.split(echo.split("|")[0])[1] == f'createUser netrecon SHA "{AUTH}" AES "{PRIV}"'


def test_unsupported_os(capsys: pytest.CaptureFixture[str]) -> None:
    run = FakeRun("FreeBSD\n")
    assert run_setup(["--authpass", AUTH, "--privpass", PRIV], run) == 1
    assert "unsupported OS: FreeBSD" in capsys.readouterr().err
    assert len(run.calls) == 1


def test_ssh_failure(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_setup(["--authpass", AUTH, "--privpass", PRIV], FakeRun(returncode=255)) == 1
    assert "exit code 255" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (["--authpass", AUTH, "--privpass", 'has"quote'], "privacy passphrase may not contain"),
        (["--authpass", AUTH, "--privpass", PRIV, "--user", "a b"], "user name may only contain"),
    ],
)
def test_rejects_arguments_snmpd_conf_cant_hold(
    extra: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    run = FakeRun()
    assert run_setup(extra, run) == 2
    assert message in capsys.readouterr().err
    assert run.calls == []


@pytest.mark.parametrize("build", [setup.build_macos_script, setup.build_ubuntu_script])
def test_scripts_name_a_failing_command_and_rerun(build: Callable[[str, str, str], str]) -> None:
    script = build("netrecon", AUTH, PRIV)
    assert script.lstrip().startswith(setup.STRICT)
    assert setup.BACKUP_CONF in script
    # cp -n exits 1 on macOS when the backup exists, which failed every rerun.
    assert "cp -n" not in script


def test_strict_prelude_names_the_failing_command() -> None:
    script = f"{setup.STRICT}\ntrue\nfalse --flag\necho unreachable\n"
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert result.returncode == 1
    assert result.stderr == "[!] Failed: false --flag\n"
    assert "unreachable" not in result.stdout
