import plistlib
import shlex
import subprocess
from collections.abc import Callable
from typing import Any

import pytest

from netrecon.snmp import cli, saved, setup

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
    return setup.main(saved.resolve(cli.parse_args(["setup", TARGET, *extra])), run)


def remote_script(run: FakeRun) -> str:
    ssh, flag, target, command = run.calls[-1]
    assert (ssh, flag, target) == ("ssh", "-t", TARGET)
    bash, dash_c, script = shlex.split(command)
    assert (bash, dash_c) == ("bash", "-c")
    return script


@pytest.mark.parametrize(
    ("uname", "marker"),
    [("Linux\n", "systemctl enable --now snmpd"), ("Darwin\n", "launchctl bootstrap system")],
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


def heredoc(script: str, target: str) -> str:
    """The text a script pipes into ``sudo tee TARGET`` from a quoted heredoc."""
    start = script.index(f"cat << 'EOF' | sudo tee {target} >/dev/null\n")
    body = script[script.index("\n", start) + 1 :]
    return body[: body.index("\nEOF\n")]


def test_ubuntu_view_leaves_out_the_excluded_subtrees() -> None:
    conf = heredoc(setup.build_ubuntu_script("netrecon", AUTH, PRIV), "/etc/snmp/snmpd.conf")
    lines = conf.splitlines()
    excluded = [line.split()[3] for line in lines if line.startswith("view netrecon excluded ")]
    assert excluded == [f".{oid}" for oid, _ in setup.EXCLUDED_SUBTREES]
    assert "view netrecon included .1" in lines
    assert lines[-1] == "rouser netrecon priv -V netrecon"
    # snmpd.conf reads anything after the OID as a mask, not a comment.
    assert all(len(line.split()) == 4 for line in lines if line.startswith("view "))


def test_macos_daemon_runs_snmpd_without_the_excluded_modules() -> None:
    script = setup.build_macos_script("netrecon", AUTH, PRIV)
    plist = plistlib.loads(heredoc(script, setup.MACOS_PLIST).encode())
    assert plist["Label"] == setup.MACOS_DAEMON
    assert plist["ProgramArguments"] == [
        "snmpd",
        "-f",
        "-I",
        "-hrSWRunTable,swrun,hrSWRunPerfTable,hr_filesys,hr_storage",
    ]
    # Apple's daemon would run snmpd with every module, alongside ours.
    assert f"sudo launchctl disable system/{setup.MACOS_SYSTEM_DAEMON}" in script
    assert script.index(f"bootout system/{setup.MACOS_DAEMON}") < script.index("bootstrap system")


@pytest.mark.parametrize(
    ("passphrase", "problem"),
    [
        ("seven77", "must be at least 8 characters"),
        ("eight888", None),
        ("back\\slash", "may not contain double quotes, backslashes or line breaks"),
    ],
)
def test_passphrase_problem(passphrase: str, problem: str | None) -> None:
    assert setup.passphrase_problem(passphrase) == problem
