import json
import os
import stat
from pathlib import Path

import pytest

from netrecon.cloudflare import cli, dump
from netrecon.cloudflare.credentials import NOT_LOGGED_IN, System
from tests.cloudflare.fake_api import FIXTURES, TOKEN, FakeAPI


def system(env: dict[str, str] | None = None) -> System:
    def run(args: object) -> tuple[int, str]:
        return 1, json.dumps({"authenticated": False})

    return System(
        env={"CLOUDFLARE_API_TOKEN": TOKEN} if env is None else env,
        home=Path("/nonexistent"),
        platform="linux",
        run=run,
        which=lambda name: None,
    )


def test_dump_writes_private_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    output = tmp_path / "local" / "cloudflare" / "dump.yaml"
    assert cli.main(["dump", "-o", str(output)], system(), FakeAPI()) == 0
    assert output.read_text() == (FIXTURES / "dump.yaml").read_text()
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert stat.S_IMODE(output.parent.stat().st_mode) == 0o700
    assert capsys.readouterr().out == f"wrote {output}\n"


def test_dump_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["dump", "-o", "-", "--account", "Example Account"], system(), FakeAPI()) == 0
    assert capsys.readouterr().out == (FIXTURES / "dump.yaml").read_text()


def test_not_logged_in(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["dump", "-o", "-"], system(env={}), FakeAPI()) == 1
    assert capsys.readouterr().err == f"netrecon-cf: {NOT_LOGGED_IN}\n"


def test_api_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["dump", "-o", "-", "--account", "nope"], system(), FakeAPI()) == 1
    assert capsys.readouterr().err == "netrecon-cf: no such account: nope\n"


def test_write_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "file").write_text("")
    assert cli.main(["dump", "-o", str(tmp_path / "file" / "dump.yaml")], system(), FakeAPI()) == 1
    assert capsys.readouterr().err.startswith(f"netrecon-cf: {tmp_path / 'file'}")


def test_default_output_is_under_gitignored_local() -> None:
    assert cli.DEFAULT_OUTPUT == Path(__file__).resolve().parents[2] / "local" / "cloudflare" / "dump.yaml"


def test_write_failure_removes_temp_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(src: object, dst: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="No space left"):
        dump.write_private(tmp_path / "dump.yaml", "x")
    assert list(tmp_path.iterdir()) == []


def test_error_without_filename(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def fail(path: Path, text: str) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(cli, "write_private", fail)
    assert cli.main(["dump"], system(), FakeAPI()) == 1
    assert capsys.readouterr().err == "netrecon-cf: No space left on device\n"


def test_check_passes(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        ["check", "--hostname", "netrecon.example.com", "--email", "owner@example.com"],
        system(),
        FakeAPI(),
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK       Access app: netrecon (app-1) covers netrecon.example.com" in out
    assert "OK       Access policies: allows only owner@example.com" in out
    assert "OK       Tunnel ingress: home (11111111-2222-3333-4444-555555555555) -> http://localhost:8000" in out
    assert "OK       Tunnel Access: not enabled on ingress rule" in out
    assert (
        "OK       DNS: netrecon.example.com CNAME -> 11111111-2222-3333-4444-555555555555.cfargotunnel.com (proxied)"
        in out
    )
    assert "install.py --cf-access-team=https://example.cloudflareaccess.com --cf-access-aud=aaaa" in out
    assert out.endswith("All 5 checks passed\n")


def test_check_fails_with_nonzero_exit(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        [
            "check",
            "--hostname",
            "netrecon.example.com",
            "--email",
            "owner@example.com",
            "--email",
            "other@example.com",
            "--port",
            "9000",
        ],
        system(),
        FakeAPI(),
    )
    assert rc == 1
    out = capsys.readouterr().out
    assert "FAILED   Access policies:" in out
    assert "FAILED   Tunnel ingress:" in out
    assert out.endswith("2 of 5 checks failed\n")


def test_check_not_logged_in(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        ["check", "--hostname", "netrecon.example.com", "--email", "owner@example.com"],
        system(env={}),
        FakeAPI(),
    )
    assert rc == 1
    assert capsys.readouterr().err == f"netrecon-cf: {NOT_LOGGED_IN}\n"


def test_check_api_error(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        ["check", "--account", "nope", "--hostname", "netrecon.example.com", "--email", "owner@example.com"],
        system(),
        FakeAPI(),
    )
    assert rc == 1
    assert capsys.readouterr().err == "netrecon-cf: no such account: nope\n"


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--hostname", "  ", "--email", "owner@example.com"],
        ["check", "--hostname", ".", "--email", "owner@example.com"],
        ["check", "--hostname", "netrecon.example.com", "--email", "  "],
        ["check", "--hostname", "netrecon.example.com", "--email", "owner@example.com", "--port", "0"],
        ["check", "--hostname", "netrecon.example.com", "--email", "owner@example.com", "--port", "70000"],
    ],
)
def test_check_invalid_args(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.parse_args(argv)
    assert exc_info.value.code == 2


def test_expired_token_refreshed(capsys: pytest.CaptureFixture[str]) -> None:
    api = FakeAPI()
    expired = [True]

    def fetch(url: str, token: str) -> tuple[int, bytes]:
        if expired:
            expired.clear()
            return 400, json.dumps({"success": False, "errors": [{"code": 9109, "message": "expired"}]}).encode()
        return api(url, token)

    assert cli.main(["dump", "-o", "-"], system(), fetch) == 0
    assert capsys.readouterr().out == (FIXTURES / "dump.yaml").read_text()
