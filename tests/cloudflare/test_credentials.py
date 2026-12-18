import base64
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from netrecon.cloudflare import credentials
from netrecon.cloudflare.credentials import NOT_LOGGED_IN, CredentialsError, System

KEY = bytes(range(32))
WHOAMI_OK = json.dumps({"authenticated": True, "authSource": "OAuth token"})
CREDENTIALS = json.dumps({"oauth_token": "oauth-abc", "refresh_token": "r", "scopes": ["x"]})


def keyring_entry(key: bytes = KEY) -> str:
    return json.dumps({"v": 1, "key": base64.b64encode(key).decode(), "created": "2026-01-01T00:00:00Z"})


def encrypt(plaintext: str, key: bytes = KEY, iv: bytes = b"\x01" * 12) -> str:
    sealed = AESGCM(key).encrypt(iv, plaintext.encode(), None)
    return json.dumps(
        {
            "v": 1,
            "alg": "AES-256-GCM",
            "iv": base64.b64encode(iv).decode(),
            "tag": base64.b64encode(sealed[-16:]).decode(),
            "ciphertext": base64.b64encode(sealed[:-16]).decode(),
        }
    )


class Runner:
    def __init__(self, outputs: dict[str, tuple[int, str] | OSError]) -> None:
        self.outputs = outputs
        self.commands: list[list[str]] = []

    def __call__(self, args: Sequence[str]) -> tuple[int, str]:
        self.commands.append(list(args))
        for prefix, output in self.outputs.items():
            if " ".join(args).startswith(prefix):
                if isinstance(output, OSError):
                    raise output
                return output
        raise FileNotFoundError(args[0])


def make_system(
    tmp_path: Path,
    outputs: dict[str, tuple[int, str] | OSError] | None = None,
    *,
    platform: str = "darwin",
    env: dict[str, str] | None = None,
    cf_on_path: bool = True,
) -> System:
    return System(
        env=env or {},
        home=tmp_path,
        platform=platform,
        run=Runner({"cf auth whoami": (0, WHOAMI_OK)} if outputs is None else outputs),
        which=lambda name: f"/usr/local/bin/{name}" if cf_on_path else None,
    )


def write_config(system: System, name: str, text: str) -> None:
    directory = credentials.config_dir(system)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(text)


def test_env_token_wins(tmp_path: Path) -> None:
    system = make_system(tmp_path, env={"CLOUDFLARE_API_TOKEN": " api-token\n"})
    assert credentials.find_token(system) == "api-token"
    assert isinstance(system.run, Runner)
    assert system.run.commands == []


def test_plaintext_credentials(tmp_path: Path) -> None:
    system = make_system(tmp_path)
    write_config(system, "default.json", CREDENTIALS)
    assert credentials.find_token(system) == "oauth-abc"
    assert isinstance(system.run, Runner)
    assert system.run.commands == [["cf", "auth", "whoami", "--json", "--quiet"]]


def test_npx_when_cf_not_on_path(tmp_path: Path) -> None:
    system = make_system(tmp_path, {"npx -y cf@latest auth whoami": (0, WHOAMI_OK)}, cf_on_path=False)
    write_config(system, "default.json", CREDENTIALS)
    assert credentials.find_token(system) == "oauth-abc"


def test_encrypted_credentials_macos(tmp_path: Path) -> None:
    system = make_system(
        tmp_path,
        {"cf auth whoami": (0, WHOAMI_OK), "/usr/bin/security find-generic-password": (0, keyring_entry() + "\n")},
    )
    write_config(system, "default.enc", encrypt(CREDENTIALS))
    write_config(system, "default.json", json.dumps({"oauth_token": "stale"}))
    assert credentials.find_token(system) == "oauth-abc"
    assert isinstance(system.run, Runner)
    assert system.run.commands[1] == [
        "/usr/bin/security",
        "find-generic-password",
        "-s",
        "cloudflare",
        "-a",
        "default",
        "-w",
    ]
    assert credentials.config_dir(system) == tmp_path / "Library/Preferences/cloudflare/config"


def test_encrypted_credentials_linux(tmp_path: Path) -> None:
    xdg = tmp_path / "xdg"
    system = make_system(
        tmp_path,
        {
            "cf auth whoami": (0, WHOAMI_OK),
            "secret-tool lookup service cloudflare account default": (0, keyring_entry()),
        },
        platform="linux",
        env={"XDG_CONFIG_HOME": str(xdg)},
    )
    write_config(system, "default.enc", encrypt(CREDENTIALS))
    assert credentials.config_dir(system) == xdg / "cloudflare/config"
    assert credentials.find_token(system) == "oauth-abc"


def test_linux_default_config_dir(tmp_path: Path) -> None:
    assert credentials.config_dir(make_system(tmp_path, platform="linux")) == tmp_path / ".config/cloudflare/config"


@pytest.mark.parametrize(
    "whoami",
    [
        (1, json.dumps({"authenticated": False, "error": "Not logged in"})),
        (0, "not json"),
        (0, "[]"),
        FileNotFoundError("cf"),
    ],
)
def test_not_logged_in(tmp_path: Path, whoami: tuple[int, str] | OSError) -> None:
    system = make_system(tmp_path, {"cf auth whoami": whoami})
    write_config(system, "default.json", CREDENTIALS)
    with pytest.raises(CredentialsError, match=f"^{NOT_LOGGED_IN}$"):
        credentials.find_token(system)


@pytest.mark.parametrize("text", [None, "not json", "[]", json.dumps({"oauth_token": ""})])
def test_no_stored_token(tmp_path: Path, text: str | None) -> None:
    system = make_system(tmp_path)
    if text is not None:
        write_config(system, "default.json", text)
    with pytest.raises(CredentialsError, match=f"^{NOT_LOGGED_IN}$"):
        credentials.find_token(system)


def test_unreadable_credentials(tmp_path: Path) -> None:
    system = make_system(tmp_path)
    (credentials.config_dir(system) / "default.json").mkdir(parents=True)
    with pytest.raises(CredentialsError, match="default.json: Is a directory$"):
        credentials.find_token(system)


@pytest.mark.parametrize(
    "keyring",
    [
        (44, ""),
        (0, "not json"),
        (0, json.dumps({"v": 2, "key": "AA=="})),
        (0, json.dumps({"v": 1, "key": "!!"})),
        (0, keyring_entry(bytes(16))),
    ],
)
def test_bad_keyring_entry(tmp_path: Path, keyring: tuple[int, str]) -> None:
    system = make_system(tmp_path, {"cf auth whoami": (0, WHOAMI_OK), "/usr/bin/security": keyring})
    write_config(system, "default.enc", encrypt(CREDENTIALS))
    with pytest.raises(CredentialsError, match="^no cf key in the keyring; run: "):
        credentials.find_token(system)


def test_keyring_tool_missing(tmp_path: Path) -> None:
    system = make_system(tmp_path, {"cf auth whoami": (0, WHOAMI_OK)}, platform="linux")
    write_config(system, "default.enc", encrypt(CREDENTIALS))
    with pytest.raises(CredentialsError, match="^secret-tool: "):
        credentials.find_token(system)


def test_decrypt_wrong_key() -> None:
    envelope = encrypt(CREDENTIALS)
    with pytest.raises(CredentialsError, match="^cannot decrypt cf credentials$"):
        credentials.decrypt_envelope(envelope, bytes(32))


def test_decrypt_unsupported_version() -> None:
    envelope = json.dumps(json.loads(encrypt(CREDENTIALS)) | {"v": 2})
    with pytest.raises(CredentialsError, match="^unsupported cf credentials: v=2 alg=AES-256-GCM$"):
        credentials.decrypt_envelope(envelope, KEY)


@pytest.mark.parametrize(
    "text", ["not json", "{}", json.dumps({"v": 1, "alg": "AES-256-GCM", "iv": "!", "tag": "", "ciphertext": ""})]
)
def test_decrypt_invalid_envelope(text: str) -> None:
    with pytest.raises(CredentialsError, match="^invalid cf credentials file$"):
        credentials.decrypt_envelope(text, KEY)


def test_default_system_runs_commands() -> None:
    system = credentials.default_system()
    assert system.env is os.environ
    assert system.run([sys.executable, "-c", "print('hi')"]) == (0, "hi\n")
    with pytest.raises(FileNotFoundError):
        system.run(["/nonexistent/netrecon-test-command"])


def test_run_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(credentials, "WHOAMI_TIMEOUT", 0.01)
    system = credentials.default_system()
    with pytest.raises(OSError, match="timed out$"):
        system.run([sys.executable, "-c", "import time; time.sleep(5)"])
