"""Finds a Cloudflare API token: ``CLOUDFLARE_API_TOKEN``, else ``cf``'s stored OAuth token.

``cf`` has no ``cf auth token`` command yet (cloudflare/cf discussion 715), so this
reads its credentials file, an undocumented internal of ``@cloudflare/workers-auth``:
``<config>/cloudflare/config/default.json``, or ``default.enc`` when the key is in
the OS keyring. Only ``cf`` refreshes the token, so ``cf auth whoami`` runs first.
"""

import base64
import binascii
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENV_VAR = "CLOUDFLARE_API_TOKEN"
LOGIN_COMMAND = "npx -y cf@latest auth login"
NOT_LOGGED_IN = f"not logged in; run: {LOGIN_COMMAND}"
KEYRING_SERVICE = "cloudflare"
PROFILE = "default"
WHOAMI_TIMEOUT = 120
# The consent page's toggle granting each OAuth scope, off by default.
SCOPE_TOGGLES = {"account_api_tokens:create": "enable account API tokens"}

type Run = Callable[[Sequence[str]], tuple[int, str]]
"""Runs a command, returning its exit status and stdout; raises OSError if it can't start."""


class CredentialsError(Exception):
    pass


@dataclass(frozen=True)
class System:
    """What token lookup reads from the workstation; tests substitute their own."""

    env: Mapping[str, str]
    home: Path
    platform: str
    run: Run
    which: Callable[[str], str | None]


def _run(args: Sequence[str]) -> tuple[int, str]:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=WHOAMI_TIMEOUT, check=False)
    except subprocess.TimeoutExpired as e:
        raise OSError(f"{args[0]}: timed out") from e
    return result.returncode, result.stdout


def default_system() -> System:
    return System(env=os.environ, home=Path.home(), platform=sys.platform, run=_run, which=shutil.which)


def find_token(system: System, *, scopes: Sequence[str] = ()) -> str:
    """The token; ``cf``'s OAuth login must have been granted ``scopes``, but an API token isn't checked."""
    token = system.env.get(ENV_VAR, "").strip()
    if token:
        return token
    granted = _cf_whoami(system)
    for scope in scopes:
        if scope not in granted:
            raise CredentialsError(
                f"cf login lacks {scope}; run: {LOGIN_COMMAND} --force ({SCOPE_TOGGLES.get(scope, 'enable it')})"
            )
    return _stored_oauth_token(system)


def cf_command(system: System) -> list[str]:
    """``cf`` if it's on ``PATH``, else ``npx -y cf@latest``."""
    return ["cf"] if system.which("cf") else ["npx", "-y", "cf@latest"]


def _cf_whoami(system: System) -> list[str]:
    """Runs ``cf auth whoami``, which refreshes an expired OAuth token, and checks it's logged in.

    Returns the OAuth scopes the login was granted.
    """
    try:
        _status, stdout = system.run([*cf_command(system), "auth", "whoami", "--json", "--quiet"])
    except OSError as e:
        raise CredentialsError(NOT_LOGGED_IN) from e
    try:
        whoami = json.loads(stdout)
    except ValueError as e:
        raise CredentialsError(NOT_LOGGED_IN) from e
    if not isinstance(whoami, dict) or whoami.get("authenticated") is not True:
        raise CredentialsError(NOT_LOGGED_IN)
    scopes = whoami.get("scopes")
    return [scope for scope in scopes if isinstance(scope, str)] if isinstance(scopes, list) else []


def config_dir(system: System) -> Path:
    """``cf``'s credentials directory."""
    if system.platform == "darwin":
        base = system.home / "Library" / "Preferences"
    else:
        xdg = system.env.get("XDG_CONFIG_HOME", "")
        base = Path(xdg) if xdg else system.home / ".config"
    return base / "cloudflare" / "config"


def _stored_oauth_token(system: System) -> str:
    directory = config_dir(system)
    encrypted = directory / f"{PROFILE}.enc"
    plaintext = directory / f"{PROFILE}.json"
    if encrypted.exists():
        credentials = decrypt_envelope(_read(encrypted), _keyring_key(system))
    elif plaintext.exists():
        credentials = _read(plaintext)
    else:
        raise CredentialsError(NOT_LOGGED_IN)
    token = parse_credentials(credentials)
    if token is None:
        raise CredentialsError(NOT_LOGGED_IN)
    return token


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as e:
        raise CredentialsError(f"{path}: {e.strerror}") from e


def parse_credentials(text: str) -> str | None:
    """The ``oauth_token`` from ``cf``'s credentials JSON, if any."""
    try:
        credentials = json.loads(text)
    except ValueError:
        return None
    token = credentials.get("oauth_token") if isinstance(credentials, dict) else None
    return token if isinstance(token, str) and token else None


def _keyring_command(system: System) -> list[str]:
    if system.platform == "darwin":
        # Calling security, as cf does, avoids the Keychain prompts the keyring module gives.
        return ["/usr/bin/security", "find-generic-password", "-s", KEYRING_SERVICE, "-a", PROFILE, "-w"]
    return ["secret-tool", "lookup", "service", KEYRING_SERVICE, "account", PROFILE]


def _keyring_key(system: System) -> bytes:
    command = _keyring_command(system)
    try:
        status, stdout = system.run(command)
    except OSError as e:
        raise CredentialsError(f"{command[0]}: {e}") from e
    key = parse_keyring_entry(stdout) if status == 0 else None
    if key is None:
        raise CredentialsError(f"no cf key in the keyring; run: {LOGIN_COMMAND}")
    return key


def parse_keyring_entry(text: str) -> bytes | None:
    """The 32-byte key from a keyring entry ``{"v":1,"key":"<base64>"}``."""
    try:
        entry = json.loads(text.strip())
    except ValueError:
        return None
    if not isinstance(entry, dict) or entry.get("v") != 1 or not isinstance(entry.get("key"), str):
        return None
    try:
        key = base64.b64decode(entry["key"], validate=True)
    except binascii.Error:
        return None
    return key if len(key) == 32 else None


def decrypt_envelope(text: str, key: bytes) -> str:
    """Decrypts ``cf``'s ``{v, alg, iv, tag, ciphertext}`` envelope (AES-256-GCM, base64, no AAD)."""
    try:
        envelope = json.loads(text)
        if envelope["v"] != 1 or envelope["alg"] != "AES-256-GCM":
            raise CredentialsError(f"unsupported cf credentials: v={envelope['v']} alg={envelope['alg']}")
        iv = base64.b64decode(envelope["iv"], validate=True)
        tag = base64.b64decode(envelope["tag"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    except (ValueError, KeyError, TypeError) as e:
        raise CredentialsError("invalid cf credentials file") from e
    try:
        return AESGCM(key).decrypt(iv, ciphertext + tag, None).decode("utf-8")
    except (InvalidTag, ValueError) as e:
        raise CredentialsError("cannot decrypt cf credentials") from e
