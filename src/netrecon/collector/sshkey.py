"""netrecon's own SSH client key, for sources that log in to a host (ActivityWatch).

One ed25519 key in the data directory, in OpenSSH format. The collector creates
it at startup, mode 0600, so only it can read the private key (it runs as root
without CAP_DAC_OVERRIDE, so file modes apply to it as to anyone). The public
key goes beside it, readable by the group, for the web UI's Settings page.
"""

import io
import os
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from django.conf import settings

COMMENT = "netrecon"
PRIVATE_MODE = 0o600
PUBLIC_MODE = 0o640


def public_key_path(private: Path) -> Path:
    return private.with_name(private.name + ".pub")


def _write_new(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` with ``data``, failing if it exists, then set ``mode`` whatever the umask."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)


def ensure_key(private: Path) -> bool:
    """Create the key pair if the private key doesn't exist; True if it did now.

    A missing public key is written again from the private key."""
    created = False
    if not private.exists():
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
        try:
            _write_new(private, pem, PRIVATE_MODE)
        except FileExistsError:
            pass
        else:
            created = True
    public = public_key_path(private)
    if created or not public.exists():
        line = public_line(load_private_key(private))
        public.unlink(missing_ok=True)
        _write_new(public, (line + "\n").encode(), PUBLIC_MODE)
    return created


def load_private_key(private: Path) -> paramiko.Ed25519Key:
    return paramiko.Ed25519Key(file_obj=io.StringIO(private.read_text()))


def public_line(key: paramiko.PKey) -> str:
    """The ``authorized_keys`` form: ``ssh-ed25519 AAAA… netrecon``."""
    return f"{key.get_name()} {key.get_base64()} {COMMENT}"


def read_public_key(private: Path) -> str | None:
    """The public key line, or None if the collector hasn't created it yet."""
    try:
        text = public_key_path(private).read_text().strip()
    except FileNotFoundError:
        return None
    return text or None


def collector_sources() -> list[str]:
    """The collector's LAN addresses, for ``from=`` in a target's ``authorized_keys``."""
    return [str(value) for value in (settings.NETRECON_LAN_IP_RANGE, settings.NETRECON_LAN_IP6) if value]
