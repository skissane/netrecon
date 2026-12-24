"""The key that signs netrecon's own JWTs, which for now are only API tokens
(``api_tokens``).

It's an Ed25519 key (``EdDSA``), created on first use and kept in
``NETRECON_JWT_PRIVATE_KEY_FILE`` (by default in the data directory, next to
``secret_key``). A new key makes every existing token fail.
"""

import base64
import hashlib
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from jwt.algorithms import OKPAlgorithm

logger = logging.getLogger(__name__)

JWT_ALGORITHM = "EdDSA"
JWT_ISSUER = "netrecon"
# Like secret_key's: the group is what the containers share.
KEY_FILE_MODE = 0o640

_keys: dict[Path, tuple[Ed25519PrivateKey, str]] = {}
_keys_lock = threading.Lock()


def _jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """The RFC 7638 thumbprint of an OKP ``jwk``, used as its ``kid``."""
    required = {name: jwk[name] for name in ("crv", "kty", "x")}
    canonical = json.dumps(required, separators=(",", ":"), sort_keys=True)
    digest = hashlib.sha256(canonical.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _create_private_key_file(path: Path) -> bytes:
    """Write a new key to ``path``, unless another process got there first.

    Returns the PEM that's at ``path`` afterwards, whichever process wrote it.
    """
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    # Linking the finished file into place fails if the path exists, so
    # gunicorn's workers starting at once can't overwrite each other's keys or
    # read half of one.
    fd, temp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), KEY_FILE_MODE)
            f.write(pem)
        try:
            os.link(temp_name, path)
        except FileExistsError:
            return path.read_bytes()
    finally:
        os.unlink(temp_name)
    logger.info("created JWT signing key %s", path)
    return pem


def signing_key() -> tuple[Ed25519PrivateKey, str]:
    """The private key and its ``kid``, creating the key if need be.

    Loaded once per process, for each file path.
    """
    path = Path(settings.NETRECON_JWT_PRIVATE_KEY_FILE)
    with _keys_lock:
        cached = _keys.get(path)
        if cached is not None:
            return cached
        try:
            pem = path.read_bytes()
        except FileNotFoundError:
            pem = _create_private_key_file(path)
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ImproperlyConfigured(f"{path} is not an Ed25519 private key")
        kid = _jwk_thumbprint(OKPAlgorithm.to_jwk(key.public_key(), as_dict=True))
        _keys[path] = key, kid
        return key, kid
