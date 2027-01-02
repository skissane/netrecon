"""SNMPv3's user-based security model (RFC 3414) with HMAC-SHA-96 and AES-128 (RFC 3826).

These are what ``netrecon-snmp setup`` configures, and what macOS's net-snmp
5.6 supports.
"""

import dataclasses
import hashlib
import hmac
import struct

from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

AUTH_PARAMS_LEN = 12
SALT_LEN = 8
_AES_KEY_LEN = 16
_PASSWORD_TO_KEY_LEN = 1_048_576


def password_to_key(passphrase: str) -> bytes:
    """Ku: SHA-1 of the passphrase repeated to a megabyte (RFC 3414 A.2.2)."""
    raw = passphrase.encode()
    if not raw:
        raise ValueError("the passphrase is empty")
    repeated = raw * (_PASSWORD_TO_KEY_LEN // len(raw) + 1)
    return hashlib.sha1(repeated[:_PASSWORD_TO_KEY_LEN]).digest()


def localize_key(key: bytes, engine_id: bytes) -> bytes:
    """Kul: the key for one SNMP engine (RFC 3414 2.6)."""
    return hashlib.sha1(key + engine_id + key).digest()


@dataclasses.dataclass(frozen=True)
class Keys:
    """A user's keys localized to one engine."""

    auth: bytes
    priv: bytes

    @classmethod
    def from_passphrases(cls, auth_pass: str, priv_pass: str, engine_id: bytes) -> Keys:
        return cls(
            localize_key(password_to_key(auth_pass), engine_id), localize_key(password_to_key(priv_pass), engine_id)
        )


def _digest(auth_key: bytes, message: bytes) -> bytes:
    return hmac.new(auth_key, message, hashlib.sha1).digest()[:AUTH_PARAMS_LEN]


def sign(auth_key: bytes, message: bytes, offset: int) -> bytes:
    """The message with its authentication parameters, zeros at ``offset``, filled in."""
    if message[offset : offset + AUTH_PARAMS_LEN] != bytes(AUTH_PARAMS_LEN):
        raise ValueError("the authentication parameters aren't zeroed")
    return message[:offset] + _digest(auth_key, message) + message[offset + AUTH_PARAMS_LEN :]


def verify(auth_key: bytes, message: bytes, offset: int) -> bool:
    """Whether the authentication parameters at ``offset`` match the message."""
    received = message[offset : offset + AUTH_PARAMS_LEN]
    if len(received) != AUTH_PARAMS_LEN:
        return False
    zeroed = message[:offset] + bytes(AUTH_PARAMS_LEN) + message[offset + AUTH_PARAMS_LEN :]
    return hmac.compare_digest(received, _digest(auth_key, zeroed))


def _cipher(priv_key: bytes, engine_boots: int, engine_time: int, salt: bytes) -> Cipher[CFB]:
    if len(salt) != SALT_LEN:
        raise ValueError("the privacy parameters aren't an 8-byte salt")
    iv = struct.pack("!II", engine_boots, engine_time) + salt
    return Cipher(algorithms.AES(priv_key[:_AES_KEY_LEN]), CFB(iv))


def encrypt(priv_key: bytes, engine_boots: int, engine_time: int, salt: bytes, plaintext: bytes) -> bytes:
    encryptor = _cipher(priv_key, engine_boots, engine_time, salt).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def decrypt(priv_key: bytes, engine_boots: int, engine_time: int, salt: bytes, ciphertext: bytes) -> bytes:
    decryptor = _cipher(priv_key, engine_boots, engine_time, salt).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()
