import pytest

from netrecon.snmp import usm

# RFC 3414 A.3.2's example.
RFC_PASSPHRASE = "maplesyrup"
RFC_ENGINE_ID = bytes.fromhex("000000000000000000000002")


def test_password_to_key_and_localize_match_rfc_3414() -> None:
    key = usm.password_to_key(RFC_PASSPHRASE)
    assert key.hex() == "9fb5cc0381497b3793528939ff788d5d79145211"
    assert usm.localize_key(key, RFC_ENGINE_ID).hex() == "6695febc9288e36282235fc7151f128497b38f3f"


def test_empty_passphrase() -> None:
    with pytest.raises(ValueError, match="empty"):
        usm.password_to_key("")


def test_keys_from_passphrases() -> None:
    keys = usm.Keys.from_passphrases(RFC_PASSPHRASE, "another-one", RFC_ENGINE_ID)
    assert keys.auth.hex() == "6695febc9288e36282235fc7151f128497b38f3f"
    assert keys.priv != keys.auth


def test_sign_and_verify() -> None:
    key = bytes(range(20))
    message = b"head" + bytes(usm.AUTH_PARAMS_LEN) + b"tail"
    signed = usm.sign(key, message, 4)
    assert signed != message
    assert usm.verify(key, signed, 4)
    assert not usm.verify(bytes(20), signed, 4)
    assert not usm.verify(key, signed[:-1] + b"X", 4)
    assert not usm.verify(key, signed, len(signed) - 4)


def test_sign_needs_zeroed_parameters() -> None:
    with pytest.raises(ValueError, match="aren't zeroed"):
        usm.sign(bytes(20), b"x" * 20, 0)


def test_encrypt_round_trip() -> None:
    key = bytes(range(20))
    salt = bytes(range(8))
    ciphertext = usm.encrypt(key, 3, 1000, salt, b"scoped pdu")
    assert len(ciphertext) == len(b"scoped pdu")
    assert usm.decrypt(key, 3, 1000, salt, ciphertext) == b"scoped pdu"
    # The engine's boots and time are part of the IV.
    assert usm.decrypt(key, 3, 1001, salt, ciphertext) != b"scoped pdu"


def test_salt_length() -> None:
    with pytest.raises(ValueError, match="8-byte salt"):
        usm.encrypt(bytes(20), 0, 0, b"short", b"data")
