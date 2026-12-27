"""Fixtures for verifying Cloudflare Access JWTs against a fake JWKS."""

from collections.abc import Iterator
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from netrecon.core import cf_access
from tests.core.cf_jwt import make_rsa_key, public_jwk


@pytest.fixture(scope="module")
def rsa_keys() -> tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey]:
    return make_rsa_key(), make_rsa_key()


@pytest.fixture(autouse=True)
def _reset_jwk_client() -> Iterator[None]:
    cf_access.reset_jwk_client()
    yield
    cf_access.reset_jwk_client()


@pytest.fixture
def mock_jwks(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keys: tuple[rsa.RSAPrivateKey, rsa.RSAPrivateKey],
) -> dict[str, Any]:
    key1, _ = rsa_keys
    state: dict[str, Any] = {
        "jwks": {"keys": [public_jwk(key1, "kid-1")]},
        "fetches": 0,
        "error": None,
    }

    def fake_fetch_data(self: jwt.PyJWKClient) -> dict[str, Any]:
        state["fetches"] += 1
        if state["error"] is not None:
            raise state["error"]
        return dict(state["jwks"])

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fake_fetch_data)
    return state
