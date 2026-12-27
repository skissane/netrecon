"""Signing Cloudflare Access JWTs for tests."""

import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

TEAM_DOMAIN = "https://example.cloudflareaccess.com"
AUD = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def make_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk["kid"] = kid
    jwk["alg"] = "RS256"
    jwk["use"] = "sig"
    return jwk


def sign_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    kid: str = "kid-1",
    email: str | None = "admin@example.com",
    aud: str | list[str] | None = AUD,
    iss: str | None = TEAM_DOMAIN,
    exp_offset: int = 300,
    include_exp: bool = True,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {}
    if email is not None:
        payload["email"] = email
    if aud is not None:
        payload["aud"] = aud
    if iss is not None:
        payload["iss"] = iss
    if include_exp:
        payload["exp"] = int(time.time()) + exp_offset
    if extra_claims:
        payload.update(extra_claims)
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})
