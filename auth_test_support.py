"""Ephemeral signing keys used only by tests."""

import json
from datetime import UTC, datetime

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
JWKS = {
    "keys": [
        {
            **json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())),
            "kid": "unit",
            "alg": "RS256",
        }
    ]
}
ISSUER = "https://dev-31gjpwp8t8uq10e7.us.auth0.com/"
AUDIENCE = "https://flight-booking-api"


def token(subject: str = "alice", **overrides: object) -> str:
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "exp": int(datetime.now(UTC).timestamp()) + 3600,
        **overrides,
    }
    return jwt.encode(payload, KEY, algorithm="RS256", headers={"kid": "unit"})


def headers(subject: str = "alice") -> dict[str, str]:
    return {"Authorization": "Bearer " + token(subject)}
