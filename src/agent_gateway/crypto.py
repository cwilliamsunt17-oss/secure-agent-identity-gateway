"""Asymmetric JWT verification. The gateway never accepts unsigned or HS tokens."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError

from .config import Settings

ALGORITHM = "RS256"
DEMO_KID = "local-demo-rsa-v1"


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant: str
    roles: frozenset[str]
    groups: frozenset[str]
    scopes: frozenset[str]
    client_id: str


def generate_demo_key(path: str) -> None:
    """Opt-in provisioning; never silently create or commit a private key."""
    target = Path(path)
    # The demo key is sensitive even though it cannot access real systems.
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target.parent.chmod(0o700)
    if target.exists():
        raise FileExistsError(f"Refusing to overwrite existing private key: {target}")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    raw = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
    except BaseException:
        # A failed write should not leave a partial key file behind.
        target.unlink(missing_ok=True)
        raise


def demo_public_pem(path: str) -> bytes:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def demo_jwks(path: str) -> dict[str, Any]:
    public_key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None).public_key()
    numbers = public_key.public_numbers()
    def b64url(n: int) -> str:
        from base64 import urlsafe_b64encode
        return urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()
    return {"keys": [{"kty": "RSA", "use": "sig", "alg": ALGORITHM, "kid": DEMO_KID,
                       "n": b64url(numbers.n), "e": b64url(numbers.e)}]}


class TokenVerifier:
    def __init__(self, settings: Settings, demo_public_key: bytes | None = None):
        self.settings = settings
        if settings.mode == "demo":
            self.public_key = demo_public_key or demo_public_pem(settings.demo_key_path)
            self.jwks = None
        else:
            self.public_key = None
            self.jwks = PyJWKClient(settings.jwks_url, cache_jwk_set=True, lifespan=300, timeout=5)

    def verify(self, raw_token: str) -> Principal:
        # This pre-check prevents alg confusion, key ID tricks, and kidless tokens.
        if not raw_token or len(raw_token) > 8192:
            raise InvalidTokenError("invalid access token")
        try:
            header = jwt.get_unverified_header(raw_token)
            if header.get("alg") != ALGORITHM or not isinstance(header.get("kid"), str):
                raise InvalidTokenError("unsupported token header")
            if self.settings.mode == "demo":
                if header["kid"] != DEMO_KID:
                    raise InvalidTokenError("unknown signing key")
                key = self.public_key
            else:
                key = self.jwks.get_signing_key_from_jwt(raw_token).key
            claims = jwt.decode(
                raw_token,
                key,
                algorithms=[ALGORITHM],
                issuer=self.settings.issuer,
                audience=self.settings.audience,
                options={"require": ["sub", "iss", "aud", "exp", "iat", "nbf"], "verify_signature": True},
                leeway=15,
            )
            # token_use is a useful demo fixture assertion, but not a standard Entra claim.
            if (self.settings.mode == "demo" and claims.get("token_use") != "access") or (
                claims.get("token_use") not in (None, "access")
            ):
                raise InvalidTokenError("not an access token")
            scopes_value = claims.get("scope", claims.get("scp", ""))
            if not isinstance(scopes_value, str) or not scopes_value.strip():
                raise InvalidTokenError("delegated access scope required")
            tenant, subject = claims.get("tenant", claims.get("tid")), claims.get("sub")
            roles, groups = claims.get("roles", []), claims.get("groups", [])
            if not (isinstance(tenant, str) and tenant and isinstance(subject, str) and subject):
                raise InvalidTokenError("missing identity or tenant")
            if not (isinstance(roles, list) and isinstance(groups, list) and
                    all(isinstance(x, str) for x in roles + groups)):
                raise InvalidTokenError("invalid role/group claims")
            return Principal(
                subject=subject,
                tenant=tenant,
                roles=frozenset(roles),
                groups=frozenset(groups),
                scopes=frozenset(scopes_value.split()),
                client_id=str(claims.get("azp", claims.get("client_id", "unknown"))),
            )
        except (jwt.PyJWTError, ValueError, KeyError, TypeError) as exc:
            raise InvalidTokenError("token validation failed") from exc
