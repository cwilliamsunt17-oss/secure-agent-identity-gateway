"""Synthetic people + short-lived demo OAuth-style access tokens (NOT an auth server)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
from .config import Settings
from .crypto import ALGORITHM, DEMO_KID

PERSONAS = {
    "alice": {"tenant": "north", "roles": ["employee"], "groups": ["engineering"], "scope": "docs:read access:request access:list"},
    "bob": {"tenant": "north", "roles": ["approver"], "groups": ["finance"], "scope": "docs:read access:approve access:list"},
    "carol": {"tenant": "north", "roles": ["operator"], "groups": ["operations"], "scope": "docs:read access:execute access:list"},
    "mallory": {"tenant": "south", "roles": ["employee"], "groups": ["engineering"], "scope": "docs:read access:request access:list"},
}


def mint_demo_token(settings: Settings, persona: str, lifetime_seconds: int = 300) -> str:
    if settings.mode != "demo":
        raise ValueError("Demo tokens disabled outside demo mode")
    if persona not in PERSONAS:
        raise ValueError("Unknown synthetic persona")
    if lifetime_seconds < 1 or lifetime_seconds > 600:
        raise ValueError("Demo token lifetime must be 1..600 seconds")
    now = datetime.now(timezone.utc)
    payload = {
        "sub": persona,
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(seconds=lifetime_seconds),
        "token_use": "access",
        "azp": "local-demo-client",
        **PERSONAS[persona],
    }
    return jwt.encode(payload, Path(settings.demo_key_path).read_bytes(), algorithm=ALGORITHM, headers={"kid": DEMO_KID})
