"""Explicit settings; production-like mode requires an external issuer and TLS."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass(frozen=True)
class Settings:
    mode: str = "demo"
    issuer: str = "http://127.0.0.1:8000"
    audience: str = "http://127.0.0.1:8000/mcp"
    public_base: str = "http://127.0.0.1:8000"
    jwks_url: str | None = None
    db_path: str = ".local/access_lab.db"
    allowed_origins: tuple[str, ...] = ("http://127.0.0.1:8000", "http://localhost:8000")
    demo_key_path: str = ".local/issuer_private.pem"

    def validate(self) -> None:
        if self.mode not in ("demo", "external"):
            raise ValueError("GATEWAY_MODE must be demo or external")
        if urlparse(self.public_base).path not in ("", "/"):
            raise ValueError("GATEWAY_PUBLIC_BASE should not include a path")
        if self.mode == "external":
            for name, url in (("issuer", self.issuer), ("public_base", self.public_base), ("jwks_url", self.jwks_url)):
                if not url or urlparse(url).scheme != "https":
                    raise ValueError(f"External mode requires an HTTPS {name}")
            if not self.audience:
                raise ValueError("External mode requires an audience")
        else:
            # Demo signer must never be configured for externally exposed URLs.
            if urlparse(self.public_base).hostname not in ("127.0.0.1", "localhost"):
                raise ValueError("Demo mode must use a loopback public URL")
            if urlparse(self.issuer).hostname not in ("127.0.0.1", "localhost"):
                raise ValueError("Demo issuer must be loopback-only")

    @classmethod
    def from_env(cls) -> "Settings":
        defaults = cls()
        result = cls(
            mode=os.getenv("GATEWAY_MODE", defaults.mode),
            issuer=os.getenv("GATEWAY_ISSUER", defaults.issuer),
            audience=os.getenv("GATEWAY_AUDIENCE", defaults.audience),
            public_base=os.getenv("GATEWAY_PUBLIC_BASE", defaults.public_base).rstrip("/"),
            jwks_url=os.getenv("GATEWAY_JWKS_URL") or None,
            db_path=os.getenv("GATEWAY_DB_PATH", defaults.db_path),
            allowed_origins=tuple(x.strip() for x in os.getenv("GATEWAY_ALLOWED_ORIGINS", ",".join(defaults.allowed_origins)).split(",") if x.strip()),
            demo_key_path=os.getenv("GATEWAY_DEMO_KEY_PATH", defaults.demo_key_path),
        )
        result.validate()
        return result

    @property
    def mcp_resource(self) -> str:
        return f"{self.public_base}/mcp"

    @property
    def metadata_url(self) -> str:
        return f"{self.public_base}/.well-known/oauth-protected-resource/mcp"
