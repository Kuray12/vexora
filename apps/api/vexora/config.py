"""Application configuration.

All configuration comes from environment variables (prefix ``VEXORA_``) or a
``.env`` file. There are no insecure production defaults: secrets must be
supplied, and weak values are rejected outside development/test.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["development", "test", "staging", "production"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VEXORA_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # Unset means production (fail closed): the strict guards below apply unless a
    # deployment explicitly says development / test (compose, generate_env.py and the test
    # suite all set it explicitly).
    environment: Environment = "production"
    app_name: str = "VEXORA AI-CARES CIT"
    version: str = Field(default_factory=lambda: __import__("vexora").__version__)

    @field_validator("version", mode="before")
    @classmethod
    def _version_not_empty(cls, v: object) -> object:
        # An empty VEXORA_VERSION (source builds) must not blank the version.
        return v if isinstance(v, str) and v.strip() else __import__("vexora").__version__

    # --- secrets -------------------------------------------------------------
    secret_key: SecretStr = Field(
        ..., description="Master secret (≥ 32 chars). Derives the at-rest encryption keys."
    )
    # Key rotation: earlier master secrets (comma separated) that may still decrypt data.
    # New data is always encrypted with secret_key; `vexora reencrypt` migrates old data.
    previous_secret_keys: SecretStr | None = None

    def secret_keyring(self) -> list[bytes]:
        """Current master secret first, then previous ones (for decryption only)."""
        prev = self.previous_secret_keys.get_secret_value() if self.previous_secret_keys else ""
        keys = [self.secret_key.get_secret_value()]
        keys += [k.strip() for k in prev.split(",") if k.strip() and k.strip() not in keys]
        return [k.encode() for k in keys]

    # --- data stores ---------------------------------------------------------
    database_url: SecretStr = Field(..., description="postgresql+asyncpg://user:pass@host:5432/db")
    database_pool_size: int = 10
    redis_url: SecretStr | None = Field(
        default=None,
        description="redis://… Required outside development/test (rate limiting).",
    )

    # --- HTTP ------------------------------------------------------------------
    public_url: str | None = Field(
        default=None,
        description="Pinned public URL (https://soc.example.com). When set, password-reset links "
        "and SSO callbacks always use it instead of the public URL setting in the UI.",
    )
    cors_origins: list[str] = Field(default_factory=list)
    trusted_proxies: list[str] = Field(
        default_factory=list,
        description="CIDRs whose X-Forwarded-For header is trusted (e.g. the web tier).",
    )
    cookie_secure: bool = True
    session_cookie_name: str = "vexora_session"
    csrf_cookie_name: str = "vexora_csrf"
    enable_docs: bool = False
    # App-level request body cap (bytes), independent of the gateway / ingress in front.
    # Upload routes have their own larger caps (vexora/api/body_limit.py).
    max_request_body_bytes: int = Field(default=2 * 1024 * 1024, ge=64 * 1024)

    # --- auth rate limits (per window) ----------------------------------------
    # Per-IP limit is deliberately generous: SOC teams often share one NAT address.
    # Per-account limits plus lockout are the primary brute-force controls.
    login_rate_limit_per_ip: int = 100
    login_rate_limit_per_account: int = 10
    login_rate_limit_window_seconds: int = 300

    log_level: str = "INFO"

    # --- skills: optional sandbox runner for code steps ------------------------
    # Shared directory with the sandbox runner (`vexora sandbox-runner`); empty = no code steps.
    sandbox_dir: str = ""

    @field_validator("trusted_proxies")
    @classmethod
    def _validate_cidrs(cls, v: list[str]) -> list[str]:
        for cidr in v:
            ipaddress.ip_network(cidr, strict=False)
        return v

    @field_validator("cors_origins")
    @classmethod
    def _no_wildcard_origins(cls, v: list[str]) -> list[str]:
        # CORS is always sent with allow_credentials=True: a wildcard (or "null") origin
        # would let any site make credentialed requests with the user's session.
        for origin in v:
            o = origin.strip()
            if "*" in o or o.lower() == "null" or not o.startswith(("https://", "http://")):
                raise ValueError(
                    f"VEXORA_CORS_ORIGINS entry {o[:80]!r} is not allowed: list exact "
                    "origins (https://host[:port]); wildcards are refused because "
                    "credentials are allowed"
                )
        return v

    @model_validator(mode="after")
    def _production_guards(self) -> Settings:
        key = self.secret_key.get_secret_value()
        if len(key) < 32:
            raise ValueError("VEXORA_SECRET_KEY must be at least 32 characters")
        if self.environment in ("staging", "production"):
            lowered = key.lower()
            if any(w in lowered for w in ("change", "secret", "example", "default", "test")):
                raise ValueError("VEXORA_SECRET_KEY looks like a placeholder value")
            if not self.cookie_secure:
                raise ValueError("VEXORA_COOKIE_SECURE must be true outside development")
            if self.redis_url is None:
                raise ValueError("VEXORA_REDIS_URL is required outside development/test")
            if self.enable_docs:
                raise ValueError("VEXORA_ENABLE_DOCS must be false in staging/production")
        return self

    @property
    def is_dev(self) -> bool:
        return self.environment in ("development", "test")


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
