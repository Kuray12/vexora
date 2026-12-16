from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

# Deliberately permissive: on-prem directories commonly use internal TLDs
# (``.local``, ``.corp``), which strict deliverability validators reject.
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")


def _email(v: str) -> str:
    v = v.strip().lower()
    if len(v) > 320 or not _EMAIL_RE.match(v):
        raise ValueError("must be a valid e-mail address")
    return v


Email = Annotated[str, AfterValidator(_email)]
Username = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{3,64}$")]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)


# --- auth --------------------------------------------------------------------


class LoginRequest(_In):
    identifier: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=256)
    remember_me: bool = False


class LoginResponse(BaseModel):
    status: Literal["authenticated", "mfa_required"]


class MfaCode(_In):
    # a 6-digit TOTP code, or a recovery code (XXXXX-XXXXX)
    code: str = Field(min_length=6, max_length=24)


class PasswordChange(_In):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class MfaSetupOut(BaseModel):
    secret: str
    otpauth_uri: str


class MfaSetup(_In):
    # the current password (local accounts); SSO accounts need a recent sign-in instead
    password: str | None = Field(default=None, max_length=256)


class MfaEnable(MfaCode):
    password: str | None = Field(default=None, max_length=256)


class RecoveryRegenerate(_In):
    # local accounts: password + TOTP code; SSO accounts: a TOTP code or a recovery code
    password: str | None = Field(default=None, max_length=256)
    code: str = Field(min_length=6, max_length=24)


class MfaDisable(_In):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=24)


class RecoveryCodesOut(BaseModel):
    codes: list[str]


class RecoveryStatusOut(BaseModel):
    remaining: int


class PasswordForgot(_In):
    identifier: str = Field(min_length=1, max_length=320)


class PasswordReset(_In):
    token: str = Field(min_length=20, max_length=200)
    new_password: str = Field(min_length=1, max_length=256)


class ProviderOut(BaseModel):
    key: str
    kind: str
    display_name: str


class ProvidersOut(BaseModel):
    local: bool
    sso: list[ProviderOut]
    self_service_password_reset: bool


# --- users -------------------------------------------------------------------


class RoleSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key: str
    name: str
    is_system: bool
    is_active: bool


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    username: str
    full_name: str
    auth_source: str
    is_active: bool
    must_change_password: bool
    mfa_enabled: bool
    locked_until: datetime | None
    is_locked: bool
    last_login_at: datetime | None
    created_at: datetime
    roles: list[RoleSummary]


class SessionInfo(BaseModel):
    id: uuid.UUID
    expires_at: datetime
    remember_me: bool


class MeOut(BaseModel):
    user: UserOut
    permissions: list[str]
    restrictions: list[str]
    session: SessionInfo
    organization_name: str


class SessionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    ip_address: str | None
    user_agent: str | None
    current: bool


class UserCreate(_In):
    email: Email
    username: Username
    full_name: str = Field(min_length=1, max_length=200)
    role_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)


class UserCreated(BaseModel):
    user: UserOut
    temporary_password: str


class UserUpdate(_In):
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    email: Email | None = None


class RolesAssign(_In):
    role_ids: list[uuid.UUID] = Field(max_length=20)


class ActiveUpdate(_In):
    is_active: bool


class TemporaryPasswordOut(BaseModel):
    temporary_password: str


class CountOut(BaseModel):
    count: int
