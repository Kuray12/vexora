"""SSO endpoints: the browser sign-in flow and identity provider administration."""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import Actor, request_context
from vexora.api.errors import Conflict, NotFound, PermissionDenied, ValidationFailed
from vexora.config import get_settings
from vexora.core.audit import service as audit
from vexora.core.identity import oidc, sso
from vexora.core.identity.deps import AuthContext, require_permission
from vexora.core.identity.models import IdentityProvider, UserIdentity
from vexora.core.rbac import service as rbac
from vexora.core.rbac.models import Role, RolePermission
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES, SUPER_ADMIN
from vexora.core.security import crypto
from vexora.db.base import utcnow
from vexora.db.session import get_db

sso_router = APIRouter(prefix="/auth/sso", tags=["auth"])
idp_router = APIRouter(prefix="/identity-providers", tags=["identity-providers"])
DB = Annotated[AsyncSession, Depends(get_db)]
# A provider decides who signs in as whom and which roles they get, so configuring one needs
# every privileged permission (in practice: Super Admin), not just settings.manage.
IDP_ADMIN = require_permission("settings.manage", *sorted(PRIVILEGED_PERMISSION_CODES))


def _base(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _fail(code: str) -> RedirectResponse:
    r = RedirectResponse(f"/login?sso_error={code}", status_code=status.HTTP_303_SEE_OTHER)
    r.delete_cookie(sso.STATE_COOKIE, path="/api/v1/auth/sso")
    return r


@sso_router.get("/{key}/start")
async def sso_start(
    key: str, request: Request, db: DB, next: Annotated[str | None, Query(max_length=500)] = None
) -> RedirectResponse:
    try:
        url, cookie = await sso.start(db, key, _base(request), next)
    except sso.SsoFailure as f:
        return _fail(f.code)
    r = RedirectResponse(url, status_code=status.HTTP_303_SEE_OTHER)
    r.set_cookie(
        sso.STATE_COOKIE,
        cookie,
        max_age=sso.STATE_TTL,
        httponly=True,
        secure=get_settings().cookie_secure,
        samesite="lax",  # the provider redirects back with a top-level GET
        path="/api/v1/auth/sso",
    )
    return r


@sso_router.get("/{key}/callback")
async def sso_callback(key: str, request: Request, db: DB) -> RedirectResponse:
    from vexora.core.identity.router import _set_session_cookies

    limiter = request.app.state.rate_limiter
    cfg = get_settings()
    ctx = request_context(request)
    if not await limiter.hit(
        f"sso:ip:{ctx.ip}", cfg.login_rate_limit_per_ip, cfg.login_rate_limit_window_seconds
    ):
        return _fail("unavailable")
    params = {k: v[:4000] for k, v in request.query_params.items()}
    try:
        res = await sso.complete(
            db, ctx, key, params, request.cookies.get(sso.STATE_COOKIE), _base(request)
        )
    except sso.SsoFailure as f:
        return _fail(f.code)
    if res.mfa_pending:
        from urllib.parse import quote

        target = f"/login?mfa=1&next={quote(res.next_path, safe='/')}"
    else:
        target = res.next_path
    r = RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
    _set_session_cookies(r, res.issued)
    r.delete_cookie(sso.STATE_COOKIE, path="/api/v1/auth/sso")
    return r


# --------------------------------------------------------------------------- administration

_SCOPE_RE = re.compile(r"^[A-Za-z0-9_:./-]{1,64}$")
_CLAIM_RE = re.compile(r"^[A-Za-z0-9_:/.-]{1,100}$")
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")


class ProviderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str | None = Field(default=None, min_length=3, max_length=40)
    display_name: str | None = Field(default=None, min_length=1, max_length=80)
    issuer: str | None = Field(default=None, max_length=500)
    client_id: str | None = Field(default=None, min_length=1, max_length=255)
    client_secret: str | None = Field(default=None, max_length=2000)  # "" removes it
    scopes: str | None = Field(default=None, max_length=255)
    group_claim: str | None = Field(default=None, max_length=100)
    role_mapping: dict[str, list[str]] | None = None
    sync_roles: bool | None = None
    auto_create: bool | None = None
    link_existing: bool | None = None
    trust_idp_mfa: bool | None = None
    # Accept e-mail addresses without an email_verified claim (Microsoft Entra ID never sends
    # one). Never used to match accounts with privileged permissions.
    trust_email: bool | None = None
    # Extra exact acr values that mean MFA at this provider (amr is always honoured).
    mfa_acr_values: list[str] | None = Field(default=None, max_length=20)
    allowed_domains: list[str] | None = Field(default=None, max_length=50)

    @field_validator("mfa_acr_values")
    @classmethod
    def _acr(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = sorted({x.strip() for x in v if x.strip()})
        if any(len(x) > 200 for x in out):
            raise ValueError("acr values are at most 200 characters")
        return out

    @field_validator("key")
    @classmethod
    def _key(cls, v: str | None) -> str | None:
        if v is not None and not sso.KEY_RE.match(v):
            raise ValueError("lower-case letters, digits and dashes (3-40 characters)")
        return v

    @field_validator("scopes")
    @classmethod
    def _scopes(cls, v: str | None) -> str | None:
        if v is None:
            return v
        parts = v.split()
        if "openid" not in parts or not all(_SCOPE_RE.match(x) for x in parts):
            raise ValueError("space-separated scopes that include 'openid'")
        return " ".join(dict.fromkeys(parts))

    @field_validator("group_claim")
    @classmethod
    def _claim(cls, v: str | None) -> str | None:
        if v is not None and v != "" and not _CLAIM_RE.match(v):
            raise ValueError("a claim name, dotted paths allowed (e.g. realm_access.roles)")
        return v

    @field_validator("allowed_domains")
    @classmethod
    def _domains(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        out = sorted({d.strip().lower().lstrip("@") for d in v if d.strip()})
        bad = [d for d in out if not _DOMAIN_RE.match(d)]
        if bad:
            raise ValueError(f"not a domain: {bad[0]}")
        return out


class EnabledIn(BaseModel):
    enabled: bool


async def _validate_mapping(
    db: AsyncSession, actor: Actor, mapping: dict[str, list[str]]
) -> dict[str, list[str]]:
    if len(mapping) > 200:
        raise ValidationFailed("At most 200 group mappings.")
    if any(g.strip().startswith(sso.RESERVED_PREFIX) for g in mapping):
        raise ValidationFailed(f"Group names cannot start with '{sso.RESERVED_PREFIX}'.")
    keys = {k for ks in mapping.values() for k in ks}
    if SUPER_ADMIN in keys:
        raise ValidationFailed(
            "The super_admin role cannot be granted from an identity provider; assign it in VEXORA."
        )
    known = set((await db.scalars(select(Role.key).where(Role.key.in_(keys)))).all())
    unknown = sorted(keys - known)
    if unknown:
        raise ValidationFailed(f"Unknown role: {unknown[0]}")
    if keys:
        # Grant ceiling: a mapping hands out these roles' permissions at every sign-in.
        rows = (
            await db.execute(
                select(Role.key, RolePermission.permission_code)
                .join(Role, Role.id == RolePermission.role_id)
                .where(Role.key.in_(keys))
            )
        ).all()
        rbac.ensure_can_grant(actor, [code for _, code in rows])
        per_role: dict[str, set[str]] = {}
        for key, code in rows:
            per_role.setdefault(key, set()).add(code)
        equivalent = sorted(k for k, c in per_role.items() if sso.super_admin_equivalent(c))
        if equivalent:
            raise ValidationFailed(
                f"Role {equivalent[0]} holds every privileged permission (as Super Admin does) "
                "and cannot be granted from an identity provider; assign it in VEXORA."
            )
    out: dict[str, list[str]] = {}
    for group, roles in mapping.items():
        g = group.strip()
        if not g or len(g) > 255:
            raise ValidationFailed("Group names must be 1-255 characters.")
        if roles:
            out[g] = sorted(set(roles))
    return out


async def _out(db: AsyncSession, p: IdentityProvider, base: str) -> dict[str, Any]:
    users = await db.scalar(
        select(func.count()).select_from(UserIdentity).where(UserIdentity.provider_id == p.id)
    )
    return {
        "id": p.id,
        "key": p.key,
        "kind": p.kind,
        "display_name": p.display_name,
        "issuer": p.issuer,
        "client_id": p.client_id,
        "has_client_secret": bool(p.client_secret_enc),
        "scopes": p.scopes,
        "enabled": p.enabled,
        "group_claim": p.group_claim,
        "role_mapping": sso.group_mapping(p),
        "sync_roles": p.sync_roles,
        "auto_create": p.auto_create,
        "link_existing": p.link_existing,
        "trust_idp_mfa": p.trust_idp_mfa,
        "trust_email": sso.trusts_email(p),
        "mfa_acr_values": sso.mfa_acr_values(p),
        "allowed_domains": p.allowed_domains,
        "last_test_at": p.last_test_at,
        "last_error": p.last_error,
        "redirect_uri": await sso.redirect_uri(db, base, p.key),
        "linked_users": int(users or 0),
    }


async def _get(db: AsyncSession, pid: uuid.UUID) -> IdentityProvider:
    p = await db.get(IdentityProvider, pid)
    if p is None:
        raise NotFound("Identity provider not found")
    return p


_OPTION_FIELDS = ("trust_email", "mfa_acr_values")


def _changes(p: IdentityProvider, body: ProviderIn) -> dict[str, Any]:
    return {
        k: v
        for k, v in body.model_dump(exclude_unset=True).items()
        if k not in ("client_secret", "key", *_OPTION_FIELDS) and getattr(p, k) != v
    }


@idp_router.get("")
async def list_providers(
    request: Request, db: DB, _: AuthContext = Depends(require_permission("settings.read"))
) -> list[dict[str, Any]]:
    rows = (
        await db.scalars(select(IdentityProvider).order_by(IdentityProvider.display_name))
    ).all()
    return [await _out(db, p, _base(request)) for p in rows]


@idp_router.post("", status_code=status.HTTP_201_CREATED)
async def create_provider(
    body: ProviderIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(IDP_ADMIN),
) -> dict[str, Any]:
    missing = [f for f in ("key", "display_name", "issuer", "client_id") if not getattr(body, f)]
    if missing:
        raise ValidationFailed(f"Missing: {', '.join(missing)}")
    if await db.scalar(select(IdentityProvider.id).where(IdentityProvider.key == body.key)):
        raise Conflict("An identity provider with this key exists.")
    try:
        issuer = oidc.check_issuer_url(body.issuer or "")
    except oidc.OidcError as exc:
        raise ValidationFailed(str(exc)) from exc
    p = IdentityProvider(
        id=uuid.uuid4(),
        key=body.key,
        display_name=(body.display_name or "").strip(),
        kind="oidc",
        issuer=issuer,
        client_id=(body.client_id or "").strip(),
        client_secret_enc=crypto.encrypt(body.client_secret, purpose=sso.SECRET_PURPOSE)
        if body.client_secret
        else None,
        scopes=body.scopes or "openid email profile",
        enabled=False,
        group_claim=body.group_claim if body.group_claim is not None else "groups",
        role_mapping=sso.store_mapping(
            await _validate_mapping(db, auth.actor, body.role_mapping or {}),
            trust_email=bool(body.trust_email),
            mfa_acr=body.mfa_acr_values or [],
        ),
        sync_roles=True if body.sync_roles is None else body.sync_roles,
        auto_create=bool(body.auto_create),
        link_existing=bool(body.link_existing),
        trust_idp_mfa=bool(body.trust_idp_mfa),
        allowed_domains=body.allowed_domains or [],
    )
    db.add(p)
    audit.record(
        db,
        category="configuration",
        action="identity_provider.create",
        actor=auth.actor,
        resource_type="identity_provider",
        resource_id=p.id,
        details={
            "key": p.key,
            "issuer": p.issuer,
            "client_id": p.client_id,
            "trust_email": bool(body.trust_email),
        },
    )
    await db.commit()
    return await _out(db, p, _base(request))


@idp_router.patch("/{pid}")
async def update_provider(
    pid: uuid.UUID,
    body: ProviderIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(IDP_ADMIN),
) -> dict[str, Any]:
    p = await _get(db, pid)
    if body.key is not None and body.key != p.key:
        raise ValidationFailed("The key cannot be changed (it is part of the redirect URI).")
    if body.issuer is not None:
        try:
            body.issuer = oidc.check_issuer_url(body.issuer)
        except oidc.OidcError as exc:
            raise ValidationFailed(str(exc)) from exc
    if body.role_mapping is not None:
        body.role_mapping = await _validate_mapping(db, auth.actor, body.role_mapping)
    options = {
        "trust_email": (sso.trusts_email(p), body.trust_email),
        "mfa_acr_values": (sso.mfa_acr_values(p), body.mfa_acr_values),
    }
    if body.role_mapping is not None or any(new is not None for _, new in options.values()):
        trust_email = options["trust_email"][1]
        mfa_acr = options["mfa_acr_values"][1]
        body.role_mapping = sso.store_mapping(
            body.role_mapping if body.role_mapping is not None else sso.group_mapping(p),
            trust_email=sso.trusts_email(p) if trust_email is None else trust_email,
            mfa_acr=sso.mfa_acr_values(p) if mfa_acr is None else mfa_acr,
        )
    groups_changed = body.role_mapping is not None and {
        k: v for k, v in body.role_mapping.items() if not k.startswith(sso.RESERVED_PREFIX)
    } != sso.group_mapping(p)
    changes = _changes(p, body)
    option_changes = sorted(
        k for k, (old, new) in options.items() if new is not None and new != old
    )
    for k, v in changes.items():
        setattr(p, k, v.strip() if isinstance(v, str) else v)
    secret_changed = body.client_secret is not None
    if secret_changed:
        p.client_secret_enc = (
            crypto.encrypt(body.client_secret, purpose=sso.SECRET_PURPOSE)
            if body.client_secret
            else None
        )
    if changes or secret_changed:
        audit.record(
            db,
            category="configuration",
            action="identity_provider.update",
            actor=auth.actor,
            resource_type="identity_provider",
            resource_id=p.id,
            details={
                "key": p.key,
                "changed": sorted(
                    {*changes, *option_changes} - (set() if groups_changed else {"role_mapping"})
                ),
                "client_secret_changed": secret_changed,
            },
        )
        await db.commit()
    return await _out(db, p, _base(request))


async def _test(p: IdentityProvider) -> str | None:
    try:
        doc = await oidc.discover(p.issuer, fresh=True)
        await oidc._keys(doc["jwks_uri"], fresh=True)
    except oidc.OidcError as exc:
        return str(exc)
    if "S256" not in (doc.get("code_challenge_methods_supported") or ["S256"]):
        return "the provider does not support PKCE (S256)"
    return None


@idp_router.post("/{pid}/test")
async def test_provider(
    pid: uuid.UUID,
    request: Request,
    db: DB,
    _: AuthContext = Depends(IDP_ADMIN),
) -> dict[str, Any]:
    """Fetch the discovery document and key set. A sign-in itself is tested from the login page."""
    p = await _get(db, pid)
    p.last_error = await _test(p)
    p.last_test_at = utcnow()
    await db.commit()
    return {
        "ok": p.last_error is None,
        "error": p.last_error,
        **(await _out(db, p, _base(request))),
    }


@idp_router.post("/{pid}/enabled")
async def set_provider_enabled(
    pid: uuid.UUID,
    body: EnabledIn,
    request: Request,
    db: DB,
    auth: AuthContext = Depends(require_permission("settings.manage")),
) -> dict[str, Any]:
    p = await _get(db, pid)
    if body.enabled:
        # Disabling stays available to settings.manage as a kill switch; enabling does not.
        missing = sorted(PRIVILEGED_PERMISSION_CODES - auth.permissions)
        if missing:
            raise PermissionDenied(
                "Enabling an identity provider requires every privileged permission.",
                details={"missing": missing},
            )
        err = await _test(p)
        p.last_test_at, p.last_error = utcnow(), err
        if err:
            await db.commit()
            raise Conflict(f"Connection test failed: {err}")
    p.enabled = body.enabled
    audit.record(
        db,
        category="configuration",
        action="identity_provider.enable" if body.enabled else "identity_provider.disable",
        actor=auth.actor,
        resource_type="identity_provider",
        resource_id=p.id,
        details={"key": p.key},
    )
    await db.commit()
    return await _out(db, p, _base(request))


@idp_router.delete("/{pid}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_provider(pid: uuid.UUID, db: DB, auth: AuthContext = Depends(IDP_ADMIN)) -> None:
    p = await _get(db, pid)
    if p.enabled:
        raise Conflict("Disable the provider before deleting it.")
    audit.record(
        db,
        category="configuration",
        action="identity_provider.delete",
        actor=auth.actor,
        resource_type="identity_provider",
        resource_id=p.id,
        details={"key": p.key},
    )
    await db.delete(p)
    await db.commit()
