"""Single sign-on with OpenID Connect providers.

Sign-in: ``start`` redirects to the provider with state, nonce and a PKCE challenge kept in an
encrypted, short-lived cookie; ``complete`` checks them, exchanges the code, validates the ID
token and maps the identity to a VEXORA user.

User mapping, in this order:
1. an existing link (provider + ``sub``);
2. a user with the same e-mail whose account is already an SSO account (pre-provisioned), or,
   only when the provider allows ``link_existing``, a local account without privileged
   permissions (which then becomes an SSO account and loses its password);
3. a new account when ``auto_create`` is on.
Steps 2 and 3 need ``email_verified: true`` from the provider, and an account already linked
to another provider is never linked again by e-mail. A provider that never sends
``email_verified`` (Microsoft Entra ID) can be marked *trust e-mail* by an administrator: then an
absent claim counts as verified (an explicit ``false`` never does), but accounts with privileged
permissions are never matched by e-mail through it.
A local account is never taken over silently; converting one signs out its sessions.

Roles: with ``sync_roles`` the roles named in the provider's group mapping are granted or removed
on every sign-in to match the user's groups; roles the mapping never names are left alone.
``super_admin`` can never be mapped, nor any role that holds every privileged permission (checked
again at sign-in, in case the role was widened later). A user who would end up with no role is
refused.

Provider options without a column of their own live in ``role_mapping`` under reserved keys
starting with ``$`` (group names cannot start with ``$``): ``$options`` (flags, e.g.
``trust_email``) and ``$mfa_acr`` (extra ``acr`` values that mean MFA).

MFA: an account with VEXORA MFA enrolled is asked for its code after SSO unless the provider is
trusted for MFA and asserted it (``amr``/``acr``). Such a session also satisfies "require MFA".

Failures redirect to the sign-in page with a short reason code only; details go to the audit log.
"""

from __future__ import annotations

import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vexora.api.context import RequestContext
from vexora.core.audit import service as audit
from vexora.core.identity import auth_service, oidc
from vexora.core.identity.models import IdentityProvider, User, UserIdentity
from vexora.core.rbac import service as rbac
from vexora.core.rbac.models import Role, RolePermission, UserRole
from vexora.core.rbac.registry import PRIVILEGED_PERMISSION_CODES, SUPER_ADMIN
from vexora.core.security import crypto
from vexora.core.settings import service as settings_service
from vexora.db.base import utcnow

SECRET_PURPOSE = "sso-client-secret"  # noqa: S105 - a key-derivation label, not a secret
STATE_PURPOSE = "sso-state"
STATE_TTL = 600
STATE_COOKIE = "vexora_sso"
CALLBACK_PATH = "/api/v1/auth/sso/{key}/callback"
ERROR_CODES = frozenset(
    {
        "unavailable",  # provider disabled, unknown or unreachable
        "invalid",  # state/nonce/token checks failed
        "denied",  # the user cancelled or the provider refused
        "no_account",  # no matching account and auto-create is off
        "local_account",  # a local account with this e-mail exists and linking is off
        "domain",  # e-mail domain not allowed
        "disabled",  # the VEXORA account is disabled
        "no_role",  # no VEXORA role mapped to the user's groups
    }
)
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$")
RESERVED_PREFIX = "$"
OPTIONS_KEY = "$options"
MFA_ACR_KEY = "$mfa_acr"
OPT_TRUST_EMAIL = "trust_email"


def group_mapping(p: IdentityProvider) -> dict[str, list[str]]:
    """The group -> role keys mapping, without the reserved option keys."""
    return {
        k: list(v)
        for k, v in (p.role_mapping or {}).items()
        if not k.startswith(RESERVED_PREFIX) and isinstance(v, list)
    }


def _option_list(p: IdentityProvider, key: str) -> list[str]:
    v = (p.role_mapping or {}).get(key)
    return [str(x) for x in v] if isinstance(v, list) else []


def trusts_email(p: IdentityProvider) -> bool:
    return OPT_TRUST_EMAIL in _option_list(p, OPTIONS_KEY)


def mfa_acr_values(p: IdentityProvider) -> list[str]:
    return _option_list(p, MFA_ACR_KEY)


def store_mapping(
    groups: dict[str, list[str]], *, trust_email: bool, mfa_acr: list[str]
) -> dict[str, list[str]]:
    """Build the stored ``role_mapping`` value: the group mapping plus the reserved options."""
    out = dict(groups)
    if trust_email:
        out[OPTIONS_KEY] = [OPT_TRUST_EMAIL]
    if mfa_acr:
        out[MFA_ACR_KEY] = sorted(set(mfa_acr))
    return out


def super_admin_equivalent(codes: set[str] | frozenset[str]) -> bool:
    """A role that holds every privileged permission is as powerful as Super Admin."""
    return PRIVILEGED_PERMISSION_CODES <= set(codes)


class SsoFailure(Exception):
    def __init__(self, code: str, detail: str) -> None:
        assert code in ERROR_CODES
        super().__init__(detail)
        self.code, self.detail = code, detail


@dataclass
class SsoResult:
    issued: auth_service.IssuedSession
    mfa_pending: bool
    next_path: str


def safe_next(path: str | None) -> str:
    if not path or not path.startswith("/") or path.startswith(("//", "/\\")):
        return "/dashboard"
    if any(c in path for c in "\r\n\t\\") or len(path) > 500:
        return "/dashboard"
    return path


async def redirect_uri(db: AsyncSession, request_base: str, key: str) -> str:
    """Absolute callback URL. Uses the public URL (the operator pin ``VEXORA_PUBLIC_URL`` first,
    then the setting) so it matches what was registered at the provider behind a proxy."""
    from vexora.core.identity.password_reset import link_base

    base = await link_base(db) or request_base
    return str(base).rstrip("/") + CALLBACK_PATH.format(key=key)


async def enabled_providers(db: AsyncSession) -> list[IdentityProvider]:
    return list(
        (
            await db.scalars(
                select(IdentityProvider)
                .where(IdentityProvider.enabled.is_(True))
                .order_by(IdentityProvider.display_name)
            )
        ).all()
    )


async def _provider(db: AsyncSession, key: str) -> IdentityProvider:
    p = await db.scalar(select(IdentityProvider).where(IdentityProvider.key == key))
    if p is None or not p.enabled:
        raise SsoFailure("unavailable", f"identity provider {key!r} is not enabled")
    return p


def client_secret(p: IdentityProvider) -> str | None:
    return (
        crypto.decrypt(p.client_secret_enc, purpose=SECRET_PURPOSE) if p.client_secret_enc else None
    )


# --------------------------------------------------------------------------- start


async def start(
    db: AsyncSession, key: str, request_base: str, next_path: str | None
) -> tuple[str, str]:
    """Returns (authorization URL, encrypted state cookie)."""
    p = await _provider(db, key)
    try:
        doc = await oidc.discover(p.issuer)
    except oidc.OidcError as exc:
        raise SsoFailure("unavailable", str(exc)) from exc
    verifier, challenge = oidc.pkce_pair()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    cookie = crypto.encrypt(
        json.dumps(
            {
                "k": key,
                "s": state,
                "n": nonce,
                "v": verifier,
                "x": safe_next(next_path),
                "t": time.time(),
            }
        ),
        purpose=STATE_PURPOSE,
    )
    url = oidc.authorize_url(
        doc,
        client_id=p.client_id,
        redirect_uri=await redirect_uri(db, request_base, key),
        scopes=p.scopes,
        state=state,
        nonce=nonce,
        challenge=challenge,
    )
    return url, cookie


# --------------------------------------------------------------------------- complete


def _read_state(cookie: str | None, key: str, state: str | None) -> dict[str, Any]:
    if not cookie or not state:
        raise SsoFailure("invalid", "the sign-in state cookie is missing (start again)")
    try:
        data = json.loads(crypto.decrypt(cookie, purpose=STATE_PURPOSE))
    except Exception as exc:
        raise SsoFailure("invalid", "the sign-in state cookie is invalid") from exc
    if data.get("k") != key or not secrets.compare_digest(str(data.get("s")), state):
        raise SsoFailure("invalid", "the sign-in state does not match")
    if time.time() - float(data.get("t") or 0) > STATE_TTL:
        raise SsoFailure("invalid", "the sign-in took too long (start again)")
    return data


def _username_base(ident: oidc.Identity) -> str:
    raw = (ident.username or (ident.email or "").split("@")[0] or "user").lower()
    clean = re.sub(r"[^a-z0-9._-]", "", raw.split("@")[0])[:56]
    return clean if len(clean) >= 3 else f"user{clean}"


async def _free_username(db: AsyncSession, base: str) -> str:
    name = base
    while await db.scalar(select(User.id).where(User.username == name)):
        name = f"{base}-{secrets.token_hex(3)}"
    return name


async def _roles_for(
    db: AsyncSession, p: IdentityProvider, groups: list[str]
) -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    """(wanted role ids from the user's groups, every role id the mapping manages)."""
    mapping = group_mapping(p)
    managed_keys = {k for keys in mapping.values() for k in keys if k != SUPER_ADMIN}
    wanted_keys = {k for g in groups for k in mapping.get(g, []) if k != SUPER_ADMIN}
    if not managed_keys:
        return set(), set()
    rows = (await db.execute(select(Role.key, Role.id).where(Role.key.in_(managed_keys)))).all()
    ids = dict(rows)
    perms: dict[uuid.UUID, set[str]] = {}
    for rid, code in (
        await db.execute(
            select(RolePermission.role_id, RolePermission.permission_code).where(
                RolePermission.role_id.in_(ids.values())
            )
        )
    ).all():
        perms.setdefault(rid, set()).add(code)
    # A role widened to Super Admin power after it was mapped is neither granted nor removed.
    ids = {k: i for k, i in ids.items() if not super_admin_equivalent(perms.get(i, set()))}
    return {ids[k] for k in wanted_keys if k in ids}, set(ids.values())


async def _sync_roles(
    db: AsyncSession, p: IdentityProvider, user: User, groups: list[str], actor_label: str
) -> None:
    wanted, managed = await _roles_for(db, p, groups)
    current = {link.role_id: link for link in user.role_links}
    add = wanted - current.keys()
    remove = (managed & current.keys()) - wanted
    if not add and not remove:
        return
    for rid in remove:
        user.role_links.remove(current[rid])
    for rid in add:
        user.role_links.append(UserRole(user_id=user.id, role_id=rid, assigned_by_id=None))
    names = dict(
        (await db.execute(select(Role.id, Role.key).where(Role.id.in_(add | remove)))).all()
    )
    audit.record(
        db,
        category="user_management",
        action="user.roles_update",
        actor_label=actor_label,
        resource_type="user",
        resource_id=user.id,
        details={
            "added": sorted(names[i] for i in add),
            "removed": sorted(names[i] for i in remove),
            "source": f"sso:{p.key}",
        },
    )


async def _match_user(
    db: AsyncSession, p: IdentityProvider, ident: oidc.Identity, label: str
) -> User:
    link = await db.scalar(
        select(UserIdentity).where(
            UserIdentity.provider_id == p.id, UserIdentity.subject == ident.subject
        )
    )
    if link is not None:
        user = await db.get(User, link.user_id)
        if user is None:
            raise SsoFailure("no_account", "the linked account no longer exists")
        link.last_login_at = utcnow()
        return user

    if not ident.email:
        raise SsoFailure("no_account", "the provider did not send an e-mail address")
    # Matching or creating by e-mail needs the provider to assert it verified the address, or an
    # administrator's explicit "trust e-mail" for a provider that never sends the claim.
    by_trust = ident.email_verified is None and trusts_email(p)
    if ident.email_verified is not True and not by_trust:
        raise SsoFailure("no_account", "the provider does not assert a verified e-mail address")
    user = await db.scalar(select(User).where(User.email == ident.email))
    if user is not None and by_trust:
        if await rbac.assigned_permissions(db, user.id) & PRIVILEGED_PERMISSION_CODES:
            raise SsoFailure(
                "no_account",
                f"{ident.email} holds privileged permissions; never matched on a trusted e-mail",
            )
    if user is not None:
        linked = (
            await db.scalars(
                select(UserIdentity.provider_id).where(UserIdentity.user_id == user.id)
            )
        ).all()
        if p.id in linked:
            raise SsoFailure("invalid", "this account is linked to another subject at the provider")
        if linked:
            # An account already bound to another provider is never re-bound by e-mail.
            raise SsoFailure("invalid", "this account is linked to another identity provider")
        if user.auth_source != "oidc":
            if not p.link_existing:
                raise SsoFailure("local_account", f"a local account with {ident.email} exists")
            if await rbac.assigned_permissions(db, user.id) & PRIVILEGED_PERMISSION_CODES:
                # Privileged local accounts are linked by an administrator, never by e-mail.
                raise SsoFailure(
                    "local_account", f"{ident.email} holds privileged permissions; not linked"
                )
            user.auth_source, user.password_hash = "oidc", None
            user.must_change_password = False
            # Sessions opened with the removed password end with it.
            revoked = await auth_service.revoke_user_sessions(db, user.id, "sso_linked")
            audit.record(
                db,
                category="user_management",
                action="user.sso_link",
                actor_label=label,
                resource_type="user",
                resource_id=user.id,
                details={
                    "provider": p.key,
                    "converted_from": "local",
                    "sessions_revoked": revoked,
                    **({"email_trusted_by_option": True} if by_trust else {}),
                },
            )
    else:
        if not p.auto_create:
            raise SsoFailure("no_account", f"no VEXORA account for {ident.email}")
        user = User(
            id=uuid.uuid4(),
            email=ident.email,
            username=await _free_username(db, _username_base(ident)),
            full_name=(ident.full_name or ident.email)[:200],
            password_hash=None,
            auth_source="oidc",
        )
        db.add(user)
        await db.flush()
        await db.refresh(user, ["role_links"])
        audit.record(
            db,
            category="user_management",
            action="user.create",
            actor_label=label,
            resource_type="user",
            resource_id=user.id,
            details={"email": user.email, "username": user.username, "source": f"sso:{p.key}"},
        )
    db.add(
        UserIdentity(
            id=uuid.uuid4(),
            user_id=user.id,
            provider_id=p.id,
            subject=ident.subject,
            last_login_at=utcnow(),
        )
    )
    return user


async def complete(
    db: AsyncSession,
    ctx: RequestContext,
    key: str,
    params: dict[str, str],
    cookie: str | None,
    request_base: str,
) -> SsoResult:
    label = f"sso:{key}"
    try:
        return await _complete(db, ctx, key, params, cookie, request_base, label)
    except SsoFailure as f:
        await db.rollback()
        audit.record(
            db,
            category="authentication",
            action="auth.sso_login",
            outcome="failure",
            ctx=ctx,
            actor_label=label,
            details={"reason": f.code, "detail": f.detail[:300]},
        )
        await db.commit()
        raise


async def _complete(
    db: AsyncSession,
    ctx: RequestContext,
    key: str,
    params: dict[str, str],
    cookie: str | None,
    request_base: str,
    label: str,
) -> SsoResult:
    if params.get("error"):
        raise SsoFailure("denied", f"the provider returned {params['error'][:60]!r}")
    state = _read_state(cookie, key, params.get("state"))
    p = await _provider(db, key)
    code = params.get("code")
    if not code:
        raise SsoFailure("invalid", "the provider did not return a code")
    try:
        doc = await oidc.discover(p.issuer)
        tokens = await oidc.exchange_code(
            doc,
            code=code,
            redirect_uri=await redirect_uri(db, request_base, key),
            client_id=p.client_id,
            client_secret=client_secret(p),
            verifier=state["v"],
        )
        claims = await oidc.verify_id_token(
            tokens["id_token"],
            issuer=p.issuer,
            client_id=p.client_id,
            nonce=state["n"],
            jwks_uri=doc["jwks_uri"],
        )
        extra = await oidc.userinfo(doc, str(tokens.get("access_token") or ""))
        ident = oidc.identity_from(claims, extra, p.group_claim, frozenset(mfa_acr_values(p)))
    except oidc.OidcError as exc:
        raise SsoFailure("invalid", str(exc)) from exc

    domains = [d.lower() for d in p.allowed_domains or []]
    if domains and (not ident.email or ident.email.rsplit("@", 1)[-1] not in domains):
        raise SsoFailure("domain", f"e-mail domain of {ident.email!r} is not allowed")

    user = await _match_user(db, p, ident, label)
    if not user.is_active:
        raise SsoFailure("disabled", f"account {user.email} is disabled")
    if p.sync_roles:
        await _sync_roles(db, p, user, ident.groups, label)
    if not user.role_links:
        raise SsoFailure("no_role", f"no VEXORA role is mapped to the groups of {user.email}")

    sec = (await settings_service.load(db)).security
    now = utcnow()
    idp_mfa = p.trust_idp_mfa and ident.mfa
    mfa_pending = user.mfa_enabled and not idp_mfa
    issued = auth_service._new_session(
        user,
        ctx,
        remember_me=False,
        mfa_verified=not mfa_pending,
        expires_at=now
        + (
            auth_service.MFA_PENDING_TTL
            if mfa_pending
            else timedelta(hours=sec.session_absolute_hours)
        ),
        auth_method="sso_mfa" if idp_mfa else "sso",
    )
    db.add(issued.session)
    if not mfa_pending:
        user.last_login_at = now
    p.last_error = None
    audit.record(
        db,
        category="authentication",
        action="auth.sso_login",
        ctx=ctx,
        actor_user_id=user.id,
        actor_label=user.email,
        resource_type="session",
        resource_id=issued.session.id,
        details={
            "provider": p.key,
            "stage": "password" if mfa_pending else "complete",
            "idp_mfa": ident.mfa,
            "groups": len(ident.groups),
        },
    )
    await db.commit()
    return SsoResult(
        issued=issued, mfa_pending=mfa_pending, next_path=state.get("x") or "/dashboard"
    )
