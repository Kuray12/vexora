# 06 — Authentication & Authorization

## 1. Overview

| Concern | Phase 1 implementation |
|---|---|
| Password hashing | Argon2id (`argon2-cffi`, library defaults ≥ OWASP minimums). Hashes are upgraded transparently on login when parameters change. |
| Session | Opaque 256-bit random token in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` outside development). DB stores only its SHA-256. |
| Session expiry | Idle timeout (default 60 min) and absolute lifetime (default 12 h; 7 days with *Remember me*). Both are configurable in **Settings → Security**. |
| CSRF | Synchronizer token bound to the session: issued at login in a readable `vexora_csrf` cookie and required as `X-CSRF-Token` on every state-changing request. The server compares it against the hash stored on the session. Login itself requires `Content-Type: application/json`, which cannot be sent cross-origin without a CORS preflight. |
| Brute force | Per-IP and per-account rate limits on `/auth/login` and `/auth/mfa/verify` (Redis); per-account lockout after N failures (default 5 → 15 min). |
| User enumeration | Identical response and comparable timing for unknown user, wrong password, disabled and locked accounts (a dummy Argon2 verify runs for unknown users). |
| MFA | TOTP (RFC 6238, 30 s, 6 digits, ±1 step). Secret encrypted at rest with Fernet using a key derived from `VEXORA_SECRET_KEY`. Replay of the same code within its window is rejected. Optional organisation-wide enforcement. |
| Password policy | Min length (default 12, configurable 12–128), max 128, must not contain the username or e-mail local part, must differ from the current password. |
| Forced flows | `must_change_password` (new users, admin resets) and `mfa_required` put the session into a **restricted** state. Only `/auth/me`, `/auth/password`, `/auth/mfa/*` and `/auth/logout` are allowed until the requirement is satisfied. |
| Bootstrap | No default credentials exist. The first Super Admin is created with `vexora create-superadmin` (password from interactive prompt or stdin). |

## 2. Login state machine

```mermaid
stateDiagram-v2
    [*] --> Credentials
    Credentials --> Rejected: invalid / locked / disabled (generic error)
    Credentials --> MfaChallenge: password OK, MFA enabled
    Credentials --> Session: password OK, no MFA
    MfaChallenge --> Session: valid TOTP
    MfaChallenge --> Rejected: 5 bad codes / 5 min expiry
    Session --> Restricted: must_change_password OR (mfa_required AND not enrolled)
    Restricted --> Session: requirement satisfied
    Session --> [*]: logout / idle / absolute expiry / revoked
```

A session created after the password step but before MFA has
`mfa_verified = false`. It is valid **only** for `POST /auth/mfa/verify` and
`POST /auth/logout`, and expires after 5 minutes.

## 3. Endpoints (`/api/v1/auth`)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/auth/providers` | none | Login methods: local, enabled SSO providers (`sso: [{key, display_name}]`) and whether self-service password reset is offered |
| POST | `/auth/login` | none | `{identifier, password, remember_me}` → `{status: authenticated \| mfa_required}` |
| POST | `/auth/mfa/verify` | pending session | `{code}`: a TOTP code or a recovery code (`XXXXX-XXXXX`) |
| POST | `/auth/password/forgot` | none | `{identifier}` → always 202 with the same message; rate limited per IP and per account |
| POST | `/auth/password/reset` | none | `{token, new_password}` → 204; rate limited per IP |
| GET | `/auth/sso/{key}/start?next=` | none | Redirects to the identity provider (state, nonce and PKCE in an encrypted cookie) |
| GET | `/auth/sso/{key}/callback` | none | Completes OIDC sign-in, then redirects to `next` (or `/login?mfa=1` / `/login?sso_error=<code>`) |
| POST | `/auth/logout` | session | Revokes the current session |
| GET | `/auth/me` | session (restricted ok) | Profile, roles, effective permissions, restrictions |
| POST | `/auth/password` | session (restricted ok) | Change own password (revokes other sessions) |
| POST | `/auth/mfa/setup` | session (restricted ok) | Generate pending TOTP secret → `otpauth://` URI |
| POST | `/auth/mfa/enable` | session (restricted ok) | Confirm with a valid code → returns 10 recovery codes (shown once) |
| GET | `/auth/mfa/recovery-codes` | session | `{remaining}` unused recovery codes |
| POST | `/auth/mfa/recovery-codes` | session | Password + code → a new set of 10 codes (old ones stop working) |
| POST | `/auth/mfa/disable` | session | Requires password + current code or a recovery code; blocked if MFA is organisation-mandatory |
| GET | `/auth/sessions` | session | Own active sessions |
| DELETE | `/auth/sessions/{id}` | session | Revoke one of own sessions |

## 4. Authorization

```python
@router.post("/users", dependencies=[Depends(require_permission("users.manage"))])
```

- `get_current_session` resolves the cookie and validates expiry, revocation,
  MFA state and user status. It also refreshes `last_seen_at` (at most once a
  minute, to avoid write amplification).
- `require_permission(*codes)` loads effective permissions (union over the
  user's *active* roles) and returns **403 `permission_denied`**. Each denial
  is written to the audit log.
- CSRF is verified in the same dependency for `POST/PUT/PATCH/DELETE`.
- Resource-level rules (escalation guards, see `04-rbac-permission-matrix.md`)
  live in services, because they depend on the target resource.

## 5. MFA recovery codes

- Enabling MFA returns **10 single-use recovery codes** (`XXXXX-XXXXX`, 31-symbol alphabet
  without look-alike characters, ~49 bits each). Only SHA-256 hashes are stored
  (`mfa_recovery_codes`); the codes are shown once (copy / download).
- A recovery code is accepted wherever the TOTP code is: sign-in, disabling MFA, regenerating
  codes. Use is audited (`auth.mfa_recovery_code_used`, with the number left). Codes are matched
  case-insensitively, with or without the dash, and consumed under a row lock.
- Regenerating replaces all codes. Disabling MFA or an administrator MFA reset deletes them.

## 6. Self-service password reset (e-mail)

- **Off by default.** Turned on under *Admin → General Settings → Self-service password reset*.
  It is offered on the login page only when all three are true: the setting is on, an enabled
  **e-mail notification channel** exists (the first one by name is used for account mail), and
  the **public URL** is set (Integrations → Notifications). The settings page says which is missing.
- `POST /auth/password/forgot` always answers the same 202 message, whether or not the account
  exists (no account enumeration); the work runs in the background so timing does not reveal it
  either. Only active, **local** accounts with a password get a mail; SSO accounts never do.
- The link is `{public_url}/login/reset#token=…`. The token sits in the URL fragment, so it is
  never sent to the server in a request line or logged by proxies; the page reads it and removes
  it from the address bar. Only its SHA-256 hash is stored (`password_reset_tokens`).
- Tokens are valid **30 minutes**, single use, and a new request invalidates older ones.
- A successful reset applies the password policy, clears a lockout and **revokes all sessions**.
  It does not bypass MFA: the user still needs their second factor at sign-in.

## 7. Single sign-on (OpenID Connect)

Administrators add providers under **Admin → Single Sign-On** (`settings.manage`; listing needs
`settings.read`). Any OIDC provider with discovery works: Keycloak, Microsoft Entra ID, Okta,
Google Workspace, Authentik, …

**SAML** is not implemented natively. SAML-only IdPs are connected through Keycloak (identity
brokering), which then signs users in to VEXORA with OIDC.

**Protocol** (`vexora/core/identity/oidc.py`, `sso.py`, `sso_router.py`):
- Authorization code flow with **PKCE (S256)**, `state` and `nonce`, kept in an encrypted,
  10-minute, HttpOnly cookie scoped to `/api/v1/auth/sso`. Client secret (optional, for
  confidential clients) is encrypted at rest and never returned by the API.
- The issuer must be **https**; discovery must return the same issuer and https endpoints;
  cloud metadata addresses are refused. Discovery is cached 10 minutes, JWKS until an unknown
  `kid` appears.
- ID token signatures are verified locally: RS256/384/512, PS256/384/512, ES256/384. `none`
  and HMAC algorithms are rejected; RSA keys must be ≥ 2048 bits. Claims checked: `iss`,
  `aud` (and `azp` with several audiences), `exp` / `iat` (120 s skew), `nonce`, `sub`.
- The redirect URI is `{public_url}/api/v1/auth/sso/{key}/callback` (shown on the provider card
  to register at the IdP).

**Accounts**
- A user is matched by the stored link (`user_identities`: provider + `sub`), then by e-mail
  (refused when the IdP sends no e-mail or says `email_verified: false`):
  - an existing SSO account with that e-mail is linked;
  - a **local** account is linked only if the provider has *Link local accounts with the same
    e-mail* on; linking removes the local password (audited `user.sso_link`). Otherwise sign-in is refused (`local_account`), so an IdP
    can never silently take over a local account;
  - otherwise a new account is created only with *Create accounts on first sign-in*.
- *Allowed e-mail domains* restrict who may sign in through a provider.
- Disabled VEXORA accounts cannot sign in through SSO.

**Roles**
- *Groups claim* (dotted path, e.g. `groups` or `realm_access.roles`) is mapped to VEXORA roles
  in an explicit mapping. With *Sync roles* on, the roles named in the mapping are granted or
  removed on every sign-in to match the groups; roles not in the mapping are left alone.
- **Super Admin cannot be mapped**; it is only granted inside VEXORA. A user who ends up with no
  role is refused (`no_role`). Role changes are audited (`user.roles_update`).

**MFA**
- VEXORA MFA still applies to SSO users (organisation-mandatory MFA included), unless the
  provider has *Accept the provider's MFA* on **and** the ID token asserts MFA (`amr` contains
  `mfa`/`otp`/`hwk`/`swk`/…, or an MFA `acr`). Such sessions are marked `auth_method = sso_mfa`
  and are not forced into MFA enrolment.

**Provider lifecycle**
- A new provider starts disabled. Enabling it requires a passing *Test connection*
  (discovery + JWKS). The key is immutable. An enabled provider cannot be deleted.

**Limitations**
- SSO users have no VEXORA password, so they cannot disable their own VEXORA MFA or regenerate
  recovery codes themselves (both need the password); an administrator can reset their MFA.
- Deleting a provider leaves its users without a sign-in method until an administrator sets
  a password for them (Users → Reset password).
- No single logout (signing out of VEXORA does not sign out of the IdP), no SCIM provisioning.

## 8. Not implemented

| Item | Status |
|---|---|
| Native SAML | Use Keycloak brokering (OIDC) |
| WebAuthn / passkeys | Not planned yet |
| SCIM provisioning, single logout | Not planned yet |

## 9. Audit events

| Action | Category |
|---|---|
| `auth.login` (success / failure with reason code) · `auth.mfa_verify` · `auth.logout` · `auth.lockout` | authentication |
| `auth.password_change` · `auth.mfa_enable` · `auth.mfa_disable` · `auth.mfa_recovery_code_used` · `auth.mfa_recovery_regenerate` · `session.revoke` | authentication |
| `auth.password_reset_request` · `auth.password_reset` · `auth.sso_login` (success / failure with reason code) | authentication |
| `identity_provider.create` · `.update` · `.enable` · `.disable` · `.delete` · `user.sso_link` | configuration / user_management |
| `user.create` · `user.update` · `user.disable` · `user.enable` · `user.roles_update` · `user.password_reset` · `user.mfa_reset` · `user.unlock` · `user.sessions_revoke` | user_management |
| `role.create` · `role.update` · `role.delete` · `role.clone` | role_management |
| `settings.update` (before/after) | configuration |
| `access.denied` | authorization |

The failure reason (`unknown_user`, `bad_password`, `locked`, `disabled`) is
recorded **in the audit log only**, never in the HTTP response.
