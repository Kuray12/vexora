"""OpenID Connect relying party: discovery, authorization code + PKCE, ID token validation.

Only what VEXORA needs, with no extra dependency: the ID token signature is verified with
``cryptography`` (RS256/384/512, PS256/384/512, ES256/384). ``none`` and HMAC algorithms are
always refused, so a token can never be validated with a key the client chooses.

Every request goes to the administrator-configured issuer over https with certificate
verification; link-local and cloud metadata addresses are refused (``netguard``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from vexora.core.security import netguard

TIMEOUT = 10.0
CACHE_SECONDS = 600
CLOCK_SKEW = 120
MFA_AMR = frozenset({"mfa", "otp", "hwk", "swk", "fido", "sms", "tel", "face", "fpt", "pop"})
# ``acr`` values that mean "multi-factor" by specification or well-known vendor convention. They
# are compared exactly (never by substring: "nomfa" or "mfa-optional" must not count). A
# provider can add its own values (``mfa_acr_values`` on the provider, e.g. a Keycloak LoA).
DEFAULT_MFA_ACR = frozenset(
    {
        "mfa",
        "http://schemas.openid.net/pape/policies/2007/06/multi-factor",
        "http://schemas.openid.net/pape/policies/2007/06/multi-factor-physical",
        "phr",
        "phrh",
        "urn:okta:loa:2fa:any",
    }
)
_transport: httpx.AsyncBaseTransport | None = None  # tests only

_HASH = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_EC_CURVE = {"ES256": ("P-256", ec.SECP256R1, 32), "ES384": ("P-384", ec.SECP384R1, 48)}
ALLOWED_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"})


class OidcError(Exception):
    """A sign-in or configuration problem. The message is safe to show to an administrator."""


@dataclass
class Identity:
    subject: str
    email: str | None
    email_verified: bool | None
    full_name: str | None
    username: str | None
    groups: list[str] = field(default_factory=list)
    mfa: bool = False


def b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def check_issuer_url(issuer: str) -> str:
    """Validate the issuer text (https, no credentials, no metadata address)."""
    issuer = issuer.strip()
    parts = urlsplit(issuer)
    if parts.scheme != "https" or not parts.hostname:
        raise OidcError("the issuer must be an https:// URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise OidcError("the issuer URL cannot contain credentials, a query or a fragment")
    try:
        netguard.literal_check_not_metadata(issuer)
    except netguard.UnsafeDestination as exc:
        raise OidcError(str(exc)) from exc
    return issuer.rstrip("/")


def _same_origin_https(url: Any, what: str) -> str:
    if not isinstance(url, str) or urlsplit(url).scheme != "https":
        raise OidcError(f"the provider's {what} is not an https URL")
    return url


# --------------------------------------------------------------------------- http + caches

_discovery: dict[str, tuple[float, dict[str, Any]]] = {}
_jwks: dict[str, tuple[float, list[dict[str, Any]]]] = {}


def clear_caches() -> None:
    _discovery.clear()
    _jwks.clear()


async def _get_json(url: str, headers: dict[str, str] | None = None) -> Any:
    try:
        await netguard.check_not_metadata(url)
    except netguard.UnsafeDestination as exc:
        raise OidcError(str(exc)) from exc
    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT, follow_redirects=False, transport=_transport
        ) as http:
            r = await http.get(url, headers={"Accept": "application/json", **(headers or {})})
    except httpx.HTTPError as exc:
        raise OidcError(f"cannot reach {urlsplit(url).hostname}: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise OidcError(f"{urlsplit(url).hostname} answered HTTP {r.status_code}")
    try:
        return r.json()
    except ValueError as exc:
        raise OidcError(f"{urlsplit(url).hostname} did not return JSON") from exc


async def discover(issuer: str, *, fresh: bool = False) -> dict[str, Any]:
    issuer = check_issuer_url(issuer)
    hit = _discovery.get(issuer)
    if hit and not fresh and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    doc = await _get_json(f"{issuer}/.well-known/openid-configuration")
    if not isinstance(doc, dict):
        raise OidcError("the discovery document is not a JSON object")
    if str(doc.get("issuer") or "").rstrip("/") != issuer:
        raise OidcError(
            f"the discovery document names issuer {doc.get('issuer')!r}, not {issuer!r}"
        )
    for k, what in (
        ("authorization_endpoint", "authorization endpoint"),
        ("token_endpoint", "token endpoint"),
        ("jwks_uri", "key set (jwks_uri)"),
    ):
        _same_origin_https(doc.get(k), what)
    if doc.get("userinfo_endpoint") is not None:
        _same_origin_https(doc["userinfo_endpoint"], "userinfo endpoint")
    _discovery[issuer] = (time.monotonic(), doc)
    return doc


async def _keys(jwks_uri: str, *, fresh: bool = False) -> list[dict[str, Any]]:
    hit = _jwks.get(jwks_uri)
    if hit and not fresh and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    doc = await _get_json(jwks_uri)
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise OidcError("the provider's key set has no keys")
    _jwks[jwks_uri] = (time.monotonic(), keys)
    return keys


# --------------------------------------------------------------------------- JWS


def _int(b64: str) -> int:
    return int.from_bytes(b64url_decode(b64), "big")


def _verify_signature(alg: str, jwk: dict[str, Any], signing_input: bytes, sig: bytes) -> None:
    h = _HASH[alg[2:]]()
    if alg.startswith(("RS", "PS")):
        if jwk.get("kty") != "RSA":
            raise OidcError("the signing key is not an RSA key")
        pub = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
        if pub.key_size < 2048:
            raise OidcError("the provider's RSA key is shorter than 2048 bits")
        pad = (
            padding.PKCS1v15()
            if alg.startswith("RS")
            else padding.PSS(mgf=padding.MGF1(h), salt_length=h.digest_size)
        )
        pub.verify(sig, signing_input, pad, h)
        return
    crv, curve, size = _EC_CURVE[alg]
    if jwk.get("kty") != "EC" or jwk.get("crv") != crv:
        raise OidcError(f"the signing key is not an EC {crv} key")
    if len(sig) != 2 * size:
        raise InvalidSignature()
    pub_ec = ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), curve()).public_key()
    der = encode_dss_signature(int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big"))
    pub_ec.verify(der, signing_input, ec.ECDSA(h))


def decode_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    parts = token.split(".")
    if len(parts) != 3:
        raise OidcError("the ID token is not a signed JWT")
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
        sig = b64url_decode(parts[2])
    except (ValueError, json.JSONDecodeError) as exc:
        raise OidcError("the ID token is malformed") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OidcError("the ID token is malformed")
    return header, claims, f"{parts[0]}.{parts[1]}".encode(), sig


async def verify_id_token(
    token: str, *, issuer: str, client_id: str, nonce: str, jwks_uri: str
) -> dict[str, Any]:
    header, claims, signing_input, sig = decode_unverified(token)
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:
        raise OidcError(f"ID token algorithm {alg!r} is not accepted")
    kid = header.get("kid")

    def pick(keys: list[dict[str, Any]]) -> dict[str, Any] | None:
        usable = [k for k in keys if k.get("use", "sig") == "sig" and k.get("alg") in (None, alg)]
        if kid is not None:
            usable = [k for k in usable if k.get("kid") == kid]
        return usable[0] if len(usable) == 1 else None

    jwk = pick(await _keys(jwks_uri))
    if jwk is None:  # the provider may have rotated its keys
        jwk = pick(await _keys(jwks_uri, fresh=True))
    if jwk is None:
        raise OidcError("no matching signing key in the provider's key set")
    try:
        _verify_signature(alg, jwk, signing_input, sig)
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise OidcError("the ID token signature is invalid") from exc

    now = time.time()
    if str(claims.get("iss") or "").rstrip("/") != issuer.rstrip("/"):
        raise OidcError("the ID token was issued by another issuer")
    aud = claims.get("aud")
    audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if client_id not in audiences:
        raise OidcError("the ID token is not meant for this client")
    if len(audiences) > 1 and claims.get("azp") != client_id:
        raise OidcError("the ID token's authorized party is not this client")
    exp, iat = claims.get("exp"), claims.get("iat")
    if not isinstance(exp, int | float) or exp < now - CLOCK_SKEW:
        raise OidcError("the ID token has expired")
    if isinstance(iat, int | float) and iat > now + CLOCK_SKEW:
        raise OidcError("the ID token was issued in the future (check the server clocks)")
    if not secrets.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise OidcError("the ID token nonce does not match this sign-in")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise OidcError("the ID token has no subject")
    return claims


# --------------------------------------------------------------------------- flow


def authorize_url(
    doc: dict[str, Any],
    *,
    client_id: str,
    redirect_uri: str,
    scopes: str,
    state: str,
    nonce: str,
    challenge: str,
) -> str:
    query = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "scope": scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    base = doc["authorization_endpoint"]
    return f"{base}{'&' if '?' in base else '?'}{query}"


async def exchange_code(
    doc: dict[str, Any],
    *,
    code: str,
    redirect_uri: str,
    client_id: str,
    client_secret: str | None,
    verifier: str,
) -> dict[str, Any]:
    url = doc["token_endpoint"]
    try:
        await netguard.check_not_metadata(url)
    except netguard.UnsafeDestination as exc:
        raise OidcError(str(exc)) from exc
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": verifier,
    }
    if client_secret:
        form["client_secret"] = client_secret
    try:
        async with httpx.AsyncClient(
            timeout=TIMEOUT, follow_redirects=False, transport=_transport
        ) as http:
            r = await http.post(url, data=form, headers={"Accept": "application/json"})
    except httpx.HTTPError as exc:
        raise OidcError(f"cannot reach the token endpoint: {type(exc).__name__}") from exc
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code != 200 or not isinstance(body, dict) or "id_token" not in body:
        err = body.get("error") if isinstance(body, dict) else None
        raise OidcError(
            f"the token endpoint refused the code (HTTP {r.status_code}"
            + (f", {str(err)[:60]}" if err else "")
            + ")"
        )
    return body


async def userinfo(doc: dict[str, Any], access_token: str) -> dict[str, Any]:
    url = doc.get("userinfo_endpoint")
    if not url or not access_token:
        return {}
    data = await _get_json(url, headers={"Authorization": f"Bearer {access_token}"})
    return data if isinstance(data, dict) else {}


def claim_path(claims: dict[str, Any], path: str) -> Any:
    cur: Any = claims
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def asserts_mfa(claims: dict[str, Any], mfa_acr_values: frozenset[str] = frozenset()) -> bool:
    """MFA when ``amr`` lists a multi-factor method, or ``acr`` is exactly an MFA value."""
    amr = claims.get("amr")
    if isinstance(amr, list) and any(str(a).lower() in MFA_AMR for a in amr):
        return True
    acr = claims.get("acr")
    return isinstance(acr, str) and acr in (DEFAULT_MFA_ACR | mfa_acr_values)


def identity_from(
    claims: dict[str, Any],
    extra: dict[str, Any],
    group_claim: str,
    mfa_acr_values: frozenset[str] = frozenset(),
) -> Identity:
    merged = {**extra, **claims}  # the signed ID token wins over userinfo
    if extra.get("sub") not in (None, claims["sub"]):
        raise OidcError("userinfo belongs to another subject")
    raw_groups = claim_path(merged, group_claim) if group_claim else None
    groups = (
        [str(g) for g in raw_groups if isinstance(g, str | int)][:500]
        if isinstance(raw_groups, list)
        else [raw_groups]
        if isinstance(raw_groups, str)
        else []
    )
    mfa = asserts_mfa(claims, mfa_acr_values)  # from the signed ID token only
    email = merged.get("email") or merged.get("upn") or None
    ev = merged.get("email_verified")
    return Identity(
        subject=claims["sub"],
        email=str(email).strip().lower()[:320] if email else None,
        email_verified=ev if isinstance(ev, bool) else None,
        full_name=(str(merged.get("name") or "").strip() or None),
        username=(str(merged.get("preferred_username") or "").strip() or None),
        groups=groups,
        mfa=mfa,
    )
