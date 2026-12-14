"""Unit tests for security primitives (no database)."""

from __future__ import annotations

import time

import pyotp

from vexora.api.context import _is_trusted
from vexora.core.audit.service import _scrub
from vexora.core.identity.auth_service import _match_totp_step
from vexora.core.identity.user_service import generate_temporary_password
from vexora.core.security import crypto, passwords
from vexora.core.security.tokens import hash_token, tokens_match


def test_password_hash_roundtrip_and_argon2id() -> None:
    h = passwords.hash_password("Some-Long-Passphrase-1")
    assert h.startswith("$argon2id$")
    assert passwords.verify_password(h, "Some-Long-Passphrase-1")
    assert not passwords.verify_password(h, "wrong")
    assert not passwords.verify_password(None, "anything")
    assert not passwords.verify_password("not-a-hash", "x")


def test_password_policy() -> None:
    pol = passwords.PasswordPolicy(min_length=12)
    assert passwords.validate_password("short", pol, username="alice", email="a@x.io")
    assert passwords.validate_password(
        "alice-is-long-enough", pol, username="alice", email="a@x.io"
    )
    assert passwords.validate_password(
        "bobsmith-long-pass", pol, username="x9", email="bobsmith@x.io"
    )
    assert passwords.validate_password(" padded-password ", pol, username="zz", email="q@x.io")
    assert not passwords.validate_password(
        "Correct-Horse-Battery-9", pol, username="alice", email="a@x.io"
    )


def test_tokens() -> None:
    assert tokens_match("abc", hash_token("abc"))
    assert not tokens_match("abd", hash_token("abc"))
    assert not tokens_match(None, hash_token("abc"))
    assert not tokens_match("abc", None)


def test_encryption_is_purpose_bound() -> None:
    ct = crypto.encrypt("seed", purpose="a")
    assert crypto.decrypt(ct, purpose="a") == "seed"
    try:
        crypto.decrypt(ct, purpose="b")
    except crypto.DecryptionError:
        pass
    else:
        raise AssertionError("ciphertext decrypted under the wrong purpose key")


def test_totp_window() -> None:
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    now = time.time()
    assert _match_totp_step(secret, totp.at(now), now) == int(now // 30)
    assert _match_totp_step(secret, totp.at(now - 30), now) is not None
    assert _match_totp_step(secret, totp.at(now - 120), now) is None
    assert _match_totp_step(secret, "abcdef", now) is None
    assert _match_totp_step(secret, "12345", now) is None


def test_audit_scrubs_secrets() -> None:
    out = _scrub({"password": "x", "nested": {"token": "y", "ok": 1}, "list": [{"code": "1"}]})
    assert out == {
        "password": "[redacted]",
        "nested": {"token": "[redacted]", "ok": 1},
        "list": [{"code": "[redacted]"}],
    }


def test_temporary_password_strength() -> None:
    pws = {generate_temporary_password() for _ in range(50)}
    assert len(pws) == 50
    for pw in pws:
        assert len(pw) == 20
        assert any(c.isupper() for c in pw) and any(c.islower() for c in pw)
        assert any(c.isdigit() for c in pw)


def test_trusted_proxy_matching() -> None:
    import ipaddress

    nets = [ipaddress.ip_network("10.0.0.0/8")]
    assert _is_trusted("10.1.2.3", nets)
    assert not _is_trusted("192.168.1.1", nets)
    assert not _is_trusted("garbage", nets)
