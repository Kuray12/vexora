"""Password hashing (Argon2id) and password policy."""

from __future__ import annotations

from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # argon2id with library defaults (>= OWASP minimums)

# Used to equalise timing when the account does not exist.
_DUMMY_HASH = _hasher.hash("vexora-timing-equaliser-not-a-credential")

MAX_PASSWORD_LENGTH = 128


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def burn_dummy_verify(password: str) -> None:
    """Spend the same CPU time as a real verify (user enumeration defence)."""
    verify_password(None, password)


@dataclass(frozen=True)
class PasswordPolicy:
    min_length: int = 12


def validate_password(
    password: str, policy: PasswordPolicy, *, username: str, email: str
) -> list[str]:
    """Return a list of human-readable policy violations (empty == valid)."""
    problems: list[str] = []
    if len(password) < policy.min_length:
        problems.append(f"Password must be at least {policy.min_length} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters.")
    lowered = password.lower()
    local_part = email.split("@", 1)[0].lower()
    for ident in {username.lower(), local_part}:
        if len(ident) >= 3 and ident in lowered:
            problems.append("Password must not contain your username or e-mail name.")
            break
    if password.strip() != password:
        problems.append("Password must not start or end with whitespace.")
    return problems
