"""Symmetric encryption for secrets stored in the database (e.g. TOTP seeds).

The Fernet key is derived from ``VEXORA_SECRET_KEY`` with HKDF and a
purpose-specific ``info`` label, so different secret classes never share a key.

Rotation: put the old secret in ``VEXORA_PREVIOUS_SECRET_KEYS`` and the new one in
``VEXORA_SECRET_KEY``. Decryption tries every key in the ring; encryption always uses
the current key. ``vexora reencrypt`` rewrites stored ciphertexts with the current key,
after which the previous key can be removed.
"""

from __future__ import annotations

import base64
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from vexora.config import get_settings


class DecryptionError(Exception):
    pass


def _derive(master: bytes, purpose: str) -> Fernet:
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=b"vexora-at-rest-v1", info=purpose.encode()
    ).derive(master)
    return Fernet(base64.urlsafe_b64encode(key))


@lru_cache
def _fernet(purpose: str) -> MultiFernet:
    return MultiFernet([_derive(m, purpose) for m in get_settings().secret_keyring()])


def rotate(ciphertext: str, *, purpose: str) -> str:
    """Re-encrypt with the current key (decrypting with any key in the ring)."""
    try:
        return _fernet(purpose).rotate(ciphertext.encode()).decode()
    except InvalidToken as exc:
        raise DecryptionError("unable to decrypt stored secret with any configured key") from exc


def needs_rotation(ciphertext: str, *, purpose: str) -> bool:
    try:
        _derive(get_settings().secret_keyring()[0], purpose).decrypt(ciphertext.encode())
        return False
    except InvalidToken:
        return True


def encrypt(plaintext: str, *, purpose: str) -> str:
    return _fernet(purpose).encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str, *, purpose: str) -> str:
    try:
        return _fernet(purpose).decrypt(ciphertext.encode()).decode()
    except InvalidToken as exc:  # wrong key or tampered value
        raise DecryptionError("unable to decrypt stored secret") from exc
