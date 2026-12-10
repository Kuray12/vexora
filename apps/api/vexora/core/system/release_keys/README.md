# Trusted release keys

Every `*.pub` file here holds one **Ed25519 public key** (base64, raw 32 bytes) that this
build trusts to sign VEXORA releases. Keys ship inside the image, so a client cannot be
pointed at an unsigned or foreign release by changing the feed URL.

- Generate the Clarus-IT release key once, offline:
  `uv run python ../../release/release.py keygen --out <vault-path>`; commit only the
  printed public key here as `clarus-it-<year>.pub`. Never commit the private key.
- Key rotation: add the new public key, release one version signed with the old key that
  contains both, then sign with the new key and remove the old file in a later release.
- Lab / test installations can add keys with `VEXORA_UPDATE_TRUSTED_KEYS` (comma separated).
