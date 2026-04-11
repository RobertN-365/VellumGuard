"""
Cryptographic primitives for Sentinel.

Provides:
- BLAKE2b-256 hash chain support (GENESIS_HASH constant)
- Ed25519 key loading from environment variables
- Ed25519 key pair generation (for tests and keygen CLI)
- Record signing and signature verification
"""

from __future__ import annotations

import os
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel.exceptions import KeyLoadError
from sentinel.models import AuditRecord

# The parent_hash value used by the first (genesis) record in a new ledger.
# 64 hex characters = 32 zero bytes, matching the BLAKE2b-256 digest size.
GENESIS_HASH: Final[str] = "0" * 64


def load_private_key(env_var: str) -> Ed25519PrivateKey:
    """
    Load an Ed25519 private key from an environment variable.

    The environment variable must contain a hex-encoded 32-byte seed
    (64 hex characters). Generate one with: sentinel keygen

    Args:
        env_var: The name of the environment variable to read.

    Returns:
        An Ed25519PrivateKey ready for signing.

    Raises:
        KeyLoadError: If the variable is missing, empty, or not valid hex.
    """
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        raise KeyLoadError(env_var)
    try:
        seed_bytes = bytes.fromhex(raw)
    except ValueError:
        raise KeyLoadError(env_var) from None
    if len(seed_bytes) != 32:
        raise KeyLoadError(env_var)
    return Ed25519PrivateKey.from_private_bytes(seed_bytes)


def generate_key_pair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """
    Generate a fresh ephemeral Ed25519 key pair.

    Used by the 'sentinel keygen' CLI command and test fixtures.
    Never persists the private key to disk automatically.

    Returns:
        A tuple of (private_key, public_key).
    """
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def sign_record(record: AuditRecord, key: Ed25519PrivateKey) -> str:
    """
    Sign an AuditRecord's record_hash with the provided Ed25519 private key.

    The signature is computed over the UTF-8 encoded record_hash hex string.

    Args:
        record: The AuditRecord whose record_hash field will be signed.
                record_hash must be set before calling this function.
        key: The Ed25519 private key to sign with.

    Returns:
        The hex-encoded Ed25519 signature string.
    """
    signature_bytes = key.sign(record.record_hash.encode("utf-8"))
    return signature_bytes.hex()


def verify_signature(record: AuditRecord, key: Ed25519PublicKey) -> bool:
    """
    Verify the Ed25519 signature on an AuditRecord.

    Returns False (rather than raising) on any verification failure so that
    callers can decide how to handle invalid records.

    Args:
        record: The AuditRecord to verify.
        key: The Ed25519 public key corresponding to the signing key.

    Returns:
        True if the signature is valid; False otherwise.
    """
    try:
        key.verify(
            bytes.fromhex(record.signature),
            record.record_hash.encode("utf-8"),
        )
        return True
    except (InvalidSignature, ValueError):
        return False
