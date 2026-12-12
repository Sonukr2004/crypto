"""Account-level key hierarchy helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass

from .crypto import (
    SALT_SIZE,
    Identity,
    b64d,
    decrypt_private_key,
    derive_kek,
    derive_master,
    derive_verifier,
    default_iterations,
    encrypt_private_key,
    generate_identity,
)


@dataclass
class Account:
    """All key material derived from a password, in memory only."""

    salt: bytes
    iterations: int
    master: bytes
    kek: bytes
    verifier: bytes
    identity: Identity
    wrapped_private_key: bytes


def create_account(password: str, iterations: int | None = None) -> Account:
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    salt = os.urandom(SALT_SIZE)
    iterations = iterations or default_iterations()
    master = derive_master(password, salt, iterations)
    kek = derive_kek(master)
    verifier = derive_verifier(master)
    identity = generate_identity()
    wrapped = encrypt_private_key(identity.private_der(), kek)
    return Account(
        salt=salt,
        iterations=iterations,
        master=master,
        kek=kek,
        verifier=verifier,
        identity=identity,
        wrapped_private_key=wrapped,
    )


def unlock_identity(
    password: str,
    salt_b64: str,
    wrapped_private_key_b64: str,
    iterations: int,
) -> Identity:
    master = derive_master(password, b64d(salt_b64), iterations)
    kek = derive_kek(master)
    return decrypt_private_key(b64d(wrapped_private_key_b64), kek)
