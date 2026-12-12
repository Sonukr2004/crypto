"""SecureVault: confidential cloud file storage and sharing."""

from .client import ApiError, SecureVaultClient, SecureVaultError
from .crypto import (
    CryptoError,
    IntegrityError,
    decrypt_file,
    decrypt_metadata,
    encrypt_file,
    encrypt_metadata,
    wrap_dek,
    unwrap_dek,
)

__all__ = [
    "SecureVaultClient",
    "SecureVaultError",
    "ApiError",
    "CryptoError",
    "IntegrityError",
    "encrypt_file",
    "decrypt_file",
    "encrypt_metadata",
    "decrypt_metadata",
    "wrap_dek",
    "unwrap_dek",
]

__version__ = "1.0.0"
