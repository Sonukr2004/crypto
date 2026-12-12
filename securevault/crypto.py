"""Cross-platform cryptographic core for SecureVault.

Every operation in this module is mirrored byte-for-byte by the browser
client in ``securevault/web/crypto.mjs``.  That is deliberate: the server
only receives ciphertext, and the same protocol is used by the Python SDK,
the CLI and the web UI.

Primitives
----------
* PBKDF2-HMAC-SHA256 (600k iterations by default) for password stretching
* HKDF-SHA256 for domain-separated sub-keys
* P-256 ECDH (ephemeral-static) + HKDF + AES-256-GCM for DEK wrapping (ECIES)
* AES-256-GCM for file, metadata and private-key encryption
* Per-file random 256-bit data encryption key (DEK)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Protocol constants (must match web/crypto.mjs)
# ---------------------------------------------------------------------------
MAGIC = b"SVLT1"
CHUNK_SIZE = 1024 * 1024  # 1 MiB
SALT_SIZE = 16
DEK_SIZE = 32
NONCE_SIZE = 12
DEFAULT_PBKDF2_ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 5_000_000
MIN_PBKDF2_ITERATIONS = 1_000

AAD_IDENTITY = b"securevault-identity"
AAD_DEK = b"securevault-dek"
AAD_META = b"securevault-metadata"
AAD_LINK = b"securevault-link"
INFO_KEK = b"securevault-kek"
INFO_VERIFIER = b"securevault-verifier"
INFO_WRAP = b"securevault-dek-wrap"


class CryptoError(Exception):
    """Base error for all cryptographic failures."""


class IntegrityError(CryptoError):
    """Raised when authenticated encryption detects tampering."""


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("invalid base64 value") from exc


def b64u(data: bytes) -> str:
    """URL-safe base64 without padding, for share-link fragments."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64ud(value: str) -> bytes:
    value = value.strip()
    value += "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("invalid base64url value") from exc


def _b64d_any(value: str) -> bytes:
    """Decode base64 that may be missing padding."""
    value = value.strip()
    value += "=" * (-len(value) % 4)
    try:
        return base64.b64decode(value, validate=False)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("invalid base64 value") from exc


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------
def default_iterations() -> int:
    return int(os.environ.get("SV_PBKDF2_ITERATIONS", str(DEFAULT_PBKDF2_ITERATIONS)))


def derive_master(password: str, salt: bytes, iterations: int) -> bytes:
    if not (MIN_PBKDF2_ITERATIONS <= iterations <= MAX_PBKDF2_ITERATIONS):
        raise ValueError("unsupported PBKDF2 iteration count")
    if len(salt) < SALT_SIZE:
        raise ValueError("salt is too short")
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )


def hkdf_sha256(ikm: bytes, info: bytes, salt: bytes = b"", length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=salt, info=info
    ).derive(ikm)


def derive_kek(master: bytes) -> bytes:
    return hkdf_sha256(master, INFO_KEK)


def derive_verifier(master: bytes) -> bytes:
    return hkdf_sha256(master, INFO_VERIFIER)


def make_proof(verifier: bytes, nonce: str) -> str:
    """Challenge-response proof that the client knows the password."""
    return hmac.new(verifier, nonce.encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------------------
# Identity keys (P-256 ECDH)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Identity:
    private_key: ec.EllipticCurvePrivateKey

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        return self.private_key.public_key()

    def private_der(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def public_der(self) -> bytes:
        return self.public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @classmethod
    def generate(cls) -> "Identity":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_private_der(cls, der: bytes) -> "Identity":
        try:
            key = serialization.load_der_private_key(der, password=None)
        except Exception as exc:  # noqa: BLE001
            raise CryptoError("invalid identity private key") from exc
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise CryptoError("identity key must be an EC key")
        return cls(key)


def generate_identity() -> Identity:
    return Identity.generate()


def load_public_key(der: bytes) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_der_public_key(der)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("invalid public key") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise CryptoError("public key must be an EC key")
    return key


# ---------------------------------------------------------------------------
# Private-key wrapping (password -> KEK -> AES-GCM)
# ---------------------------------------------------------------------------
def encrypt_private_key(private_der: bytes, kek: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(kek).encrypt(nonce, private_der, AAD_IDENTITY)
    return nonce + ciphertext


def decrypt_private_key(blob: bytes, kek: bytes) -> Identity:
    if len(blob) <= NONCE_SIZE:
        raise CryptoError("identity blob is truncated")
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        private_der = AESGCM(kek).decrypt(nonce, ciphertext, AAD_IDENTITY)
    except InvalidTag as exc:
        raise IntegrityError("wrong password or corrupted identity blob") from exc
    return Identity.from_private_der(private_der)


# ---------------------------------------------------------------------------
# DEK wrapping (ECIES: ephemeral P-256 -> HKDF -> AES-GCM)
# ---------------------------------------------------------------------------
def wrap_dek(dek: bytes, recipient_public_der: bytes) -> bytes:
    if len(dek) != DEK_SIZE:
        raise CryptoError("DEK must be 32 bytes")
    recipient = load_public_key(recipient_public_der)
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    shared = ephemeral.exchange(ec.ECDH(), recipient)
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    wrap_key = hkdf_sha256(shared, INFO_WRAP, salt=ephemeral_public)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(wrap_key).encrypt(nonce, dek, AAD_DEK)
    return struct.pack(">H", len(ephemeral_public)) + ephemeral_public + nonce + ciphertext


def unwrap_dek(wrapped: bytes, identity: Identity) -> bytes:
    if len(wrapped) < 2 + NONCE_SIZE + 16:
        raise CryptoError("wrapped DEK is truncated")
    (ephemeral_len,) = struct.unpack(">H", wrapped[:2])
    end = 2 + ephemeral_len
    if len(wrapped) < end + NONCE_SIZE + 16:
        raise CryptoError("wrapped DEK is truncated")
    ephemeral_public = wrapped[2:end]
    nonce = wrapped[end : end + NONCE_SIZE]
    ciphertext = wrapped[end + NONCE_SIZE :]

    ephemeral_key = load_public_key(ephemeral_public)
    try:
        shared = identity.private_key.exchange(ec.ECDH(), ephemeral_key)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("key agreement failed") from exc
    wrap_key = hkdf_sha256(shared, INFO_WRAP, salt=ephemeral_public)
    try:
        dek = AESGCM(wrap_key).decrypt(nonce, ciphertext, AAD_DEK)
    except InvalidTag as exc:
        raise IntegrityError("wrapped DEK was not encrypted for this identity") from exc
    if len(dek) != DEK_SIZE:
        raise CryptoError("unwrapped DEK has an invalid length")
    return dek


# ---------------------------------------------------------------------------
# Link wrapping: seal a DEK with a random link key (kept in the URL fragment)
# ---------------------------------------------------------------------------
def link_aad(file_id: str) -> bytes:
    return AAD_LINK + b"|" + file_id.encode("utf-8")


def seal_with_key(data: bytes, key: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise CryptoError("link key must be 32 bytes")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return nonce + ciphertext


def open_with_key(blob: bytes, key: bytes, aad: bytes) -> bytes:
    if len(key) != 32:
        raise CryptoError("link key must be 32 bytes")
    if len(blob) <= NONCE_SIZE:
        raise CryptoError("sealed value is truncated")
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError("could not open sealed value") from exc


# ---------------------------------------------------------------------------
# Chunked file encryption
# ---------------------------------------------------------------------------
def _chunk_aad(file_id: str, index: int, total: int) -> bytes:
    return file_id.encode("utf-8") + b"|" + struct.pack(">II", index, total)


def encrypt_file(data: bytes, dek: bytes, file_id: str) -> bytes:
    if len(dek) != DEK_SIZE:
        raise CryptoError("DEK must be 32 bytes")
    aead = AESGCM(dek)
    total = max(1, (len(data) + CHUNK_SIZE - 1) // CHUNK_SIZE)
    out = bytearray(MAGIC)
    out += struct.pack(">I", total)
    for index in range(total):
        chunk = data[index * CHUNK_SIZE : (index + 1) * CHUNK_SIZE]
        nonce = os.urandom(NONCE_SIZE)
        ciphertext = aead.encrypt(
            nonce, bytes(chunk), _chunk_aad(file_id, index, total)
        )
        out += struct.pack(">I", len(ciphertext))
        out += nonce
        out += ciphertext
    return bytes(out)


def decrypt_file(blob: bytes, dek: bytes, file_id: str) -> bytes:
    if len(dek) != DEK_SIZE:
        raise CryptoError("DEK must be 32 bytes")
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 4:
        raise CryptoError("not a SecureVault file")
    offset = len(MAGIC)
    (total,) = struct.unpack(">I", blob[offset : offset + 4])
    offset += 4
    if total == 0 or total > (1 << 24):
        raise CryptoError("invalid chunk count")
    aead = AESGCM(dek)
    output = bytearray()
    for index in range(total):
        if len(blob) < offset + 4:
            raise IntegrityError("truncated file")
        (length,) = struct.unpack(">I", blob[offset : offset + 4])
        offset += 4
        if len(blob) < offset + NONCE_SIZE + length:
            raise IntegrityError("truncated chunk")
        nonce = blob[offset : offset + NONCE_SIZE]
        offset += NONCE_SIZE
        ciphertext = blob[offset : offset + length]
        offset += length
        try:
            output += aead.decrypt(nonce, ciphertext, _chunk_aad(file_id, index, total))
        except InvalidTag as exc:
            raise IntegrityError("file failed integrity check") from exc
    if offset != len(blob):
        raise IntegrityError("unexpected trailing data")
    return bytes(output)


# ---------------------------------------------------------------------------
# Metadata encryption (name, size, mime)
# ---------------------------------------------------------------------------
def encrypt_metadata(metadata: dict, dek: bytes) -> bytes:
    raw = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(dek).encrypt(nonce, raw, AAD_META)
    return nonce + ciphertext


def decrypt_metadata(blob: bytes, dek: bytes) -> dict:
    if len(blob) <= NONCE_SIZE:
        raise CryptoError("metadata blob is truncated")
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        raw = AESGCM(dek).decrypt(nonce, ciphertext, AAD_META)
    except InvalidTag as exc:
        raise IntegrityError("metadata failed integrity check") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CryptoError("metadata is not valid JSON") from exc


def ciphertext_digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()
