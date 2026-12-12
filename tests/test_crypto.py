import os

import pytest

from securevault import crypto
from securevault.keys import create_account, unlock_identity

ITER = 1200
PASSWORD = "correct horse battery staple"


@pytest.fixture()
def account():
    return create_account(PASSWORD, iterations=ITER)


def test_account_unlocks_with_password(account):
    assert len(account.salt) == crypto.SALT_SIZE
    identity = unlock_identity(
        PASSWORD,
        crypto.b64e(account.salt),
        crypto.b64e(account.wrapped_private_key),
        ITER,
    )
    assert identity.public_der() == account.identity.public_der()


def test_account_rejects_wrong_password(account):
    with pytest.raises(crypto.IntegrityError):
        unlock_identity(
            "wrong password",
            crypto.b64e(account.salt),
            crypto.b64e(account.wrapped_private_key),
            ITER,
        )


def test_identity_der_roundtrip(account):
    ident = crypto.Identity.from_private_der(account.identity.private_der())
    assert ident.public_der() == account.identity.public_der()
    assert len(account.identity.public_der()) > 60


def test_dek_wrap_is_recipient_specific(account):
    other = create_account("another password", iterations=ITER)
    dek = os.urandom(32)
    wrapped = crypto.wrap_dek(dek, account.identity.public_der())
    assert crypto.unwrap_dek(wrapped, account.identity) == dek
    with pytest.raises(crypto.IntegrityError):
        crypto.unwrap_dek(wrapped, other.identity)


def test_dek_wrap_rejects_tampering(account):
    dek = os.urandom(32)
    wrapped = bytearray(crypto.wrap_dek(dek, account.identity.public_der()))
    wrapped[-1] ^= 0x01
    with pytest.raises(crypto.IntegrityError):
        crypto.unwrap_dek(bytes(wrapped), account.identity)


def test_file_roundtrip_multichunk(monkeypatch):
    monkeypatch.setattr(crypto, "CHUNK_SIZE", 64)
    dek = os.urandom(32)
    file_id = "a" * 32
    payload = os.urandom(64 * 3 + 17)
    blob = crypto.encrypt_file(payload, dek, file_id)
    assert blob.startswith(crypto.MAGIC)
    assert crypto.decrypt_file(blob, dek, file_id) == payload


def test_empty_file_roundtrip():
    dek = os.urandom(32)
    blob = crypto.encrypt_file(b"", dek, "b" * 32)
    assert crypto.decrypt_file(blob, dek, "b" * 32) == b""


def test_file_detects_corruption():
    dek = os.urandom(32)
    file_id = "c" * 32
    blob = bytearray(crypto.encrypt_file(b"attack at dawn" * 10, dek, file_id))
    blob[-1] ^= 0x01
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt_file(bytes(blob), dek, file_id)


def test_file_is_bound_to_its_id():
    dek = os.urandom(32)
    blob = crypto.encrypt_file(b"secret data", dek, "d" * 32)
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt_file(blob, dek, "e" * 32)


def test_wrong_dek_fails():
    file_id = "f" * 32
    blob = crypto.encrypt_file(b"secret data", os.urandom(32), file_id)
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt_file(blob, os.urandom(32), file_id)


def test_metadata_roundtrip():
    dek = os.urandom(32)
    meta = {"name": "Q3 report.pdf", "size": 1234, "mime": "application/pdf"}
    blob = crypto.encrypt_metadata(meta, dek)
    assert b"Q3 report" not in blob
    assert crypto.decrypt_metadata(blob, dek) == meta


def test_metadata_tamper():
    dek = os.urandom(32)
    blob = bytearray(crypto.encrypt_metadata({"name": "x"}, dek))
    blob[-2] ^= 0x10
    with pytest.raises(crypto.IntegrityError):
        crypto.decrypt_metadata(bytes(blob), dek)


def test_proof_is_deterministic_per_challenge(account):
    proof_a = crypto.make_proof(account.verifier, "nonce-a")
    proof_b = crypto.make_proof(account.verifier, "nonce-a")
    proof_c = crypto.make_proof(account.verifier, "nonce-b")
    assert proof_a == proof_b
    assert proof_a != proof_c
    assert len(proof_a) == 64


def test_derived_keys_are_domain_separated(account):
    assert account.kek != account.verifier
    assert len(account.kek) == 32
    assert len(account.verifier) == 32


def test_password_is_salted():
    a = create_account(PASSWORD, iterations=ITER)
    b = create_account(PASSWORD, iterations=ITER)
    assert a.salt != b.salt
    assert a.master != b.master
    assert a.verifier != b.verifier
    assert a.wrapped_private_key != b.wrapped_private_key


def test_base64_validation():
    with pytest.raises(crypto.CryptoError):
        crypto.b64d("not base64!!!")
    raw = os.urandom(32)
    assert crypto.b64d(crypto.b64e(raw)) == raw
