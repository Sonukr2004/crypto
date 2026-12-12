"""Feature tests: public links, tamper detection, quota and admin inspector."""

import time

import pytest
from starlette.testclient import TestClient

from securevault.client import ApiError, SecureVaultClient
from securevault.crypto import CryptoError, IntegrityError
from securevault.server import create_app

ITER = 1200
ADMIN = {"X-Admin-Key": "demo-admin"}


@pytest.fixture()
def app(tmp_path):
    return create_app(tmp_path / "vault.db", tmp_path / "blobs")


@pytest.fixture()
def make_client(app):
    clients = []

    def factory():
        client = SecureVaultClient(
            "http://testserver", http_client=TestClient(app), kdf_iterations=ITER
        )
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.close()


def test_public_link_round_trip_without_account(app, make_client):
    alice = make_client()
    alice.register("linker", "linker-password")
    payload = b"public link payload \x00\x01"
    file_id = alice.upload(payload, name="share.txt", mime="text/plain")

    link = alice.create_link(file_id, ttl_seconds=3600)
    assert len(link["link_id"]) == 32
    assert link["url"].startswith("http://")

    anonymous = make_client()  # never logs in
    opened = anonymous.open_link(link["link_id"], link["key"])
    assert opened["data"] == payload
    assert opened["metadata"]["name"] == "share.txt"

    assert len(alice.list_links(file_id)) == 1
    alice.revoke_link(file_id, link["link_id"])
    with pytest.raises(ApiError) as exc:
        anonymous.open_link(link["link_id"], link["key"])
    assert exc.value.status == 404


def test_expired_link_is_gone(app, make_client):
    alice = make_client()
    alice.register("expiry", "expiry-password")
    file_id = alice.upload(b"soon gone", name="gone.txt")
    link = alice.create_link(file_id, ttl_seconds=60)

    with app.state.db._conn() as conn:  # noqa: SLF001 - test reaches into the store
        conn.execute(
            "UPDATE links SET expires_at=? WHERE link_id=?",
            (time.time() - 5, link["link_id"]),
        )

    anonymous = make_client()
    with pytest.raises(ApiError) as exc:
        anonymous.open_link(link["link_id"], link["key"])
    assert exc.value.status == 410


def test_tampered_ciphertext_fails_closed(app, make_client):
    alice = make_client()
    alice.register("tamperer", "tamper-password")
    file_id = alice.upload(b"authentic bytes that must not be forgeable", name="a.txt")

    admin = TestClient(app)
    assert admin.get("/api/admin/overview").status_code == 403
    result = admin.post(f"/api/admin/files/{file_id}/tamper", headers=ADMIN)
    assert result.status_code == 200
    assert result.json()["offset"] == 24

    with pytest.raises((IntegrityError, CryptoError, ApiError)):
        alice.download(file_id)


def test_admin_overview_and_plaintext_search(app, make_client):
    alice = make_client()
    alice.register("auditor", "auditor-password")
    file_id = alice.upload(b"the secret word is pineapple", name="secret.txt")

    admin = TestClient(app)
    overview = admin.get("/api/admin/overview", headers=ADMIN).json()
    assert overview["stats"]["files"] == 1
    assert overview["users"][0]["username"] == "auditor"
    assert "public_key" not in overview["users"][0]
    assert overview["files"][0]["file_id"] == file_id

    hit = admin.get("/api/admin/search?term=pineapple", headers=ADMIN).json()
    assert hit["matches"] == 0
    assert hit["blobs_scanned"] == 1


def test_quota_is_enforced(tmp_path, make_client):
    app = create_app(tmp_path / "q.db", tmp_path / "qblobs", quota_bytes=1024)
    client = SecureVaultClient(
        "http://testserver", http_client=TestClient(app), kdf_iterations=ITER
    )
    try:
        client.register("quota", "quota-password")
        client.upload(b"a" * 900, name="small.bin")
        with pytest.raises(ApiError) as exc:
            client.upload(b"b" * 400, name="large.bin")
        assert exc.value.status == 413
    finally:
        client.close()


def test_link_requires_owner(app, make_client):
    alice = make_client()
    bob = make_client()
    alice.register("owner", "owner-password")
    bob.register("other", "other-password")
    file_id = alice.upload(b"mine", name="mine.txt")

    with pytest.raises(ApiError) as exc:
        bob._json(  # noqa: SLF001 - exercise the server-side ownership check
            "POST",
            f"/api/files/{file_id}/links",
            json={"wrapped_dek_link": "AA" * 60, "ttl_seconds": 3600},
        )
    assert exc.value.status == 403
