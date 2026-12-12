import pytest
from starlette.testclient import TestClient

from securevault.client import ApiError, SecureVaultClient
from securevault.crypto import b64d
from securevault.server import create_app

ITER = 1200


@pytest.fixture()
def app(tmp_path):
    return create_app(tmp_path / "vault.db", tmp_path / "blobs")


@pytest.fixture()
def make_client(app):
    clients = []

    def factory(iterations=ITER):
        client = SecureVaultClient(
            "http://testserver", http_client=TestClient(app), kdf_iterations=iterations
        )
        clients.append(client)
        return client

    yield factory
    for client in clients:
        client.close()


def test_full_confidential_sharing_flow(app, make_client):
    alice = make_client()
    bob = make_client()
    alice.register("alice", "alice-password")
    bob.register("bob", "bob-password")

    payload = b"hello secure vault \x00\x01\x02"
    file_id = alice.upload(payload, name="hello.txt", mime="text/plain")

    server_row = app.state.db.get_file(file_id)
    assert server_row is not None
    assert server_row["owner"] == "alice"
    assert b"hello secure vault" not in b64d(server_row["encrypted_metadata"])
    assert b"hello secure vault" not in app.state.store.get(file_id)

    listed = alice.list_files()
    assert len(listed) == 1
    assert listed[0]["name"] == "hello.txt"
    assert listed[0]["size"] == len(payload)

    assert bob.list_files() == []
    with pytest.raises(ApiError) as denied:
        bob.download(file_id)
    assert denied.value.status == 403

    alice.share(file_id, "bob")
    shared = bob.list_files()
    assert len(shared) == 1
    assert shared[0]["name"] == "hello.txt"
    assert shared[0]["is_owner"] is False
    assert shared[0]["owner"] == "alice"

    result = bob.download(file_id)
    assert result["data"] == payload
    assert result["metadata"]["name"] == "hello.txt"

    alice.revoke(file_id, "bob")
    assert bob.list_files() == []
    with pytest.raises(ApiError):
        bob.download(file_id)

    preview = alice.ciphertext_preview(file_id, limit=64)
    assert preview["total_bytes"] > len(payload)
    assert b"hello secure vault" not in b64d(preview["preview_b64"])
    assert len(preview["sha256"]) == 64

    actions = [event["action"] for event in alice.audit()]
    assert "upload" in actions
    assert "share" in actions
    assert "revoke" in actions
    assert "download" in [event["action"] for event in bob.audit()]

    stats = alice.stats()
    assert stats["files_owned"] == 1
    assert stats["ciphertext_bytes_owned"] > 0


def test_duplicate_registration_is_rejected(make_client):
    first = make_client()
    first.register("carol", "carol-password")
    second = make_client()
    with pytest.raises(ApiError) as exc:
        second.register("carol", "another-password")
    assert exc.value.status == 409


def test_wrong_password_is_rejected(make_client):
    alice = make_client()
    alice.register("dave", "dave-password")
    intruder = make_client()
    with pytest.raises(ApiError) as exc:
        intruder.login("dave", "not-the-password")
    assert exc.value.status == 401


def test_challenge_is_single_use(make_client):
    alice = make_client()
    alice.register("erin", "erin-password")
    challenge = alice._json("GET", "/api/login/challenge/erin")
    intruder = make_client()
    # First use with a bogus proof consumes the challenge.
    with pytest.raises(ApiError):
        intruder._json(
            "POST",
            "/api/login",
            json={"challenge_id": challenge["nonce"], "proof": "00" * 32},
        )
    with pytest.raises(ApiError):
        intruder._json(
            "POST",
            "/api/login",
            json={"challenge_id": challenge["nonce"], "proof": "00" * 32},
        )


def test_share_with_unknown_recipient_fails(make_client):
    alice = make_client()
    alice.register("frank", "frank-password")
    file_id = alice.upload(b"data", name="data.bin")
    with pytest.raises(ApiError) as exc:
        alice.share(file_id, "nobody")
    assert exc.value.status == 404


def test_only_owner_can_delete(make_client):
    alice = make_client()
    bob = make_client()
    alice.register("grace", "grace-password")
    bob.register("heidi", "heidi-password")
    file_id = alice.upload(b"data", name="data.bin")
    alice.share(file_id, "heidi")
    with pytest.raises(ApiError) as exc:
        bob.delete(file_id)
    assert exc.value.status == 403

    alice.delete(file_id)
    assert alice.list_files() == []
    with pytest.raises(ApiError) as exc:
        bob.download(file_id)
    assert exc.value.status == 404


def test_security_endpoint_documents_invariants(make_client):
    alice = make_client()
    alice.register("ivan", "ivan-password")
    info = alice.security()
    assert "plaintext" in info["server_never_sees"]
    assert "PBKDF2-HMAC-SHA256" == info["password_kdf"]
