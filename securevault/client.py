"""Python SDK / client.  All cryptography happens here, never on the server."""

from __future__ import annotations

import mimetypes
import os
import secrets
from pathlib import Path
from urllib.parse import quote

import httpx

from .crypto import (
    b64d,
    b64e,
    b64u,
    b64ud,
    decrypt_file,
    decrypt_metadata,
    decrypt_private_key,
    derive_kek,
    derive_master,
    derive_verifier,
    encrypt_file,
    encrypt_metadata,
    link_aad,
    make_proof,
    open_with_key,
    seal_with_key,
    unwrap_dek,
    wrap_dek,
)
from .keys import create_account, unlock_identity


class SecureVaultError(Exception):
    """Base client error."""


class ApiError(SecureVaultError):
    def __init__(self, status: int, detail: str):
        super().__init__(f"{status}: {detail}")
        self.status = status
        self.detail = detail


class SecureVaultClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        transport: httpx.BaseTransport | None = None,
        http_client=None,
        kdf_iterations: int | None = None,
        timeout: float = 120.0,
    ):
        self.base_url = base_url.rstrip("/")
        self._http = (
            http_client
            if http_client is not None
            else httpx.Client(base_url=self.base_url, transport=transport, timeout=timeout)
        )
        self.kdf_iterations = kdf_iterations
        self.token: str | None = None
        self.username: str | None = None
        self.public_key: bytes | None = None
        self.salt: str | None = None
        self.iterations: int | None = None
        self.wrapped_private_key: str | None = None
        self._identity = None
        self._deks: dict[str, bytes] = {}

    # -- plumbing ------------------------------------------------------
    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "SecureVaultClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        headers = {**self._headers(), **kwargs.pop("headers", {})}
        response = self._http.request(method, path, headers=headers, **kwargs)
        if response.status_code >= 400:
            try:
                detail = response.json().get("detail", response.text)
            except Exception:  # noqa: BLE001
                detail = response.text
            raise ApiError(response.status_code, str(detail))
        return response

    def _json(self, method: str, path: str, **kwargs) -> dict:
        return self._request(method, path, **kwargs).json()

    # -- accounts ------------------------------------------------------
    def register(
        self,
        username: str,
        password: str,
        *,
        iterations: int | None = None,
    ) -> dict:
        account = create_account(password, iterations or self.kdf_iterations)
        self._json(
            "POST",
            "/api/register",
            json={
                "username": username,
                "salt": b64e(account.salt),
                "kdf_iterations": account.iterations,
                "verifier": b64e(account.verifier),
                "public_key": b64e(account.identity.public_der()),
                "wrapped_private_key": b64e(account.wrapped_private_key),
            },
        )
        self.login(username, password)
        return {"username": username, "created": True}

    def login(self, username: str, password: str) -> dict:
        challenge = self._json("GET", f"/api/login/challenge/{quote(username)}")
        master = derive_master(
            password, b64d(challenge["salt"]), challenge["kdf_iterations"]
        )
        verifier = derive_verifier(master)
        proof = make_proof(verifier, challenge["nonce"])
        result = self._json(
            "POST",
            "/api/login",
            json={"challenge_id": challenge["nonce"], "proof": proof},
        )
        self.token = result["token"]
        self.username = result["username"]
        self.public_key = b64d(result["public_key"])
        self.salt = challenge["salt"]
        self.iterations = challenge["kdf_iterations"]
        self.wrapped_private_key = result["wrapped_private_key"]
        self._identity = decrypt_private_key(
            b64d(result["wrapped_private_key"]), derive_kek(master)
        )
        self._deks.clear()
        return {"username": self.username, "token": self.token}

    @classmethod
    def from_session(
        cls,
        base_url: str,
        session: dict,
        password: str,
        *,
        transport: httpx.BaseTransport | None = None,
        http_client=None,
    ) -> "SecureVaultClient":
        client = cls(base_url, transport=transport, http_client=http_client)
        client.token = session["token"]
        client.username = session["username"]
        client.public_key = b64d(session["public_key"])
        client.salt = session["salt"]
        client.iterations = session["kdf_iterations"]
        client.wrapped_private_key = session["wrapped_private_key"]
        client._identity = unlock_identity(
            password,
            session["salt"],
            session["wrapped_private_key"],
            session["kdf_iterations"],
        )
        return client

    def session(self) -> dict:
        if not self.token or not self.username:
            raise SecureVaultError("not logged in")
        return {
            "base_url": self.base_url,
            "token": self.token,
            "username": self.username,
            "salt": self.salt,
            "kdf_iterations": self.iterations,
            "wrapped_private_key": self.wrapped_private_key,
            "public_key": b64e(self.public_key or b""),
        }

    def logout(self) -> None:
        if self.token:
            try:
                self._json("POST", "/api/logout")
            except SecureVaultError:
                pass
        self.token = None
        self._identity = None
        self._deks.clear()

    def me(self) -> dict:
        return self._json("GET", "/api/me")

    # -- files ---------------------------------------------------------
    def _require_keys(self) -> None:
        if self._identity is None or not self.public_key:
            raise SecureVaultError("not logged in / identity not unlocked")

    def upload(
        self,
        source: str | Path | bytes,
        *,
        name: str | None = None,
        mime: str | None = None,
    ) -> str:
        self._require_keys()
        if isinstance(source, (str, Path)):
            path = Path(source)
            data = path.read_bytes()
            name = name or path.name
            mime = mime or mimetypes.guess_type(path.name)[0]
        else:
            data = bytes(source)
            name = name or "file.bin"

        file_id = secrets.token_hex(16)
        dek = os.urandom(32)
        ciphertext = encrypt_file(data, dek, file_id)
        wrapped = wrap_dek(dek, self.public_key)
        metadata = {"name": name, "size": len(data), "mime": mime or "application/octet-stream"}
        encrypted_metadata = encrypt_metadata(metadata, dek)

        self._request(
            "POST",
            "/api/files",
            data={
                "file_id": file_id,
                "wrapped_dek": b64e(wrapped),
                "encrypted_metadata": b64e(encrypted_metadata),
            },
            files={"file": ("ciphertext.bin", ciphertext, "application/octet-stream")},
        )
        self._deks[file_id] = dek
        return file_id

    def list_files(self) -> list[dict]:
        self._require_keys()
        rows = self._json("GET", "/api/files")["files"]
        files = []
        for row in rows:
            wrapped = b64d(row["wrapped_dek"])
            dek = unwrap_dek(wrapped, self._identity)
            self._deks[row["file_id"]] = dek
            metadata = decrypt_metadata(b64d(row["encrypted_metadata"]), dek)
            files.append(
                {
                    **row,
                    "name": metadata.get("name", "(unnamed)"),
                    "size": metadata.get("size", 0),
                    "mime": metadata.get("mime", "application/octet-stream"),
                }
            )
        return files

    def download(self, file_id: str, out_path: str | Path | None = None) -> dict:
        self._require_keys()
        response = self._request("GET", f"/api/files/{file_id}/download")
        wrapped = b64d(response.headers["X-Wrapped-Dek"])
        encrypted_metadata = b64d(response.headers["X-Encrypted-Metadata"])
        dek = unwrap_dek(wrapped, self._identity)
        metadata = decrypt_metadata(encrypted_metadata, dek)
        plaintext = decrypt_file(response.content, dek, file_id)
        if out_path is not None:
            target = Path(out_path)
            if target.is_dir():
                target = target / metadata.get("name", f"{file_id}.bin")
            target.write_bytes(plaintext)
        return {"metadata": metadata, "data": plaintext}

    def delete(self, file_id: str) -> dict:
        return self._json("DELETE", f"/api/files/{file_id}")

    def share(self, file_id: str, recipient: str) -> dict:
        self._require_keys()
        if file_id not in self._deks:
            self.list_files()
        dek = self._deks.get(file_id)
        if dek is None:
            raise SecureVaultError("no DEK cached for this file; list files first")
        peer = self._json("GET", f"/api/users/{quote(recipient)}/public-key")
        wrapped = wrap_dek(dek, b64d(peer["public_key"]))
        return self._json(
            "POST",
            f"/api/files/{file_id}/share",
            json={"recipient": recipient, "wrapped_dek": b64e(wrapped)},
        )

    def revoke(self, file_id: str, recipient: str) -> dict:
        return self._json(
            "DELETE", f"/api/files/{file_id}/share/{quote(recipient)}"
        )

    # -- public share links -------------------------------------------
    def create_link(self, file_id: str, ttl_seconds: int = 3600) -> dict:
        self._require_keys()
        if file_id not in self._deks:
            self.list_files()
        dek = self._deks.get(file_id)
        if dek is None:
            raise SecureVaultError("no DEK cached for this file; list files first")
        link_key = os.urandom(32)
        wrapped = seal_with_key(dek, link_key, link_aad(file_id))
        result = self._json(
            "POST",
            f"/api/files/{file_id}/links",
            json={"wrapped_dek_link": b64e(wrapped), "ttl_seconds": ttl_seconds},
        )
        key = b64u(link_key)
        return {
            "link_id": result["link_id"],
            "expires_at": result["expires_at"],
            "key": key,
            "url": f"{self.base_url}/#/link/{result['link_id']}/{key}",
        }

    def list_links(self, file_id: str) -> list[dict]:
        return self._json("GET", f"/api/files/{file_id}/links")["links"]

    def revoke_link(self, file_id: str, link_id: str) -> dict:
        return self._json("DELETE", f"/api/files/{file_id}/links/{link_id}")

    def open_link(self, link_id: str, key: str, out_path: str | Path | None = None) -> dict:
        link_key = b64ud(key)
        meta = self._json("GET", f"/api/links/{link_id}")
        dek = open_with_key(
            b64d(meta["wrapped_dek_link"]), link_key, link_aad(meta["file_id"])
        )
        metadata = decrypt_metadata(b64d(meta["encrypted_metadata"]), dek)
        response = self._request("GET", f"/api/links/{link_id}/download")
        plaintext = decrypt_file(response.content, dek, meta["file_id"])
        if out_path is not None:
            target = Path(out_path)
            if target.is_dir():
                target = target / metadata.get("name", f"{meta['file_id']}.bin")
            target.write_bytes(plaintext)
        return {
            "file_id": meta["file_id"],
            "expires_at": meta["expires_at"],
            "metadata": metadata,
            "data": plaintext,
        }

    def ciphertext_preview(self, file_id: str, limit: int = 256) -> dict:
        return self._json(
            "GET", f"/api/files/{file_id}/ciphertext", params={"limit": limit}
        )

    # -- observability -------------------------------------------------
    def audit(self) -> list[dict]:
        return self._json("GET", "/api/audit")["events"]

    def stats(self) -> dict:
        return self._json("GET", "/api/stats")

    def security(self) -> dict:
        return self._json("GET", "/api/security")
