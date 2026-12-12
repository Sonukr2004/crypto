"""FastAPI server for SecureVault.

The server is deliberately dumb: it stores opaque ciphertext blobs and
wrapped keys.  It never receives a password, a plaintext file, a DEK, or
an unwrapped private key.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .crypto import (
    MAX_PBKDF2_ITERATIONS,
    MIN_PBKDF2_ITERATIONS,
    CryptoError,
    b64d,
    b64e,
    ciphertext_digest,
    load_public_key,
    make_proof,
)
from .db import Database
from .storage import LocalBlobStore, StorageError, validate_file_id

WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_UPLOAD_BYTES = int(os.environ.get("SV_MAX_UPLOAD_MB", "64")) * 1024 * 1024
DEFAULT_QUOTA_BYTES = int(os.environ.get("SV_QUOTA_MB", "100")) * 1024 * 1024
DEFAULT_ADMIN_KEY = os.environ.get("SV_ADMIN_KEY", "demo-admin")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
LINK_ID_RE = re.compile(r"^[0-9a-f]{32}$")

BASE_DIR = Path(os.environ.get("SV_DATA_DIR", Path.cwd() / "data"))


class RegisterRequest(BaseModel):
    username: str
    salt: str
    kdf_iterations: int = Field(ge=MIN_PBKDF2_ITERATIONS, le=MAX_PBKDF2_ITERATIONS)
    verifier: str
    public_key: str
    wrapped_private_key: str


class LoginRequest(BaseModel):
    challenge_id: str
    proof: str


class ShareRequest(BaseModel):
    recipient: str
    wrapped_dek: str


class LinkCreateRequest(BaseModel):
    wrapped_dek_link: str
    ttl_seconds: int = Field(default=3600, ge=60, le=7 * 24 * 3600)


def _decode(value: str, name: str, min_bytes: int = 1) -> bytes:
    try:
        raw = b64d(value)
    except CryptoError as exc:
        raise HTTPException(status_code=400, detail=f"{name} is not valid base64") from exc
    if len(raw) < min_bytes:
        raise HTTPException(status_code=400, detail=f"{name} is too short")
    return raw


def get_db(request: Request) -> Database:
    return request.app.state.db


def get_store(request: Request) -> LocalBlobStore:
    return request.app.state.store


def current_user(
    authorization: str | None = Header(default=None),
    db: Database = Depends(get_db),
) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    username = db.user_for_token(authorization[7:].strip())
    if not username:
        raise HTTPException(status_code=401, detail="invalid or expired session")
    return username


def create_app(
    db_path: str | Path | None = None,
    blob_dir: str | Path | None = None,
    *,
    quota_bytes: int | None = None,
    admin_key: str | None = None,
    max_upload_bytes: int | None = None,
) -> FastAPI:
    db = Database(db_path or BASE_DIR / "securevault.db")
    store = LocalBlobStore(blob_dir or BASE_DIR / "blobs")
    quota = int(quota_bytes if quota_bytes is not None else DEFAULT_QUOTA_BYTES)
    admin_secret = admin_key or DEFAULT_ADMIN_KEY
    upload_limit = int(max_upload_bytes if max_upload_bytes is not None else MAX_UPLOAD_BYTES)

    app = FastAPI(
        title="SecureVault API",
        version="1.1.0",
        description=(
            "A cryptographic framework for confidential cloud file storage and sharing. "
            "All encryption happens in the client; the server only stores ciphertext."
        ),
    )
    app.state.db = db
    app.state.store = store
    app.state.quota = quota
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Wrapped-Dek",
            "X-Encrypted-Metadata",
            "X-File-Id",
            "X-Wrapped-Dek-Link",
            "X-Expires-At",
        ],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        if request.url.path in ("/", "/admin"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'self'"
            )
        return response

    def require_admin(x_admin_key: str | None = Header(default=None)) -> None:
        if not x_admin_key or not hmac.compare_digest(x_admin_key, admin_secret):
            raise HTTPException(status_code=403, detail="invalid admin key")

    # -- pages ---------------------------------------------------------
    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/admin", include_in_schema=False)
    @app.get("/admin/", include_in_schema=False)
    def admin_page() -> FileResponse:
        return FileResponse(WEB_DIR / "admin.html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "service": "securevault", "time": time.time()}

    # -- accounts ------------------------------------------------------
    @app.post("/api/register", status_code=201)
    def register(payload: RegisterRequest, db: Database = Depends(get_db)) -> dict:
        if not USERNAME_RE.fullmatch(payload.username):
            raise HTTPException(
                status_code=400,
                detail="username must be 3-32 chars: letters, numbers, _ . -",
            )
        salt = _decode(payload.salt, "salt", 16)
        if len(salt) != 16:
            raise HTTPException(status_code=400, detail="salt must be 16 bytes")
        verifier = _decode(payload.verifier, "verifier", 32)
        public_key = _decode(payload.public_key, "public_key")
        wrapped = _decode(payload.wrapped_private_key, "wrapped_private_key")
        try:
            load_public_key(public_key)
        except CryptoError as exc:
            raise HTTPException(status_code=400, detail="public_key is not a valid P-256 key") from exc

        created = db.create_user(
            payload.username,
            payload.salt,
            payload.kdf_iterations,
            payload.verifier,
            payload.public_key,
            payload.wrapped_private_key,
        )
        if not created:
            raise HTTPException(status_code=409, detail="username already exists")
        db.add_audit(payload.username, "register", detail="account created")
        return {"username": payload.username, "created": True}

    @app.get("/api/login/challenge/{username}")
    def login_challenge(username: str, db: Database = Depends(get_db)) -> dict:
        user = db.get_user(username)
        if not user:
            raise HTTPException(status_code=404, detail="unknown user")
        nonce = db.create_challenge(username)
        return {
            "username": username,
            "salt": user["salt"],
            "kdf_iterations": user["kdf_iterations"],
            "nonce": nonce,
        }

    @app.post("/api/login")
    def login(payload: LoginRequest, db: Database = Depends(get_db)) -> dict:
        consumed = db.consume_challenge(payload.challenge_id)
        if not consumed:
            raise HTTPException(status_code=401, detail="unknown or already used challenge")
        username, expires_at = consumed
        if expires_at < time.time():
            raise HTTPException(status_code=401, detail="challenge expired")
        user = db.get_user(username)
        if not user:
            raise HTTPException(status_code=401, detail="unknown user")
        expected = make_proof(b64d(user["verifier"]), payload.challenge_id)
        if not hmac.compare_digest(expected, payload.proof):
            raise HTTPException(status_code=401, detail="invalid password")
        token = db.create_session(username)
        db.add_audit(username, "login", detail="challenge-response login")
        return {
            "token": token,
            "username": username,
            "public_key": user["public_key"],
            "wrapped_private_key": user["wrapped_private"],
            "kdf_iterations": user["kdf_iterations"],
        }

    @app.post("/api/logout")
    def logout(
        authorization: str | None = Header(default=None),
        db: Database = Depends(get_db),
    ) -> dict:
        if authorization and authorization.startswith("Bearer "):
            db.drop_session(authorization[7:].strip())
        return {"ok": True}

    @app.get("/api/me")
    def me(
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_user(user)
        return {"username": user, "public_key": record["public_key"]}

    @app.get("/api/users/{username}/public-key")
    def public_key(
        username: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_user(username)
        if not record:
            raise HTTPException(status_code=404, detail="unknown user")
        return {"username": username, "public_key": record["public_key"]}

    # -- files ---------------------------------------------------------
    @app.post("/api/files", status_code=201)
    async def upload(
        file: UploadFile = File(...),
        file_id: str = Form(...),
        wrapped_dek: str = Form(...),
        encrypted_metadata: str = Form(...),
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        try:
            validate_file_id(file_id)
        except StorageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _decode(wrapped_dek, "wrapped_dek", 2 + 12 + 16)
        _decode(encrypted_metadata, "encrypted_metadata", 12 + 16)

        data = await file.read(upload_limit + 1)
        if len(data) > upload_limit:
            raise HTTPException(status_code=413, detail="file exceeds upload limit")
        if not data:
            raise HTTPException(status_code=400, detail="empty ciphertext")
        if db.get_file(file_id):
            raise HTTPException(status_code=409, detail="file id already exists")
        used = db.bytes_owned(user)
        if used + len(data) > quota:
            raise HTTPException(
                status_code=413,
                detail=(
                    f"storage quota exceeded: {used + len(data)} > {quota} bytes "
                    f"({used} already used)"
                ),
            )

        store.put(file_id, data)
        if not db.add_file(file_id, user, wrapped_dek, encrypted_metadata, len(data)):
            store.delete(file_id)
            raise HTTPException(status_code=409, detail="file id already exists")
        db.add_audit(user, "upload", file_id, detail=f"{len(data)} bytes")
        return {"file_id": file_id, "ciphertext_size": len(data)}

    @app.get("/api/files")
    def list_files(
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        return {"files": db.list_files_for(user)}

    @app.get("/api/files/{file_id}/download")
    def download(
        file_id: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> Response:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        wrapped = db.wrapped_dek_for(file_id, user)
        if not wrapped:
            raise HTTPException(status_code=403, detail="not authorized for this file")
        try:
            data = store.get(file_id)
        except StorageError as exc:
            raise HTTPException(status_code=404, detail="blob missing") from exc
        db.add_audit(user, "download", file_id, detail=f"{len(data)} bytes")
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={
                "X-File-Id": file_id,
                "X-Wrapped-Dek": wrapped,
                "X-Encrypted-Metadata": record["encrypted_metadata"],
                "Content-Disposition": 'attachment; filename="securevault.blob"',
            },
        )

    @app.get("/api/files/{file_id}/ciphertext")
    def ciphertext_preview(
        file_id: str,
        limit: int = 256,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if not db.wrapped_dek_for(file_id, user):
            raise HTTPException(status_code=403, detail="not authorized for this file")
        limit = max(16, min(limit, 4096))
        try:
            data = store.get(file_id)
        except StorageError as exc:
            raise HTTPException(status_code=404, detail="blob missing") from exc
        from .crypto import b64e

        return {
            "file_id": file_id,
            "total_bytes": len(data),
            "sha256": ciphertext_digest(data),
            "preview_b64": b64e(data[:limit]),
            "preview_bytes": min(limit, len(data)),
        }

    @app.delete("/api/files/{file_id}")
    def delete_file(
        file_id: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can delete this file")
        db.delete_file(file_id)
        store.delete(file_id)
        db.add_audit(user, "delete", file_id, detail="file removed")
        return {"ok": True}

    # -- sharing -------------------------------------------------------
    @app.post("/api/files/{file_id}/share")
    def share(
        file_id: str,
        payload: ShareRequest,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can share this file")
        if payload.recipient == user:
            raise HTTPException(status_code=400, detail="cannot share with yourself")
        if not db.get_user(payload.recipient):
            raise HTTPException(status_code=404, detail="recipient does not exist")
        _decode(payload.wrapped_dek, "wrapped_dek", 2 + 12 + 16)
        db.add_share(file_id, payload.recipient, payload.wrapped_dek)
        db.add_audit(user, "share", file_id, detail=f"shared with {payload.recipient}")
        return {"ok": True}

    @app.delete("/api/files/{file_id}/share/{recipient}")
    def revoke(
        file_id: str,
        recipient: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can revoke access")
        if not db.remove_share(file_id, recipient):
            raise HTTPException(status_code=404, detail="share not found")
        db.add_audit(user, "revoke", file_id, detail=f"revoked {recipient}")
        return {"ok": True}

    # -- public share links -------------------------------------------
    @app.post("/api/files/{file_id}/links", status_code=201)
    def create_link(
        file_id: str,
        payload: LinkCreateRequest,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can create a link")
        _decode(payload.wrapped_dek_link, "wrapped_dek_link", 12 + 32 + 16)
        db.cleanup_links()
        link_id = secrets.token_hex(16)
        expires_at = time.time() + payload.ttl_seconds
        db.add_link(link_id, file_id, user, payload.wrapped_dek_link, expires_at)
        db.add_audit(
            user,
            "link_create",
            file_id,
            detail=f"link {link_id[:8]}… expires in {payload.ttl_seconds}s",
        )
        return {"link_id": link_id, "expires_at": expires_at}

    @app.get("/api/files/{file_id}/links")
    def list_links(
        file_id: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can list links")
        db.cleanup_links()
        return {"links": db.list_links(file_id)}

    @app.delete("/api/files/{file_id}/links/{link_id}")
    def revoke_link(
        file_id: str,
        link_id: str,
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        if record["owner"] != user:
            raise HTTPException(status_code=403, detail="only the owner can revoke a link")
        link = db.get_link(link_id)
        if not link or link["file_id"] != file_id:
            raise HTTPException(status_code=404, detail="link not found")
        db.delete_link(link_id)
        db.add_audit(user, "link_revoke", file_id, detail=f"revoked link {link_id[:8]}…")
        return {"ok": True}

    def _public_link(link_id: str, db: Database) -> dict:
        if not LINK_ID_RE.fullmatch(link_id):
            raise HTTPException(status_code=404, detail="link not found")
        link = db.get_link(link_id)
        if not link:
            raise HTTPException(status_code=404, detail="link not found")
        if link["expires_at"] < time.time():
            db.delete_link(link_id)
            raise HTTPException(status_code=410, detail="this share link has expired")
        return link

    @app.get("/api/links/{link_id}")
    def link_metadata(link_id: str, db: Database = Depends(get_db)) -> dict:
        link = _public_link(link_id, db)
        record = db.get_file(link["file_id"])
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        return {
            "link_id": link_id,
            "file_id": link["file_id"],
            "created_at": link["created_at"],
            "expires_at": link["expires_at"],
            "ciphertext_size": record["ciphertext_size"],
            "wrapped_dek_link": link["wrapped_dek_link"],
            "encrypted_metadata": record["encrypted_metadata"],
        }

    @app.get("/api/links/{link_id}/download")
    def link_download(
        link_id: str,
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> Response:
        link = _public_link(link_id, db)
        try:
            data = store.get(link["file_id"])
        except StorageError as exc:
            raise HTTPException(status_code=404, detail="blob missing") from exc
        db.add_audit(
            "public", "link_open", link["file_id"], detail=f"link {link_id[:8]}… opened"
        )
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={
                "X-Wrapped-Dek-Link": link["wrapped_dek_link"],
                "X-Expires-At": str(link["expires_at"]),
                "Content-Disposition": 'attachment; filename="securevault-link.blob"',
            },
        )

    # -- admin / server inspector -------------------------------------
    @app.get("/api/admin/overview")
    def admin_overview(
        _: None = Depends(require_admin),
        db: Database = Depends(get_db),
    ) -> dict:
        users = db.admin_users()
        for item in users:
            try:
                digest = hashlib.sha256(b64d(item["public_key"])).hexdigest()
            except CryptoError:
                digest = "0" * 64
            item["key_fingerprint"] = digest[:16]
            item.pop("public_key", None)
        return {
            "stats": db.admin_stats(),
            "users": users,
            "files": db.admin_files(),
            "audit": db.admin_audit(150),
            "quota_bytes": quota,
        }

    @app.get("/api/admin/files/{file_id}/ciphertext")
    def admin_ciphertext(
        file_id: str,
        limit: int = 512,
        _: None = Depends(require_admin),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        limit = max(16, min(limit, 4096))
        try:
            data = store.get(file_id)
        except StorageError as exc:
            raise HTTPException(status_code=404, detail="blob missing") from exc
        return {
            "file_id": file_id,
            "total_bytes": len(data),
            "sha256": ciphertext_digest(data),
            "preview_b64": b64e(data[:limit]),
            "preview_bytes": min(limit, len(data)),
        }

    @app.get("/api/admin/search")
    def admin_search(
        term: str,
        _: None = Depends(require_admin),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        if len(term) < 4:
            raise HTTPException(status_code=400, detail="search term must be at least 4 characters")
        needle = term.encode("utf-8")
        blob_hits, metadata_hits, scanned = [], [], 0
        for record in db.all_files():
            try:
                data = store.get(record["file_id"])
            except StorageError:
                continue
            scanned += 1
            if needle in data:
                blob_hits.append(
                    {
                        "file_id": record["file_id"],
                        "owner": record["owner"],
                        "offset": data.find(needle),
                    }
                )
            try:
                metadata = b64d(record["encrypted_metadata"])
            except CryptoError:
                metadata = b""
            if needle in metadata:
                metadata_hits.append(record["file_id"])
        return {
            "term": term,
            "blobs_scanned": scanned,
            "blob_hits": blob_hits,
            "metadata_hits": metadata_hits,
            "matches": len(blob_hits) + len(metadata_hits),
        }

    @app.post("/api/admin/files/{file_id}/tamper")
    def admin_tamper(
        file_id: str,
        _: None = Depends(require_admin),
        db: Database = Depends(get_db),
        store: LocalBlobStore = Depends(get_store),
    ) -> dict:
        """Flip one byte of a stored blob.

        This exists only to *demonstrate* authenticated encryption: the next
        download fails closed because the AES-GCM tag no longer verifies.
        """
        record = db.get_file(file_id)
        if not record:
            raise HTTPException(status_code=404, detail="file not found")
        try:
            data = bytearray(store.get(file_id))
        except StorageError as exc:
            raise HTTPException(status_code=404, detail="blob missing") from exc
        if len(data) < 40:
            raise HTTPException(status_code=400, detail="blob too small to tamper safely")
        offset = 24  # inside the first chunk's ciphertext, past the header/nonce
        data[offset] ^= 0x01
        store.put(file_id, bytes(data))
        db.add_audit("admin", "tamper", file_id, detail=f"flipped byte at offset {offset}")
        return {"ok": True, "file_id": file_id, "offset": offset, "sha256": ciphertext_digest(bytes(data))}

    # -- audit / stats -------------------------------------------------
    @app.get("/api/audit")
    def audit(
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        return {"events": db.list_audit(user)}

    @app.get("/api/stats")
    def stats(
        user: str = Depends(current_user),
        db: Database = Depends(get_db),
    ) -> dict:
        data = db.stats_for(user)
        data["quota_bytes"] = quota
        return data

    @app.get("/api/security")
    def security() -> dict:
        return {
            "password_kdf": "PBKDF2-HMAC-SHA256",
            "identity": "ECDH P-256",
            "key_wrap": "ECDH + HKDF-SHA256 + AES-256-GCM",
            "file_cipher": "AES-256-GCM (1 MiB chunks)",
            "server_knows": ["ciphertext", "wrapped DEKs", "encrypted metadata"],
            "server_never_sees": ["password", "plaintext", "DEKs", "private keys"],
            "share_links": "32-byte link key in URL fragment + AES-256-GCM",
            "quota_bytes": quota,
        }

    return app

