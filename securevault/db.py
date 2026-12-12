"""SQLite metadata store.  Contains no plaintext file content or secrets."""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS users (
    username        TEXT PRIMARY KEY,
    salt            TEXT NOT NULL,
    kdf_iterations  INTEGER NOT NULL,
    verifier        TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    wrapped_private TEXT NOT NULL,
    created_at      REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    username    TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    expires_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS challenges (
    nonce       TEXT PRIMARY KEY,
    username    TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    expires_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    file_id            TEXT PRIMARY KEY,
    owner              TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    wrapped_dek        TEXT NOT NULL,
    encrypted_metadata TEXT NOT NULL,
    ciphertext_size    INTEGER NOT NULL,
    created_at         REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS shares (
    file_id    TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    username   TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    wrapped_dek TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (file_id, username)
);

CREATE TABLE IF NOT EXISTS links (
    link_id          TEXT PRIMARY KEY,
    file_id          TEXT NOT NULL REFERENCES files(file_id) ON DELETE CASCADE,
    created_by       TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    wrapped_dek_link TEXT NOT NULL,
    expires_at       REAL NOT NULL,
    created_at       REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_links_file ON links(file_id);
CREATE INDEX IF NOT EXISTS idx_links_expiry ON links(expires_at);

CREATE TABLE IF NOT EXISTS audit (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    username TEXT NOT NULL,
    action   TEXT NOT NULL,
    file_id  TEXT,
    detail   TEXT
);
"""

SESSION_TTL = 12 * 60 * 60
CHALLENGE_TTL = 5 * 60


class Database:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # -- users ---------------------------------------------------------
    def create_user(self, username, salt, iterations, verifier, public_key, wrapped_private) -> bool:
        with self._lock, self._conn() as conn:
            try:
                conn.execute(
                    """INSERT INTO users
                       (username, salt, kdf_iterations, verifier, public_key, wrapped_private, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (username, salt, iterations, verifier, public_key, wrapped_private, time.time()),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def get_user(self, username: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            return dict(row) if row else None

    # -- auth ----------------------------------------------------------
    def create_challenge(self, username: str) -> str | None:
        if not self.get_user(username):
            return None
        nonce = secrets.token_urlsafe(24)
        with self._lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO challenges (nonce, username, expires_at) VALUES (?, ?, ?)",
                (nonce, username, time.time() + CHALLENGE_TTL),
            )
        return nonce

    def consume_challenge(self, nonce: str) -> tuple[str, float] | None:
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT username, expires_at FROM challenges WHERE nonce=?", (nonce,)
            ).fetchone()
            conn.execute("DELETE FROM challenges WHERE nonce=?", (nonce,))
            if not row:
                return None
            return row["username"], row["expires_at"]

    def create_session(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self._lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
                (digest, username, time.time() + SESSION_TTL),
            )
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        return token

    def user_for_token(self, token: str) -> str | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT username, expires_at FROM sessions WHERE token_hash=?", (digest,)
            ).fetchone()
            if not row or row["expires_at"] < time.time():
                return None
            return row["username"]

    def drop_session(self, token: str) -> None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))

    # -- files ---------------------------------------------------------
    def add_file(self, file_id, owner, wrapped_dek, encrypted_metadata, size) -> bool:
        with self._lock, self._conn() as conn:
            try:
                conn.execute(
                    """INSERT INTO files
                       (file_id, owner, wrapped_dek, encrypted_metadata, ciphertext_size, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (file_id, owner, wrapped_dek, encrypted_metadata, size, time.time()),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def get_file(self, file_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM files WHERE file_id=?", (file_id,)).fetchone()
            return dict(row) if row else None

    def delete_file(self, file_id: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM files WHERE file_id=?", (file_id,))

    def list_files_for(self, username: str) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT f.file_id, f.owner, f.encrypted_metadata, f.ciphertext_size,
                       f.created_at,
                       COALESCE(s.wrapped_dek, f.wrapped_dek) AS wrapped_dek,
                       CASE WHEN f.owner = ? THEN 1 ELSE 0 END AS is_owner
                FROM files f
                LEFT JOIN shares s ON s.file_id = f.file_id AND s.username = ?
                WHERE f.owner = ? OR s.username = ?
                ORDER BY f.created_at DESC
                """,
                (username, username, username, username),
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["is_owner"] = bool(item["is_owner"])
                if item["is_owner"]:
                    item["shared_with"] = [
                        share["username"]
                        for share in conn.execute(
                            "SELECT username FROM shares WHERE file_id=? ORDER BY username",
                            (item["file_id"],),
                        )
                    ]
                else:
                    item["shared_with"] = []
                result.append(item)
            return result

    # -- sharing -------------------------------------------------------
    def add_share(self, file_id: str, username: str, wrapped_dek: str) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO shares (file_id, username, wrapped_dek, created_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(file_id, username)
                   DO UPDATE SET wrapped_dek=excluded.wrapped_dek, created_at=excluded.created_at""",
                (file_id, username, wrapped_dek, time.time()),
            )

    def remove_share(self, file_id: str, username: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM shares WHERE file_id=? AND username=?", (file_id, username)
            )
            return cur.rowcount > 0

    def wrapped_dek_for(self, file_id: str, username: str) -> str | None:
        with self._conn() as conn:
            file_row = conn.execute(
                "SELECT owner, wrapped_dek FROM files WHERE file_id=?", (file_id,)
            ).fetchone()
            if not file_row:
                return None
            if file_row["owner"] == username:
                return file_row["wrapped_dek"]
            share = conn.execute(
                "SELECT wrapped_dek FROM shares WHERE file_id=? AND username=?",
                (file_id, username),
            ).fetchone()
            return share["wrapped_dek"] if share else None

    # -- public links --------------------------------------------------
    def add_link(self, link_id, file_id, created_by, wrapped_dek_link, expires_at) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                """INSERT INTO links
                   (link_id, file_id, created_by, wrapped_dek_link, expires_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (link_id, file_id, created_by, wrapped_dek_link, expires_at, time.time()),
            )

    def get_link(self, link_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM links WHERE link_id=?", (link_id,)).fetchone()
            return dict(row) if row else None

    def list_links(self, file_id: str) -> list[dict]:
        self.cleanup_links()
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM links WHERE file_id=? ORDER BY created_at DESC", (file_id,)
            ).fetchall()
            return [dict(row) for row in rows]

    def delete_link(self, link_id: str) -> bool:
        with self._lock, self._conn() as conn:
            cur = conn.execute("DELETE FROM links WHERE link_id=?", (link_id,))
            return cur.rowcount > 0

    def cleanup_links(self) -> None:
        with self._lock, self._conn() as conn:
            conn.execute("DELETE FROM links WHERE expires_at < ?", (time.time(),))

    # -- aggregate / admin ---------------------------------------------
    def bytes_owned(self, username: str) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(ciphertext_size),0) c FROM files WHERE owner=?",
                (username,),
            ).fetchone()
            return int(row["c"])

    def admin_stats(self) -> dict:
        with self._conn() as conn:
            def scalar(sql, params=()):
                return conn.execute(sql, params).fetchone()[0]

            return {
                "users": scalar("SELECT COUNT(*) FROM users"),
                "files": scalar("SELECT COUNT(*) FROM files"),
                "shares": scalar("SELECT COUNT(*) FROM shares"),
                "active_links": scalar(
                    "SELECT COUNT(*) FROM links WHERE expires_at > ?", (time.time(),)
                ),
                "audit_events": scalar("SELECT COUNT(*) FROM audit"),
                "ciphertext_bytes": scalar(
                    "SELECT COALESCE(SUM(ciphertext_size),0) FROM files"
                ),
            }

    def admin_users(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT u.username, u.kdf_iterations, u.public_key, u.created_at,
                       (SELECT COUNT(*) FROM files f WHERE f.owner = u.username) AS files,
                       (SELECT COALESCE(SUM(f.ciphertext_size),0) FROM files f
                          WHERE f.owner = u.username) AS bytes
                FROM users u ORDER BY u.created_at
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def admin_files(self) -> list[dict]:
        now = time.time()
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT f.file_id, f.owner, f.ciphertext_size, f.wrapped_dek,
                       f.encrypted_metadata, f.created_at,
                       (SELECT COUNT(*) FROM shares s WHERE s.file_id = f.file_id) AS share_count,
                       (SELECT COUNT(*) FROM links l WHERE l.file_id = f.file_id
                          AND l.expires_at > ?) AS link_count
                FROM files f ORDER BY f.created_at DESC
                """,
                (now,),
            ).fetchall()
            return [dict(row) for row in rows]

    def admin_audit(self, limit: int = 150) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT ts, username, action, file_id, detail FROM audit
                   ORDER BY id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def all_files(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM files").fetchall()
            return [dict(row) for row in rows]

    # -- audit / stats -------------------------------------------------
    def add_audit(self, username, action, file_id=None, detail=None) -> None:
        with self._lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO audit (ts, username, action, file_id, detail) VALUES (?, ?, ?, ?, ?)",
                (time.time(), username, action, file_id, detail),
            )

    def list_audit(self, username: str, limit: int = 200) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT ts, username, action, file_id, detail FROM audit
                   WHERE username=? ORDER BY id DESC LIMIT ?""",
                (username, limit),
            ).fetchall()
            return [dict(row) for row in rows]

    def stats_for(self, username: str) -> dict:
        with self._conn() as conn:
            owned = conn.execute(
                "SELECT COUNT(*) c FROM files WHERE owner=?", (username,)
            ).fetchone()["c"]
            shared = conn.execute(
                "SELECT COUNT(*) c FROM shares WHERE username=?", (username,)
            ).fetchone()["c"]
            used = conn.execute(
                "SELECT COALESCE(SUM(ciphertext_size),0) c FROM files WHERE owner=?",
                (username,),
            ).fetchone()["c"]
            events = conn.execute(
                "SELECT COUNT(*) c FROM audit WHERE username=?", (username,)
            ).fetchone()["c"]
            return {
                "files_owned": owned,
                "files_shared_with_me": shared,
                "ciphertext_bytes_owned": used,
                "audit_events": events,
            }
