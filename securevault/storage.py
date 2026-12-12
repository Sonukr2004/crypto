"""Pluggable blob storage.  Local disk now, object storage later."""

from __future__ import annotations

import os
import re
from pathlib import Path

_FILE_ID = re.compile(r"^[0-9a-f]{32}$")


class StorageError(Exception):
    pass


def validate_file_id(file_id: str) -> str:
    if not _FILE_ID.fullmatch(file_id):
        raise StorageError("file id must be 32 lowercase hex characters")
    return file_id


class LocalBlobStore:
    """Stores opaque ciphertext blobs under ``root``.

    The interface is intentionally tiny so an ``S3BlobStore`` can be dropped
    in without touching the API layer.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, file_id: str) -> Path:
        return self.root / f"{validate_file_id(file_id)}.bin"

    def put(self, file_id: str, data: bytes) -> int:
        path = self._path(file_id)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        return len(data)

    def get(self, file_id: str) -> bytes:
        path = self._path(file_id)
        try:
            return path.read_bytes()
        except FileNotFoundError as exc:
            raise StorageError("blob not found") from exc

    def delete(self, file_id: str) -> None:
        try:
            self._path(file_id).unlink()
        except FileNotFoundError:
            pass

    def exists(self, file_id: str) -> bool:
        return self._path(file_id).exists()
