#!/usr/bin/env python3
"""Seed two demo accounts and a shared sample file. Safe to run repeatedly."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from securevault import ApiError, SecureVaultClient  # noqa: E402

BASE = os.environ.get("SV_URL", "http://127.0.0.1:8000")
ALICE = ("alice", "alice-password")
BOB = ("bob", "bob-password")
WELCOME = """SecureVault demo file
====================

This text was encrypted in Python with a per-file AES-256-GCM key.
The server only received an opaque envelope and a wrapped key.

Share this file with bob and open it from his account to see
recipient-side decryption in action.
"""


def ensure_account(username: str, password: str) -> SecureVaultClient:
    client = SecureVaultClient(BASE)
    try:
        client.register(username, password)
        print(f"✓ created {username}")
    except ApiError as exc:
        if exc.status != 409:
            raise
        client.login(username, password)
        print(f"✓ signed in as {username}")
    return client


def main() -> None:
    alice = ensure_account(*ALICE)
    ensure_account(*BOB)

    if not any(item["name"] == "welcome.txt" for item in alice.list_files()):
        file_id = alice.upload(
            WELCOME.encode("utf-8"), name="welcome.txt", mime="text/plain"
        )
        alice.share(file_id, BOB[0])
        print(f"✓ uploaded welcome.txt ({file_id}) and shared it with {BOB[0]}")
    else:
        print("✓ welcome.txt already present")

    print("\nDemo accounts")
    print(f"  {ALICE[0]} / {ALICE[1]}")
    print(f"  {BOB[0]} / {BOB[1]}")
    print(f"\nOpen {BASE} and sign in.")


if __name__ == "__main__":
    main()
