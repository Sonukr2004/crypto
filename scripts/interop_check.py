#!/usr/bin/env python3
"""Cross-language check: Python core <-> browser crypto.mjs (run through Node)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from securevault import crypto  # noqa: E402
from securevault.keys import create_account  # noqa: E402

NODE = "node"
SCRIPT = ROOT / "scripts" / "interop.mjs"


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        # --- Node -> Python ------------------------------------------
        node_file = tmp / "node.json"
        subprocess.run(
            [NODE, str(SCRIPT), "export", str(node_file)],
            check=True,
            cwd=tmp,
        )
        node = json.loads(node_file.read_text())

        master = crypto.derive_master(
            node["password"], crypto.b64d(node["salt"]), node["iterations"]
        )
        assert crypto.derive_verifier(master) == crypto.b64d(node["verifier"]), "verifier"
        identity = crypto.decrypt_private_key(
            crypto.b64d(node["wrappedPrivate"]), crypto.derive_kek(master)
        )
        assert identity.public_der() == crypto.b64d(node["publicKey"]), "public key"

        dek = crypto.unwrap_dek(crypto.b64d(node["wrappedDek"]), identity)
        plaintext = crypto.decrypt_file(crypto.b64d(node["blob"]), dek, node["fileId"])
        assert plaintext == crypto.b64d(node["plaintext"]), "node ciphertext"
        metadata = crypto.decrypt_metadata(crypto.b64d(node["emeta"]), dek)
        assert metadata["name"] == node["name"], "node metadata"
        print("✓ node → python: identity, DEK, ciphertext, metadata")

        # --- Python -> Node ------------------------------------------
        account = create_account("python-password", iterations=1200)
        py_dek = os.urandom(32)
        py_file_id = os.urandom(16).hex()
        py_payload = b"python to node payload \xf0\x9f\x94\x92"
        py_blob = crypto.encrypt_file(py_payload, py_dek, py_file_id)
        py_wrapped = crypto.wrap_dek(py_dek, account.identity.public_der())
        py_meta = {"name": "from-python.txt", "size": len(py_payload), "mime": "text/plain"}
        py_emeta = crypto.encrypt_metadata(py_meta, py_dek)

        py_file = tmp / "python.json"
        py_file.write_text(
            json.dumps(
                {
                    "password": "python-password",
                    "iterations": account.iterations,
                    "salt": crypto.b64e(account.salt),
                    "verifier": crypto.b64e(account.verifier),
                    "wrappedPrivate": crypto.b64e(account.wrapped_private_key),
                    "fileId": py_file_id,
                    "wrappedDek": crypto.b64e(py_wrapped),
                    "blob": crypto.b64e(py_blob),
                    "emeta": crypto.b64e(py_emeta),
                    "plaintext": crypto.b64e(py_payload),
                    "name": py_meta["name"],
                    "expectedProof": crypto.make_proof(account.verifier, "verify-nonce"),
                }
            )
        )
        subprocess.run([NODE, str(SCRIPT), "verify", str(py_file)], check=True, cwd=tmp)
        print("✓ python → node: identity, DEK, ciphertext, metadata, proof")
        print("interop OK — browser and Python implementations are wire-compatible")


if __name__ == "__main__":
    main()
