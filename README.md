# SecureVault

**A cryptographic framework for confidential cloud file storage and sharing.**

Files are encrypted in the client (browser or Python SDK) before they touch the
network. The server stores opaque ciphertext, encrypted metadata and
recipient-specific wrapped keys — it can store, list, route and delete files, but
it can never read them.

> Educational reference implementation. The cryptography is real and
> cross-implementation tested, but this project has **not** been independently
> audited. Read the [security model](#security-model) before trusting it with
> anything sensitive.

---

## Highlights

- **Client-side encryption** — AES-256-GCM, 1 MiB authenticated chunks, per-file DEK
- **Zero-knowledge server** — no passwords, plaintext, DEKs or private keys
- **Password → key hierarchy** — PBKDF2-HMAC-SHA256 (600,000 rounds) + HKDF domain separation
- **P-256 ECDH envelope sharing** — wrap a file DEK for any recipient's public key
- **Public share links** — expiring URLs whose key lives in the URL fragment, never on the server
- **Encrypted metadata** — filenames, sizes and MIME types are not visible to the server
- **Challenge-response login** — the password is never transmitted
- **Granular sharing + revocation** — revoke a wrapped key without re-encrypting the file
- **Server Inspector** — an operator view that proves zero-knowledge, with a live plaintext search and a tamper test
- **Integrity verification & preview** — decrypt text, images and PDFs locally; tampered ciphertext fails closed
- **Quota, search, sort, audit CSV export, auto-lock** — the everyday features a demo needs
- **Three clients, one protocol** — browser (WebCrypto), Python SDK and CLI
- **Interop tested** — a Node harness proves the browser and Python implementations are byte-compatible
- **Ships anywhere** — Docker Compose plus a one-command portable zip export

---

## Screenshots

### Landing page & live encryption playground

Client-side AES-256-GCM demo runs entirely in the browser — ciphertext and key never leave the tab.

![SecureVault landing page](docs/screenshots/01-landing.png)

![Live encryption playground](docs/screenshots/02-playground-encrypted.png)

### Vault dashboard

Signed-in workspace: encrypt & upload, key hierarchy, file list, preview, share, and audit trail.

![Vault dashboard](docs/screenshots/03-vault-dashboard.png)

### Server Inspector

Operator view of what the server actually stores — accounts, ciphertext blobs, wrapped keys, and zero plaintext.

![Server Inspector](docs/screenshots/04-server-inspector.png)

---

## Quick start

```bash
cd securevault

python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# start the API + web app
SV_DATA_DIR=data .venv/bin/uvicorn securevault.server:create_app --factory --reload
```

Open **http://127.0.0.1:8000** — the landing page includes a live WebCrypto
encryption playground; click **Create account** to open the vault dashboard.

API docs (OpenAPI): **http://127.0.0.1:8000/docs**

Optional: seed two demo accounts and a sample file:

```bash
.venv/bin/python scripts/seed_demo.py
# alice / alice-password
# bob   / bob-password
```

Open the **Server Inspector** at **http://127.0.0.1:8000/admin** (demo admin key
`demo-admin`). It shows every database row and ciphertext byte the operator can
see — and none of the plaintext.

### Docker

```bash
docker compose up --build
# app       → http://localhost:8000
# inspector → http://localhost:8000/admin
```

### Export a portable zip

```bash
make export
# or: ./scripts/export_zip.sh my-project.zip
```

The archive excludes the venv, local databases and caches, so you can unzip it
and open the folder directly in VS Code, PyCharm, Cursor or any other editor.

---

## Final-year demo script (7 minutes)

The landing page has a **Guided demo** button that shows this list during the
presentation. Each step proves a different property.

1. **Encrypt in the landing playground.** Type a sentence, press *Encrypt in
   browser*. The ciphertext and key appear in the page; the key exists only in
   that tab.
2. **Register Alice and upload a text file.** Watch the step log: reading,
   AES-256-GCM encryption, DEK wrapping, metadata encryption, upload. The
   ciphertext is larger than the file (header + nonces + GCM tags).
3. **Preview and Details.** *Preview* decrypts the file in the tab and shows an
   integrity badge. *Details* shows the raw `SVLT1` envelope and its SHA-256 —
   visible without any key.
4. **Open the Server Inspector** (`/admin`, key `demo-admin`). Show the users
   and files tables: salt, verifier, public keys, wrapped DEKs, encrypted
   metadata — no plaintext. Search for a phrase from the uploaded file:
   **0 matches across N blobs**.
5. **Tamper test.** In the Inspector press *Tamper* on the file. Back in the
   app, download it. AES-256-GCM rejects the altered ciphertext and the UI
   reports an integrity failure. The server cannot forge a valid file.
6. **Share with Bob.** Register `bob` in an incognito window. In Alice's tab,
   *Share → bob*. Bob refreshes and downloads the file, decrypted with his own
   private key.
7. **Public link.** In Alice's Share dialog, *Create link* (1 hour / 1 day /
   7 days). Copy the URL and open it in a private window — no account needed.
   The decryption key rides in the `#fragment`, which never reaches the server.
8. **Revoke.** Remove Bob's share or revoke the link, then refresh. Access is
   denied server-side.

Inspect the server at any point:

```bash
ls -l data/blobs                    # opaque blobs
sqlite3 data/securevault.db \
  'select file_id, owner, ciphertext_size from files;'
grep -r "your plaintext" data/      # no matches
```

---

## Architecture

```
                      ┌───────────────────────────────────────────┐
                      │                BROWSER                    │
                      │  password ──PBKDF2──► master              │
                      │      ├─HKDF──► KEK ──► wrap identity key  │
                      │      └─HKDF──► verifier (proof only)      │
                      │                                           │
                      │  plaintext ──AES-256-GCM──► ciphertext    │
                      │  DEK ──P-256 ECDH+HKDF+AES──► wrapped DEK │
                      └───────────────┬───────────────────────────┘
                                      │ HTTPS (ciphertext only)
                      ┌───────────────▼───────────────────────────┐
                      │                 SERVER                    │
                      │  users   : salt, verifier, public key,    │
                      │            wrapped private key            │
                      │  files   : ciphertext blob, wrapped DEK,  │
                      │            encrypted metadata, size       │
                      │  shares  : file_id, recipient, wrapped DEK│
                      │  audit   : action log                     │
                      └───────────────────────────────────────────┘
```

### Key hierarchy

```
password
   └─ PBKDF2-HMAC-SHA256(salt, 600k) ─► master (32 B)
        ├─ HKDF(info="securevault-kek")      ─► KEK ──AES-GCM──► wrapped P-256 private key
        └─ HKDF(info="securevault-verifier") ─► verifier ──HMAC(nonce)──► login proof

per file:
random 256-bit DEK ──AES-256-GCM──► chunked ciphertext + encrypted metadata
                  └─ ECIES(recipient P-256 public key) ─► wrapped DEK on the server
```

### Sharing

1. Owner's client unwraps their copy of the DEK with their private key.
2. Client generates an ephemeral P-256 key pair, performs ECDH with the
   recipient's public key, derives a wrapping key with HKDF-SHA256 (salt = the
   ephemeral public key), and seals the DEK with AES-256-GCM.
3. Only the wrapped copy is sent to the server, keyed by `(file_id, recipient)`.
4. Revocation deletes that row. The file ciphertext is untouched.

### Public links

1. The client generates a random 256-bit **link key** and seals the file DEK
   with it (`AES-256-GCM`, AAD = `securevault-link|<file_id>`).
2. The sealed DEK and an expiry timestamp go to the server; the link key is
   base64url-encoded into the URL **fragment** (`#/link/<id>/<key>`).
3. Browsers never send the fragment to the server, so the operator cannot open
   the link. The viewer fetches the sealed DEK, opens it with the fragment key,
   then decrypts the file locally.
4. Revoking a link deletes the sealed DEK server-side; expired links are purged
   automatically.

### File format (`SVLT1`)

```
magic "SVLT1" | u32 chunk_count
per chunk: u32 ciphertext_len | 12-byte nonce | AES-GCM ciphertext (tag included)
AAD = file_id + "|" + u32(index) + u32(total)
```

AAD binds each chunk to its file and position, so truncation, reordering or
cross-file substitution fails authentication.

---

## Python SDK

```python
from securevault import SecureVaultClient

alice = SecureVaultClient("http://127.0.0.1:8000")
alice.register("alice", "alice-password")     # or alice.login(...)

file_id = alice.upload("report.pdf")           # encrypted locally
print([(f["name"], f["size"]) for f in alice.list_files()])

alice.share(file_id, "bob")                    # wrap DEK for bob

bob = SecureVaultClient("http://127.0.0.1:8000")
bob.login("bob", "bob-password")
result = bob.download(file_id, "./downloads")  # decrypted locally
print(result["metadata"]["name"])
```

---

## CLI

The CLI stores a session in `~/.securevault/session.json` (mode `0600`). Only the
**wrapped** private key is stored; each command that needs keys asks for the
password (or reads `SV_PASSWORD`).

```bash
securevault --base http://127.0.0.1:8000 register alice
securevault login alice
securevault upload ./report.pdf
securevault list
securevault share <file-id> bob
securevault download <file-id> -o ./downloads/
securevault audit
securevault revoke <file-id> bob
securevault delete <file-id>
```

Run without installing the console script:

```bash
.venv/bin/python -m securevault --base http://127.0.0.1:8000 list
```

---

## API

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/register` | Create account (salt, verifier, public key, wrapped private key) |
| `GET` | `/api/login/challenge/{username}` | Fetch salt, KDF iterations and a one-time nonce |
| `POST` | `/api/login` | Verify `HMAC(verifier, nonce)`; return token + wrapped private key |
| `GET` | `/api/me` | Current account |
| `GET` | `/api/users/{username}/public-key` | Recipient key for sharing |
| `POST` | `/api/files` | Upload ciphertext + wrapped DEK + encrypted metadata |
| `GET` | `/api/files` | List own + shared files (with the caller's wrapped DEK) |
| `GET` | `/api/files/{id}/download` | Ciphertext + wrapped DEK headers |
| `GET` | `/api/files/{id}/ciphertext` | Ciphertext preview + SHA-256 (inspector) |
| `POST` | `/api/files/{id}/share` | Add a recipient wrapped DEK |
| `DELETE` | `/api/files/{id}/share/{user}` | Revoke a recipient |
| `POST` | `/api/files/{id}/links` | Create an expiring public link (sealed DEK + TTL) |
| `GET` | `/api/files/{id}/links` | List links for an owned file |
| `DELETE` | `/api/files/{id}/links/{link}` | Revoke a link |
| `GET` | `/api/links/{link}` | Public link metadata (no auth) |
| `GET` | `/api/links/{link}/download` | Public ciphertext download (no auth) |
| `DELETE` | `/api/files/{id}` | Owner deletes file + blob |
| `GET` | `/api/audit` | Caller's audit events |
| `GET` | `/api/stats` | Counts, ciphertext bytes, quota |
| `GET` | `/api/security` | Protocol summary for the UI |
| `GET` | `/api/admin/overview` | Inspector: users, files, audit (admin key) |
| `GET` | `/api/admin/files/{id}/ciphertext` | Inspector: blob hexdump + SHA-256 |
| `GET` | `/api/admin/search?term=` | Inspector: scan blobs for plaintext |
| `POST` | `/api/admin/files/{id}/tamper` | Demo: flip one ciphertext byte |

All file routes require `Authorization: Bearer <token>`. Admin routes require
the `X-Admin-Key` header (default `demo-admin`). Public link routes are
intentionally unauthenticated.

---

## Project layout

```
securevault/
├── securevault/
│   ├── crypto.py        # protocol primitives (Python)
│   ├── keys.py          # account key hierarchy
│   ├── client.py        # Python SDK
│   ├── cli.py           # `securevault` CLI
│   ├── server.py        # FastAPI app (stores ciphertext only)
│   ├── db.py            # SQLite metadata store
│   ├── storage.py       # pluggable blob store (local disk)
│   └── web/
│       ├── index.html   # landing + dashboard
│       ├── admin.html   # server inspector
│       ├── styles.css
│       ├── crypto.mjs   # browser protocol (mirrors crypto.py)
│       ├── app.mjs      # app UI logic
│       └── admin.mjs    # inspector logic
├── scripts/
│   ├── interop.mjs      # Node client for cross-language tests
│   ├── interop_check.py # Python ↔ browser wire-compat check
│   ├── seed_demo.py     # demo accounts + sample file
│   └── export_zip.sh    # portable project archive
├── tests/
│   ├── test_crypto.py   # 16 crypto tests
│   ├── test_server.py   # 7 end-to-end API tests
│   └── test_features.py # 6 links / tamper / quota / admin tests
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── Makefile
└── README.md
```

---

## Security model

### Protected against

- **Server compromise / database leak** — no plaintext, passwords, DEKs or
  private keys are stored. A dump yields ciphertext and wrapped keys.
- **Malicious operator** — the server cannot decrypt a file without a user's
  private key, which is password-wrapped and only unwrapped client-side.
- **Network eavesdropping** — plaintext never leaves the client; deploy behind
  HTTPS so tokens and ciphertext are also protected in transit.
- **Tampering at rest** — AES-GCM tags plus file/chunk-bound AAD fail closed.
- **Unauthorized accounts** — every download resolves the caller's wrapped DEK;
  no row means `403`.
- **Silent share persistence** — revocation deletes the recipient's wrapped key.

### Not protected against

- **Compromised client** — malware, a malicious browser extension, or XSS on the
  app origin can read keys from memory. Production deployments need a strict CSP,
  SRI, and a hardened origin.
- **Weak passwords** — the stored verifier allows offline guessing; PBKDF2 at
  600k rounds raises the cost but does not eliminate it. There is no PAKE (e.g.
  OPAQUE/SRP) here, so a verifier leak is offline-attackable.
- **Lost password** — there is no recovery mechanism by design.
- **Traffic analysis** — sizes, owners, timestamps and share graph are visible
  to the server.
- **Recipients who already downloaded** — revocation cannot un-share data that
  has already been decrypted.
- **Audit integrity** — the audit log is server-maintained and not signed or
  replicated; a malicious server could rewrite it.
- **Metadata leakage at the protocol edge** — the server sees ciphertext sizes,
  which leak approximate plaintext sizes.
- **Repudiation / key transparency** — no account-key pinning, transparency log
  or TOFU protection against a server that swaps a recipient's public key.

### Status

This is a **reference implementation for learning and prototyping**, not a
production secrets manager. Before production use: independent audit, PAKE-based
login, key transparency, TLS termination, CSP, rate limiting, scoped tokens,
object-storage backend, chunked streaming for large files, and secure key
zeroization.

---

## Tests

```bash
make test        # 29 pytest cases: crypto, API, links, tamper, quota
make interop     # browser crypto.mjs ↔ Python crypto.py wire compatibility
make export      # portable project zip
```

The interop harness runs the **same `web/crypto.mjs`** the browser loads through
Node's WebCrypto and exchanges artifacts with Python in both directions
(identity keys, DEKs, chunked ciphertext, metadata and login proofs).

---

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `SV_DATA_DIR` | `./data` | SQLite database + blob directory |
| `SV_MAX_UPLOAD_MB` | `64` | Per-file ciphertext limit |
| `SV_QUOTA_MB` | `100` | Per-user ciphertext quota |
| `SV_PBKDF2_ITERATIONS` | `600000` | Default KDF cost for new accounts |
| `SV_ADMIN_KEY` | `demo-admin` | Key for the Server Inspector |
| `SV_URL` | `http://127.0.0.1:8000` | CLI default API base |

---

## Roadmap

- [ ] OPAQUE / PAKE login (no offline-attackable verifier)
- [ ] Streaming encryption for multi-GB files
- [ ] S3 / GCS blob backend behind the existing `BlobStore` interface
- [ ] Signed audit log + per-file access history
- [ ] Public-key transparency / TOFU pinning
- [ ] Browser passkey + WebAuthn unlock
- [ ] Envelope re-wrapping on key rotation

---

## License

MIT — see [LICENSE](LICENSE).
