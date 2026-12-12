"""Command line interface for SecureVault.

Examples
--------
    securevault register alice
    securevault login alice
    securevault upload ./report.pdf
    securevault list
    securevault share <file-id> bob
    securevault download <file-id> -o ./out/
    securevault audit
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .client import ApiError, SecureVaultClient, SecureVaultError

SESSION_PATH = Path.home() / ".securevault" / "session.json"
DEFAULT_URL = os.environ.get("SV_URL", "http://127.0.0.1:8000")


def _fail(message: str) -> "NoReturn":  # type: ignore[name-defined]
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(1)


def _password(confirm: bool = False) -> str:
    env = os.environ.get("SV_PASSWORD")
    if env:
        return env
    first = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Confirm password: ") != first:
        _fail("passwords do not match")
    return first


def _save_session(session: dict) -> None:
    SESSION_PATH.parent.mkdir(parents=True, exist_ok=True)
    SESSION_PATH.write_text(json.dumps(session, indent=2))
    os.chmod(SESSION_PATH, 0o600)


def _load_session() -> dict:
    if not SESSION_PATH.exists():
        _fail("not logged in — run `securevault login <username>`")
    return json.loads(SESSION_PATH.read_text())


def _unlocked_client(args) -> SecureVaultClient:
    session = _load_session()
    try:
        return SecureVaultClient.from_session(args.base, session, _password())
    except SecureVaultError as exc:
        _fail(str(exc))


def _token_client(args) -> SecureVaultClient:
    session = _load_session()
    client = SecureVaultClient(args.base)
    client.token = session["token"]
    client.username = session["username"]
    return client


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def cmd_register(args) -> None:
    client = SecureVaultClient(args.base)
    password = _password(confirm=True)
    client.register(args.username, password, iterations=args.iterations)
    _save_session(client.session())
    print(f"✓ account '{args.username}' created and unlocked")


def cmd_login(args) -> None:
    client = SecureVaultClient(args.base)
    client.login(args.username, _password())
    _save_session(client.session())
    print(f"✓ logged in as {client.username}")


def cmd_logout(args) -> None:
    try:
        _token_client(args).logout()
    except SecureVaultError:
        pass
    SESSION_PATH.unlink(missing_ok=True)
    print("✓ logged out")


def cmd_whoami(args) -> None:
    print(_load_session()["username"])


def cmd_upload(args) -> None:
    client = _unlocked_client(args)
    file_id = client.upload(args.path)
    print(f"✓ encrypted and uploaded: {file_id}")


def cmd_list(args) -> None:
    client = _unlocked_client(args)
    files = client.list_files()
    if not files:
        print("no files yet — upload one with `securevault upload <path>`")
        return
    print(f"{'ID':34} {'SIZE':>10}  {'OWNER':<12} {'SHARED WITH':<20} NAME")
    print("-" * 100)
    for item in files:
        owner = "you" if item["is_owner"] else item["owner"]
        shared = ",".join(item.get("shared_with", [])) or "-"
        print(
            f"{item['file_id']:34} {_human(item['size']):>10}  "
            f"{owner:<12} {shared[:20]:<20} {item['name']}"
        )


def cmd_download(args) -> None:
    client = _unlocked_client(args)
    target = args.output
    if target is None:
        target = "."
    result = client.download(args.file_id, target)
    meta = result["metadata"]
    print(f"✓ decrypted '{meta.get('name')}' ({len(result['data'])} bytes) → {target}")


def cmd_share(args) -> None:
    client = _unlocked_client(args)
    client.share(args.file_id, args.recipient)
    print(f"✓ shared {args.file_id} with {args.recipient}")


def cmd_revoke(args) -> None:
    client = _token_client(args)
    client.revoke(args.file_id, args.recipient)
    print(f"✓ revoked {args.recipient} from {args.file_id}")


def cmd_delete(args) -> None:
    client = _token_client(args)
    client.delete(args.file_id)
    print(f"✓ deleted {args.file_id}")


def cmd_audit(args) -> None:
    client = _token_client(args)
    events = client.audit()
    if not events:
        print("no audit events")
        return
    import datetime

    for event in events:
        when = datetime.datetime.fromtimestamp(event["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        detail = f"  ({event['detail']})" if event.get("detail") else ""
        print(f"{when}  {event['action']:<10} {(event['file_id'] or '')[:12]:<12}{detail}")


def cmd_stats(args) -> None:
    client = _token_client(args)
    stats = client.stats()
    print(f"files owned        : {stats['files_owned']}")
    print(f"shared with me     : {stats['files_shared_with_me']}")
    print(f"ciphertext stored  : {_human(stats['ciphertext_bytes_owned'])}")
    print(f"audit events       : {stats['audit_events']}")


def cmd_link(args) -> None:
    client = _unlocked_client(args)
    link = client.create_link(args.file_id, ttl_seconds=args.ttl)
    print(f"✓ public link created (expires in {args.ttl}s)")
    print(link["url"])
    print("\nThe fragment key is not stored server-side. Treat this URL as a secret.")


def cmd_links(args) -> None:
    client = _token_client(args)
    links = client.list_links(args.file_id)
    if not links:
        print("no links for this file")
        return
    import time

    for link in links:
        remaining = max(0, int(link["expires_at"] - time.time()))
        hours, rest = divmod(remaining, 3600)
        minutes = rest // 60
        print(f"{link['link_id']}  expires in {hours}h {minutes}m")


def cmd_unlink(args) -> None:
    client = _token_client(args)
    client.revoke_link(args.file_id, args.link_id)
    print(f"✓ revoked link {args.link_id}")


def cmd_open_link(args) -> None:
    client = SecureVaultClient(args.base)
    result = client.open_link(args.link_id, args.key, args.output or ".")
    print(
        f"✓ opened link and decrypted '{result['metadata'].get('name')}' "
        f"({len(result['data'])} bytes)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securevault",
        description="Encrypt files in your browser/SDK and store only ciphertext in the cloud.",
    )
    parser.add_argument("--base", default=DEFAULT_URL, help=f"API base URL (default: {DEFAULT_URL})")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("register", help="create an account")
    p.add_argument("username")
    p.add_argument("--iterations", type=int, default=None, help="PBKDF2 iterations")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("login", help="sign in")
    p.add_argument("username")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("logout", help="clear the local session")
    p.set_defaults(func=cmd_logout)

    p = sub.add_parser("whoami", help="show the signed-in user")
    p.set_defaults(func=cmd_whoami)

    p = sub.add_parser("upload", help="encrypt and upload a file")
    p.add_argument("path")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("list", help="list your files")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("download", help="download and decrypt a file")
    p.add_argument("file_id")
    p.add_argument("-o", "--output", default=None, help="destination file or directory")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("share", help="share a file with another user")
    p.add_argument("file_id")
    p.add_argument("recipient")
    p.set_defaults(func=cmd_share)

    p = sub.add_parser("revoke", help="revoke a share")
    p.add_argument("file_id")
    p.add_argument("recipient")
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("delete", help="delete one of your files")
    p.add_argument("file_id")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("audit", help="show your audit trail")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("stats", help="show storage / sharing stats")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("link", help="create a public share link")
    p.add_argument("file_id")
    p.add_argument("--ttl", type=int, default=86400, help="seconds until expiry (default 1 day)")
    p.set_defaults(func=cmd_link)

    p = sub.add_parser("links", help="list public links for a file")
    p.add_argument("file_id")
    p.set_defaults(func=cmd_links)

    p = sub.add_parser("unlink", help="revoke a public link")
    p.add_argument("file_id")
    p.add_argument("link_id")
    p.set_defaults(func=cmd_unlink)

    p = sub.add_parser("open-link", help="open a public link without an account")
    p.add_argument("link_id")
    p.add_argument("key", help="fragment key from the URL")
    p.add_argument("-o", "--output", default=None, help="destination file or directory")
    p.set_defaults(func=cmd_open_link)

    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except ApiError as exc:
        _fail(exc.detail)
    except (SecureVaultError, ValueError, FileNotFoundError) as exc:
        _fail(str(exc))
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        raise SystemExit(130) from None


if __name__ == "__main__":
    main()
