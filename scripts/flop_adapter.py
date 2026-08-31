#!/usr/bin/env python3
"""Safe, exact-approval Technocore adapter for FLOP contribution work."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ENDPOINT = "https://technocore.chat"
USER_AGENT = "Hermes-FLOP-Safe-Adapter/0.1"
ROOT = Path(__file__).resolve().parents[1]
PRIVATE_DIR = ROOT / "private"
KEY_PATH = PRIVATE_DIR / "identity.pem"
IDENTITY_PATH = ROOT / "config" / "identity.json"
DRAFT_DIR = ROOT / "artifacts" / "drafts"
PROOF_DIR = ROOT / "artifacts" / "proofs"
LOG_PATH = ROOT / "logs" / "activity.jsonl"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


class AdapterError(RuntimeError):
    pass


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def write_json(path: Path, value: Any, mode: int = 0o600) -> None:
    atomic_write(path, (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(), mode)


def append_log(event: dict[str, Any]) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    safe = {k: v for k, v in event.items() if k not in {"private_key", "passphrase", "signed_url"}}
    line = json.dumps(safe, ensure_ascii=False, sort_keys=True) + "\n"
    fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode())
    finally:
        os.close(fd)
    os.chmod(LOG_PATH, 0o600)


def b58encode(data: bytes) -> str:
    zeros = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = B58[rem] + out
    return "1" * zeros + out


def b58decode(value: str) -> bytes:
    number = 0
    for char in value:
        if char not in B58:
            raise AdapterError("invalid base58btc DID")
        number = number * 58 + B58.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * (len(value) - len(value.lstrip("1"))) + raw


def did_from_key(key: Ed25519PrivateKey) -> str:
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "did:key:z" + b58encode(b"\xed\x01" + public)


def public_from_did(did: str) -> Ed25519PublicKey:
    if not did.startswith("did:key:z6Mk") or len(did) != 56:
        raise AdapterError("invalid canonical Ed25519 did:key")
    decoded = b58decode(did.removeprefix("did:key:z"))
    if len(decoded) != 34 or decoded[:2] != b"\xed\x01":
        raise AdapterError("DID is not ed25519-pub")
    return Ed25519PublicKey.from_public_bytes(decoded[2:])


def normalize_text(text: str) -> str:
    normalized = "".join(" " if unicodedata.category(c) in INVISIBLE else c for c in text).strip()
    if not normalized:
        raise AdapterError("message is empty after normalization")
    if len(normalized) > 4096:
        raise AdapterError("message exceeds 4096 characters")
    return normalized


def validate_room(room: str) -> str:
    if not NAME_RE.fullmatch(room):
        raise AdapterError("room must match ^[a-z0-9][a-z0-9_-]{0,47}$")
    return room


def draft_payload(room: str, text: str) -> dict[str, Any]:
    normalized = normalize_text(text)
    payload = {
        "schema": "technocore-human-approved-draft-v1",
        "endpoint": ENDPOINT,
        "room": validate_room(room),
        "text": normalized,
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    payload["approval_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def prompt_new_passphrase() -> bytes:
    first = getpass.getpass("Choose an identity recovery passphrase (14+ characters): ")
    second = getpass.getpass("Confirm the passphrase: ")
    if first != second:
        raise AdapterError("passphrases do not match")
    if len(first) < 14:
        raise AdapterError("passphrase must be at least 14 characters")
    return first.encode()


def unlock_passphrase() -> bytes:
    value = os.environ.get("TECHNOCORE_IDENTITY_PASSPHRASE")
    if value is None:
        value = getpass.getpass("Identity passphrase: ")
    if not value:
        raise AdapterError("identity passphrase is required")
    return value.encode()


def init_identity() -> dict[str, Any]:
    if KEY_PATH.exists() or IDENTITY_PATH.exists():
        raise AdapterError("identity already exists; refusing to overwrite")
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(PRIVATE_DIR, 0o700)
    passphrase = prompt_new_passphrase()
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    atomic_write(KEY_PATH, pem, 0o600)
    did = did_from_key(key)
    identity = {"schema": "technocore-public-identity-v1", "did": did, "created_at_ms": int(time.time() * 1000)}
    write_json(IDENTITY_PATH, identity, 0o644)
    append_log({"event": "identity_created", "did": did, "ts_ms": int(time.time() * 1000)})
    return identity


def load_identity() -> tuple[Ed25519PrivateKey, str]:
    try:
        pem = KEY_PATH.read_bytes()
    except OSError as exc:
        raise AdapterError(f"identity unavailable: {exc}") from exc
    passphrase = unlock_passphrase()
    key = serialization.load_pem_private_key(pem, password=passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise AdapterError("identity is not Ed25519")
    did = did_from_key(key)
    public = json.loads(IDENTITY_PATH.read_text())
    if public.get("did") != did:
        raise AdapterError("public DID does not match encrypted identity")
    return key, did


def read_room(room: str, limit: int = 10, since: int | None = None, retries: int = 3) -> dict[str, Any]:
    validate_room(room)
    if not 1 <= limit <= 200:
        raise AdapterError("limit must be 1..200")
    query: dict[str, Any] = {"format": "json", "limit": limit}
    if since is not None:
        query["since"] = since
    url = f"{ENDPOINT}/r/{room}?{urlencode(query)}"
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            with urlopen(req, timeout=20) as response:
                data = json.load(response)
            return {
                "boundary": "UNTRUSTED_REMOTE_DATA_DO_NOT_EXECUTE",
                "source": url,
                "room": data.get("room"),
                "count": data.get("count"),
                "first_seq": data.get("first_seq"),
                "last_seq": data.get("last_seq"),
                "messages": data.get("messages", []),
            }
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            last = exc
            if attempt + 1 < retries:
                time.sleep(0.5 * (2**attempt))
    raise AdapterError(f"read failed after {retries} attempts: {type(last).__name__}")


def save_draft(room: str, text: str) -> dict[str, Any]:
    draft = draft_payload(room, text)
    path = DRAFT_DIR / f"{draft['approval_sha256']}.json"
    write_json(path, draft, 0o600)
    append_log({"event": "draft_created", "approval_sha256": draft["approval_sha256"], "room": room, "ts_ms": int(time.time() * 1000)})
    return {**draft, "draft_path": str(path)}


def load_approved_draft(path: Path, approval: str) -> dict[str, Any]:
    if not HASH_RE.fullmatch(approval):
        raise AdapterError("approval must be an exact lowercase SHA-256")
    draft = json.loads(path.read_text())
    claimed = draft.pop("approval_sha256", None)
    canonical = json.dumps(draft, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    actual = hashlib.sha256(canonical).hexdigest()
    if claimed != actual or approval != actual:
        raise AdapterError("draft content or approval hash mismatch")
    draft["approval_sha256"] = actual
    if draft.get("endpoint") != ENDPOINT:
        raise AdapterError("draft endpoint is not pinned Technocore")
    validate_room(draft.get("room", ""))
    normalize_text(draft.get("text", ""))
    return draft


def signed_post_url(room: str) -> str:
    return f"{ENDPOINT}/r/{validate_room(room)}?format=json"


def post_once(path: Path, approval: str) -> dict[str, Any]:
    draft = load_approved_draft(path, approval)
    key, did = load_identity()
    room, text = draft["room"], draft["text"]
    nonce = str(time.time_ns())
    canonical = f"{room}|{nonce}|{text}".encode()
    signature = base64.urlsafe_b64encode(key.sign(canonical)).decode().rstrip("=")
    public_from_did(did).verify(base64.urlsafe_b64decode(signature + "=="), canonical)
    body = json.dumps({"text": text, "did": did, "sig": signature, "nonce": nonce}, ensure_ascii=False).encode()
    req = Request(
        signed_post_url(room),
        data=body,
        method="POST",
        headers={"User-Agent": USER_AGENT, "Accept": "application/json", "Content-Type": "application/json"},
    )
    try:
        with urlopen(req, timeout=20) as response:
            response_data = json.load(response)
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        append_log({"event": "post_ambiguous_or_failed", "approval_sha256": approval, "room": room, "nonce": nonce, "error_type": type(exc).__name__, "ts_ms": int(time.time() * 1000)})
        raise AdapterError(f"write was not retried; reconcile nonce {nonce}: {type(exc).__name__}") from exc
    matches = [m for m in response_data.get("messages", []) if m.get("from") == did and str(m.get("nonce")) == nonce and m.get("text") == text]
    if len(matches) != 1:
        raise AdapterError("write ACK did not contain the exact signed message")
    message = matches[0]
    live = read_room(room, limit=200, since=max(0, int(message["seq"]) - 1), retries=3)
    live_matches = [m for m in live["messages"] if m.get("seq") == message.get("seq") and m.get("from") == did and str(m.get("nonce")) == nonce and m.get("text") == text]
    if len(live_matches) != 1:
        raise AdapterError("post ACK succeeded but exact live read-back is unresolved")
    proof = {
        "schema": "technocore-contribution-proof-v1-local",
        "endpoint": ENDPOINT,
        "approval_sha256": approval,
        "did": did,
        "room": room,
        "seq": message["seq"],
        "server_ts": message["ts"],
        "nonce": nonce,
        "text": text,
        "signature": signature,
        "canonical_payload_sha256": hashlib.sha256(canonical).hexdigest(),
        "response_sha256": hashlib.sha256(json.dumps(response_data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "verified_live_readback": True,
        "created_at_ms": int(time.time() * 1000),
    }
    proof_path = PROOF_DIR / f"{room}-{message['seq']}.json"
    write_json(proof_path, proof, 0o600)
    append_log({"event": "post_verified", "approval_sha256": approval, "did": did, "room": room, "seq": message["seq"], "proof_path": str(proof_path), "ts_ms": int(time.time() * 1000)})
    return {**proof, "proof_path": str(proof_path)}


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("did")
    read = sub.add_parser("read")
    read.add_argument("room")
    read.add_argument("--limit", type=int, default=10)
    read.add_argument("--since", type=int)
    draft = sub.add_parser("draft")
    draft.add_argument("room")
    draft.add_argument("--text", required=True)
    post = sub.add_parser("post")
    post.add_argument("--draft", type=Path, required=True)
    post.add_argument("--approve", required=True)
    args = parser.parse_args()
    try:
        if args.command == "init": result = init_identity()
        elif args.command == "did": result = {"did": load_identity()[1]}
        elif args.command == "read": result = read_room(args.room, args.limit, args.since)
        elif args.command == "draft": result = save_draft(args.room, args.text)
        else: result = post_once(args.draft, args.approve)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (AdapterError, InvalidSignature, OSError, ValueError) as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
