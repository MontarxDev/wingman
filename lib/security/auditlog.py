"""Hash-chained audit log. Prompt text is redacted before it is stored."""

from __future__ import annotations

from lib.compat import env_get

import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path

SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
DOB = re.compile(r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def uuid7() -> str:
    raw = bytearray(os.urandom(16))
    ms = int(time.time() * 1000) & 0xFFFFFFFFFFFF
    raw[0:6] = ms.to_bytes(6, "big")
    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80
    text = raw.hex()
    return f"{text[0:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:32]}"


def luhn_ok(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    alt = False
    for digit in reversed(digits):
        if alt:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        alt = not alt
    return total % 10 == 0


def redact_text(value: str) -> str:
    value = SSN.sub("[ssn]", value)
    value = DOB.sub("[dob]", value)
    student = env_get("WINGMAN_STUDENT_ID_REGEX", "").strip()
    if student:
        value = re.sub(student, "[student-id]", value)

    def card(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if luhn_ok(digits):
            return "[card]"
        return match.group(0)

    return CARD.sub(card, value)


def redact(value):
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        return {key: redact(item) for key, item in value.items() if key != "hash"}
    return value


def canonical(record: dict) -> str:
    body = {key: value for key, value in record.items() if key != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def link_record(prev_hash: str, event: str, fields: dict | None = None) -> dict:
    record = redact(dict(fields or {}))
    record["ts"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["event_id"] = uuid7()
    record["event"] = event
    record["prev_hash"] = prev_hash or ""
    record["hash"] = hashlib.sha256((record["prev_hash"] + canonical(record)).encode()).hexdigest()
    return record


def _day_path(root: Path, day: str | None = None) -> Path:
    day = day or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return root / f"{day}.jsonl"


def last_hash(path: Path) -> str:
    if not path.exists():
        return ""
    last = ""
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        last = json.loads(line).get("hash") or last
    return last


def append_event(root: Path, event: str, fields: dict | None = None) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    path = _day_path(root)
    record = link_record(last_hash(path), event, fields)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return record


def verify_chain(path: Path) -> dict:
    prev = ""
    count = 0
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        record = json.loads(line)
        stored = record.get("hash")
        expect = hashlib.sha256(((record.get("prev_hash") or "") + canonical(record)).encode()).hexdigest()
        if record.get("prev_hash") != prev or stored != expect:
            return {"ok": False, "line": number, "records": count, "reason": "chain break"}
        prev = stored
        count += 1
    return {"ok": True, "line": 0, "records": count, "head": prev}


def seal_day(path: Path, key_path: Path) -> Path:
    """Sign the chain head with an Ed25519 key. The private key stays root-only."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    result = verify_chain(path)
    if not result["ok"]:
        raise ValueError("Refusing to seal a broken audit chain")
    if key_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    else:
        key = Ed25519PrivateKey.generate()
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(key_path, 0o600)
        public = key_path.with_suffix(".pub")
        public.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        os.chmod(public, 0o644)
    signature = key.sign(result["head"].encode())
    sealed = path.with_suffix(".seal")
    sealed.write_text(json.dumps({"head": result["head"], "signature_hex": signature.hex()}) + "\n")
    os.chmod(sealed, 0o644)
    return sealed


def verify_seal(path: Path, public_path: Path) -> bool:
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature

    result = verify_chain(path)
    if not result["ok"]:
        return False
    seal = json.loads(path.with_suffix(".seal").read_text())
    if seal.get("head") != result["head"]:
        return False
    key = serialization.load_pem_public_key(public_path.read_bytes())
    try:
        key.verify(bytes.fromhex(seal["signature_hex"]), result["head"].encode())
    except InvalidSignature:
        return False
    return True
