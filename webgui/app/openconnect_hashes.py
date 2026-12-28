"""Imported password hash support for OpenConnect local users.

Stores and verifies already-hashed passwords in the three configured hash
types without ever needing the plaintext password:

* ``pbkdf2``       -- ``$sha512$<iterations>$<base64 salt>$<base64 dk16>``
* ``nt-encrypted`` -- base64-encoded 16-byte NT hash (UTF-16LE MD4)
* ``encrypted``    -- 16-character HASH64 legacy hash bound to a username

The module is shared by the WebGUI/root helper and the PAM helper so both
validate/save and verify with exactly the same rules.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from pathlib import Path

HASH_TYPES = ("pbkdf2", "nt-encrypted", "encrypted")
HASH_FILE_NAME = "openconnect-user-hashes.json"
DEFAULT_HASH_FILE = Path("/etc/scutarius") / HASH_FILE_NAME

HASH64_CHARS = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PBKDF2_RE = re.compile(
    r"^\$sha512\$(?P<iter>\d+)\$(?P<salt>[A-Za-z0-9+/=]+)\$(?P<dk>[A-Za-z0-9+/=]+)$"
)
_MIN_PBKDF2_ITERATIONS = 1
_MAX_PBKDF2_ITERATIONS = 1_000_000
_MIN_SALT_BYTES = 8
_MAX_SALT_BYTES = 64
_DK_BYTES = 16


class HashError(ValueError):
    pass


def default_hash_state() -> dict:
    return {"version": 1, "users": {}}


def _clean_hash_value(value: object) -> str:
    text = "".join(str(value or "").split())
    if not text:
        raise HashError("Hash fehlt")
    if len(text) > 2048:
        raise HashError("Hash ist zu lang")
    return text


def _b64decode_strict(value: str) -> bytes:
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except Exception as exc:  # noqa: BLE001
        raise HashError("Ungueltiger Base64-Wert im Hash") from exc


def normalize_hash_record(
    hash_type: object,
    hash_value: object,
    binding_username: object = "",
    username: object = "",
) -> dict:
    """Validate and normalize a hash record for storage."""
    kind = str(hash_type or "").strip().lower()
    if kind not in HASH_TYPES:
        raise HashError(f"Unbekannter Hash-Typ: {kind or '-'}")
    value = _clean_hash_value(hash_value)
    if kind == "pbkdf2":
        match = _PBKDF2_RE.fullmatch(value)
        if not match:
            raise HashError(
                "Ungueltiger pbkdf2-Hash (Format: $sha512$Iterationen$Salt$Hash)"
            )
        try:
            iterations = int(match.group("iter"))
        except ValueError as exc:
            raise HashError("Ungueltige Iterationszahl im pbkdf2-Hash") from exc
        if not (_MIN_PBKDF2_ITERATIONS <= iterations <= _MAX_PBKDF2_ITERATIONS):
            raise HashError("Iterationszahl im pbkdf2-Hash ausserhalb des erlaubten Bereichs")
        salt = _b64decode_strict(match.group("salt"))
        derived = _b64decode_strict(match.group("dk"))
        if not (_MIN_SALT_BYTES <= len(salt) <= _MAX_SALT_BYTES):
            raise HashError("Salt im pbkdf2-Hash hat eine ungueltige Laenge")
        if len(derived) != _DK_BYTES:
            raise HashError("Pruefwert im pbkdf2-Hash muss 16 Byte lang sein")
        canonical = (
            f"$sha512${iterations}$"
            f"{base64.b64encode(salt).decode('ascii')}$"
            f"{base64.b64encode(derived).decode('ascii')}"
        )
        return {"type": "pbkdf2", "hash": canonical}
    if kind == "nt-encrypted":
        if re.fullmatch(r"[0-9A-Fa-f]{32}", value):
            try:
                raw = bytes.fromhex(value)
            except ValueError as exc:
                raise HashError(
                    "Ungueltiger nt-encrypted-Hash (Base64 mit 16 Byte oder 32 Hex-Zeichen)"
                ) from exc
        else:
            try:
                raw = base64.b64decode(value.encode("ascii"), validate=True)
            except Exception as exc:  # noqa: BLE001
                raise HashError(
                    "Ungueltiger nt-encrypted-Hash (Base64 mit 16 Byte oder 32 Hex-Zeichen)"
                ) from exc
        if len(raw) != 16:
            raise HashError(
                "Ungueltiger nt-encrypted-Hash (Base64 mit 16 Byte oder 32 Hex-Zeichen)"
            )
        return {
            "type": "nt-encrypted",
            "hash": base64.b64encode(raw).decode("ascii"),
        }
    # encrypted
    if len(value) != 16 or any(ch not in HASH64_CHARS for ch in value):
        raise HashError("Ungueltiger encrypted-Hash (erwartet 16 Zeichen)")
    binding = str(binding_username or username or "").strip()
    if not binding:
        raise HashError("Benutzername fuer Hash-Bindung fehlt")
    if len(binding) > 64 or any(ord(ch) < 32 or ord(ch) == 127 for ch in binding):
        raise HashError("Benutzername fuer Hash-Bindung ungueltig")
    return {"type": "encrypted", "hash": value, "binding_username": binding}


def normalize_hash_state(raw: object) -> dict:
    state = default_hash_state()
    if not isinstance(raw, dict):
        return state
    raw_users = raw.get("users")
    if not isinstance(raw_users, dict):
        return state
    users: dict[str, dict] = {}
    for username, entry in raw_users.items():
        name = str(username or "").strip()
        if not name or not isinstance(entry, dict):
            continue
        kind = str(entry.get("type") or "").strip().lower()
        value = str(entry.get("hash") or "").strip()
        if kind not in HASH_TYPES or not value:
            continue
        try:
            record = normalize_hash_record(
                kind,
                value,
                entry.get("binding_username", ""),
                username=name,
            )
        except HashError:
            continue
        users[name] = record
    state["users"] = users
    return state


def load_hash_state(path: Path | str = DEFAULT_HASH_FILE) -> dict:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default_hash_state()
    return normalize_hash_state(raw)


def save_hash_state(path: Path | str, state: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = normalize_hash_state(state)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    target.write_text(text, encoding="utf-8")


def set_user_hash(state: dict, username: str, record: dict) -> dict:
    normalized = normalize_hash_state(state)
    normalized["users"][str(username)] = dict(record)
    return normalized


def remove_user_hash(state: dict, username: str) -> dict:
    normalized = normalize_hash_state(state)
    normalized["users"].pop(str(username), None)
    return normalized


def rename_user_hash(state: dict, old_username: str, new_username: str) -> dict:
    normalized = normalize_hash_state(state)
    record = normalized["users"].pop(str(old_username), None)
    if record is not None:
        normalized["users"][str(new_username)] = record
    return normalized


def _md4_pure(data: bytes) -> bytes:
    def f(x: int, y: int, z: int) -> int:
        return (x & y) | (~x & z)

    def g(x: int, y: int, z: int) -> int:
        return (x & y) | (x & z) | (y & z)

    def h(x: int, y: int, z: int) -> int:
        return x ^ y ^ z

    def rol(value: int, bits: int) -> int:
        value &= 0xFFFFFFFF
        return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF

    message = bytearray(data)
    bit_len = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    message.append(0x80)
    while len(message) % 64 != 56:
        message.append(0)
    message += bit_len.to_bytes(8, "little")
    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    mask = 0xFFFFFFFF
    for offset in range(0, len(message), 64):
        x = [
            int.from_bytes(message[offset + i * 4 : offset + i * 4 + 4], "little")
            for i in range(16)
        ]
        a, b, c, d = a0, b0, c0, d0
        for base in range(0, 16, 4):
            a = rol(a + f(b, c, d) + x[base], 3)
            d = rol(d + f(a, b, c) + x[base + 1], 7)
            c = rol(c + f(d, a, b) + x[base + 2], 11)
            b = rol(b + f(c, d, a) + x[base + 3], 19)
        for base in range(4):
            a = rol(a + g(b, c, d) + x[base] + 0x5A827999, 3)
            d = rol(d + g(a, b, c) + x[base + 4] + 0x5A827999, 5)
            c = rol(c + g(d, a, b) + x[base + 8] + 0x5A827999, 9)
            b = rol(b + g(c, d, a) + x[base + 12] + 0x5A827999, 13)
        for group in (
            (0, 8, 4, 12),
            (2, 10, 6, 14),
            (1, 9, 5, 13),
            (3, 11, 7, 15),
        ):
            a = rol(a + h(b, c, d) + x[group[0]] + 0x6ED9EBA1, 3)
            d = rol(d + h(a, b, c) + x[group[1]] + 0x6ED9EBA1, 9)
            c = rol(c + h(d, a, b) + x[group[2]] + 0x6ED9EBA1, 11)
            b = rol(b + h(c, d, a) + x[group[3]] + 0x6ED9EBA1, 15)
        a0 = (a0 + a) & mask
        b0 = (b0 + b) & mask
        c0 = (c0 + c) & mask
        d0 = (d0 + d) & mask
    return a0.to_bytes(4, "little") + b0.to_bytes(4, "little") + c0.to_bytes(4, "little") + d0.to_bytes(4, "little")


def md4_digest(data: bytes) -> bytes:
    try:
        return hashlib.new("md4", data).digest()
    except (ValueError, TypeError):
        return _md4_pure(data)


def nt_hash_b64(password: str) -> str:
    digest = md4_digest(str(password).encode("utf-16le"))
    return base64.b64encode(digest).decode("ascii")


def hash64_encode(data: bytes) -> str:
    out: list[str] = []
    for offset in range(0, len(data) - 2, 3):
        v1, v2, v3 = data[offset : offset + 3]
        out.append(HASH64_CHARS[v1 & 0x3F])
        out.append(HASH64_CHARS[((v2 & 0x0F) << 2) | (v1 >> 6)])
        out.append(HASH64_CHARS[((v3 & 0x03) << 4) | (v2 >> 4)])
        out.append(HASH64_CHARS[v3 >> 2])
    return "".join(out)


def _repeat_user_prefix(username: str, size: int = 4) -> bytes:
    if not username:
        return b""
    user_bytes = username.encode("utf-8")
    if not user_bytes:
        return b""
    repeats = (size + len(user_bytes) - 1) // len(user_bytes)
    return (user_bytes * repeats)[:size]


def encrypted_hash(password: str, binding_username: str) -> str:
    secret = str(password).encode("utf-8")
    if len(secret) > 32:
        raise HashError("Passwort zu lang fuer encrypted-Hash")
    user = str(binding_username or "")
    if user and len(secret) < 28:
        secret += _repeat_user_prefix(user, 4)
    pad_size = 32 if len(secret) > 16 else 16
    secret = secret[:pad_size].ljust(pad_size, b"\x00")
    digest = hashlib.md5(secret).digest()
    trimmed = bytes(byte for index, byte in enumerate(digest) if (index + 1) % 4 != 0)
    return hash64_encode(trimmed)


def hash_password(password: str, iterations: int = 200_000) -> str:
    if not isinstance(password, str) or not password:
        raise HashError("Passwort fehlt")
    iterations = max(_MIN_PBKDF2_ITERATIONS, min(int(iterations), _MAX_PBKDF2_ITERATIONS))
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), salt, iterations, dklen=_DK_BYTES
    )
    return (
        f"$sha512${iterations}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(derived).decode('ascii')}"
    )


def verify_password(password: str, record: object) -> bool:
    if not isinstance(record, dict):
        return False
    kind = str(record.get("type") or "").strip().lower()
    stored = str(record.get("hash") or "").strip()
    if not stored or not isinstance(password, str):
        return False
    try:
        if kind == "pbkdf2":
            match = _PBKDF2_RE.fullmatch(stored)
            if not match:
                return False
            iterations = int(match.group("iter"))
            if not (_MIN_PBKDF2_ITERATIONS <= iterations <= _MAX_PBKDF2_ITERATIONS):
                return False
            salt = _b64decode_strict(match.group("salt"))
            expected = _b64decode_strict(match.group("dk"))
            if not (_MIN_SALT_BYTES <= len(salt) <= _MAX_SALT_BYTES) or len(expected) != _DK_BYTES:
                return False
            actual = hashlib.pbkdf2_hmac(
                "sha512", password.encode("utf-8"), salt, iterations, dklen=_DK_BYTES
            )
            return hmac.compare_digest(actual, expected)
        if kind == "nt-encrypted":
            if re.fullmatch(r"[0-9A-Fa-f]{32}", stored):
                expected = bytes.fromhex(stored)
            else:
                expected = base64.b64decode(stored.encode("ascii"), validate=True)
            if len(expected) != 16:
                return False
            actual = md4_digest(password.encode("utf-16le"))
            return hmac.compare_digest(actual, expected)
        if kind == "encrypted":
            binding = str(record.get("binding_username") or "").strip()
            if not binding or len(stored) != 16:
                return False
            actual = encrypted_hash(password, binding)
            return hmac.compare_digest(actual, stored)
    except Exception:  # noqa: BLE001 - malformed stored hash must not authenticate
        return False
    return False
