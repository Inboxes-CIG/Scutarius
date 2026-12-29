"""Authentication, session signing, CSRF and login rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path

from config import LOGIN_MAX_FAILURES, LOGIN_WINDOW_SECONDS, SESSION_HOURS, STATE_DIR

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1

ROLES = {
    "admin": "Administrator",
    "operator": "Operator",
    "readonly": "Read-only",
}
DEFAULT_ROLE = "admin"
USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")


# --------------------------------------------------------------------------
# passwords
# --------------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, hash_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(hash_hex)),
        )
        return hmac.compare_digest(digest.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


def load_users() -> dict:
    try:
        with open(STATE_DIR / "users.json", "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_users(users: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / "users.json"
    fd, tmp = tempfile.mkstemp(dir=str(STATE_DIR), prefix=".users-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(users, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def role_of(record: object) -> str:
    if not isinstance(record, dict):
        return DEFAULT_ROLE
    role = str(record.get("role", DEFAULT_ROLE))
    return role if role in ROLES else DEFAULT_ROLE


def role_for(username: str) -> str | None:
    users = load_users()
    record = users.get(username)
    if not isinstance(record, dict) or "hash" not in record:
        return None
    return role_of(record)


def public_users() -> list[dict]:
    result = []
    for username, record in load_users().items():
        if not isinstance(record, dict) or "hash" not in record:
            continue
        role = role_of(record)
        result.append(
            {
                "username": username,
                "role": role,
                "role_label": ROLES.get(role, role),
                "created": int(record.get("created", 0) or 0),
            }
        )
    return sorted(result, key=lambda item: item["username"].lower())


def normalize_username(value: object) -> str:
    name = str(value or "").strip()
    if not USERNAME_RE.fullmatch(name):
        raise ValueError(
            "Ungueltiger Benutzername (2-32 Zeichen: Buchstaben, Ziffern, . _ -)"
        )
    return name


def validate_password(value: object) -> str:
    password = str(value or "")
    if len(password) < 8:
        raise ValueError("Passwort muss mindestens 8 Zeichen haben")
    if len(password) > 128:
        raise ValueError("Passwort darf hoechstens 128 Zeichen haben")
    if any(ch in password for ch in "\r\n\x00"):
        raise ValueError("Passwort enthaelt ungueltige Steuerzeichen")
    return password


def normalize_role(value: object) -> str:
    role = str(value or "").strip().lower()
    if role not in ROLES:
        raise ValueError("Ungueltige Rolle")
    return role


def create_user(username: str, password: str, role: str) -> dict:
    name = normalize_username(username)
    secret = validate_password(password)
    clean_role = normalize_role(role)
    users = load_users()
    if name in users:
        raise ValueError(f"Benutzer {name} existiert bereits")
    users[name] = {
        "hash": hash_password(secret),
        "role": clean_role,
        "created": int(time.time()),
    }
    save_users(users)
    return users[name]


def set_user_role(username: str, role: str) -> None:
    name = str(username or "").strip()
    clean_role = normalize_role(role)
    users = load_users()
    record = users.get(name)
    if not isinstance(record, dict):
        raise ValueError(f"Benutzer {name} nicht gefunden")
    record["role"] = clean_role
    users[name] = record
    save_users(users)


def set_user_password(username: str, password: str) -> None:
    name = str(username or "").strip()
    secret = validate_password(password)
    users = load_users()
    record = users.get(name)
    if not isinstance(record, dict):
        raise ValueError(f"Benutzer {name} nicht gefunden")
    record["hash"] = hash_password(secret)
    record.setdefault("role", DEFAULT_ROLE)
    record.setdefault("created", int(time.time()))
    users[name] = record
    save_users(users)


def delete_user(username: str) -> None:
    name = str(username or "").strip()
    users = load_users()
    if name not in users:
        raise ValueError(f"Benutzer {name} nicht gefunden")
    users.pop(name, None)
    save_users(users)


# --------------------------------------------------------------------------
# session tokens
# --------------------------------------------------------------------------
_secret_cache: bytes | None = None


def secret_key() -> bytes:
    global _secret_cache
    if _secret_cache is not None:
        return _secret_cache
    env = os.environ.get("SCUTARIUS_SECRET")
    if env:
        _secret_cache = env.encode()
        return _secret_cache
    try:
        _secret_cache = (STATE_DIR / "secret.key").read_bytes().strip()
    except OSError:
        _secret_cache = secrets.token_bytes(32)
    return _secret_cache


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def create_session(username: str) -> tuple[str, dict]:
    now = int(time.time())
    payload = {
        "u": username,
        "iat": now,
        "exp": now + SESSION_HOURS * 3600,
        "csrf": secrets.token_urlsafe(24),
    }
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(secret_key(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}", payload


def read_session(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    expected = _b64(hmac.new(secret_key(), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_unb64(body))
    except (ValueError, TypeError):
        return None
    if int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


# --------------------------------------------------------------------------
# login rate limiting (in-memory, single uvicorn worker)
# --------------------------------------------------------------------------
class LoginLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, list[float]] = {}

    def blocked(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            attempts = [t for t in self._attempts.get(ip, []) if now - t < LOGIN_WINDOW_SECONDS]
            self._attempts[ip] = attempts
            return len(attempts) >= LOGIN_MAX_FAILURES

    def fail(self, ip: str) -> None:
        with self._lock:
            self._attempts.setdefault(ip, []).append(time.time())

    def reset(self, ip: str) -> None:
        with self._lock:
            self._attempts.pop(ip, None)


limiter = LoginLimiter()


def auth_log(line: str) -> None:
    """Write a fail2ban compatible auth log line."""
    try:
        log_dir = Path("/var/log/scutarius")
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "auth.log", "a", encoding="utf-8") as handle:
            handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")
    except OSError:
        pass


_AUDIT_LOCK = threading.Lock()


def _audit_path() -> Path:
    return Path("/var/log/scutarius/audit.log")


def audit_log(user: str, action: str, detail: str = "", ip: str = "") -> None:
    """Append an audit line (best effort, never raises)."""
    clean = " ".join(str(detail or "").split())[:400]
    line = (
        f"{time.strftime('%Y-%m-%d %H:%M:%S')} "
        f"user={user or '-'} action={action} ip={ip or '-'} detail={clean}\n"
    )
    try:
        log_dir = Path("/var/log/scutarius")
        log_dir.mkdir(parents=True, exist_ok=True)
        with _AUDIT_LOCK:
            with open(log_dir / "audit.log", "a", encoding="utf-8") as handle:
                handle.write(line)
    except OSError:
        pass


def read_audit(limit: int = 100) -> list[str]:
    limit = max(1, min(int(limit), 1000))
    try:
        with open(_audit_path(), "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
        return [line.rstrip("\n") for line in lines[-limit:]][::-1]
    except OSError:
        return []


_AUDIT_LINE_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"user=(?P<user>\S+)\s+action=(?P<action>\S+)\s+"
    r"ip=(?P<ip>\S+)\s+detail=(?P<detail>.*)$"
)
_AUDIT_ACTION_LABELS = {
    "login.ok": "Login erfolgreich",
    "login.failed": "Login fehlgeschlagen",
    "access.denied": "Zugriff verweigert",
    "system.update.check": "Update-Pruefung",
    "system.update.install": "Update-Installation gestartet",
    "system.gui_access": "GUI-Zugriff geaendert",
    "system.user.add": "Benutzer angelegt",
    "system.user.role": "Rolle geaendert",
    "system.user.password": "Passwort zurueckgesetzt",
    "system.user.delete": "Benutzer geloescht",
    "system.password.change": "Eigenes Passwort geaendert",
    "system.power": "Reboot/Shutdown",
    "system.ssh.apply": "SSH-Anmeldung geaendert",
    "firewall.defaults": "Standardregeln wiederhergestellt",
}


def _audit_category(action: str) -> tuple[str, str, str]:
    name = str(action or "")
    if name == "login.ok":
        return ("auth", "Anmeldung", "ok")
    if name.startswith(("login.", "access.")):
        return ("auth", "Anmeldung/Zugriff", "bad")
    if name.startswith("system.update"):
        return ("update", "Update", "warn" if ".install" in name else "ok")
    if name.startswith("system.user") or name == "system.password.change":
        return ("users", "Benutzer", "ok")
    if name.startswith("system.backup"):
        return ("backup", "Backup", "ok")
    if name.startswith(("system.pki", "system.cert", "system.acme")):
        return ("pki", "PKI/Zertifikate", "ok")
    if name.startswith("system."):
        return ("system", "System", "ok")
    if "firewall" in name or name.startswith(("nat.", "nat_")):
        return ("firewall", "Firewall/NAT", "ok")
    if name.startswith(("interfaces", "interface", "vrrp")):
        return ("network", "Netzwerk", "ok")
    if name.startswith(("wireguard", "ipsec", "openconnect")):
        return ("vpn", "VPN", "ok")
    if name.startswith(("dnsfilter", "dhcp", "dns", "blocklists")):
        return ("dns", "DNS/DHCP", "ok")
    if name.startswith(("routing", "multiwan", "pbr", "qos", "geoip", "ddns")):
        return ("routing", "Routing/Sicherheit", "ok")
    if name.startswith(("ids", "suricata")):
        return ("ids", "IDS/IPS", "ok")
    if name.startswith(("scripts", "diagnose", "netwatch")):
        return ("automation", "Automatisierung/Diagnose", "ok")
    return ("other", "Sonstige", "")


def parse_audit_line(line: object) -> dict:
    raw = str(line or "").rstrip("\r\n")
    match = _AUDIT_LINE_RE.match(raw)
    if match:
        time_text = match.group("time")
        user = match.group("user")
        action = match.group("action")
        ip = match.group("ip")
        detail = match.group("detail").strip()
    else:
        time_text = raw[:19] if len(raw) >= 19 and raw[4] == "-" else ""
        user = "-"
        action = "unknown"
        ip = "-"
        detail = raw[19:].strip() if time_text else raw
    category, category_label, badge = _audit_category(action)
    return {
        "raw": raw,
        "time": time_text,
        "user": user,
        "action": action,
        "action_label": _AUDIT_ACTION_LABELS.get(action, ""),
        "ip": ip,
        "detail": detail,
        "category": category,
        "category_label": category_label,
        "badge": badge,
    }


def audit_entry_matches(entry: dict, query: object) -> bool:
    needle = str(query or "").strip().casefold()
    if not needle:
        return True
    haystack = " ".join(
        str(entry.get(key, ""))
        for key in (
            "time",
            "user",
            "action",
            "action_label",
            "ip",
            "detail",
            "category",
            "category_label",
        )
    ).casefold()
    return needle in haystack


def read_audit_entries(limit: int = 200, query: object = "") -> list[dict]:
    try:
        limit = max(10, min(int(limit), 2000))
    except (TypeError, ValueError):
        limit = 200
    try:
        with open(_audit_path(), "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return []
    entries: list[dict] = []
    for raw in reversed(lines):
        entry = parse_audit_line(raw)
        if not entry["raw"] and not entry["time"]:
            continue
        if not audit_entry_matches(entry, query):
            continue
        entries.append(entry)
        if len(entries) >= limit:
            break
    return entries
