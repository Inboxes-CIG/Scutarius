"""Configuration backup archives for fw01 (Phase 10).

Backups are gzipped tarballs with a manifest.json at the root; every payload
file is listed with size + SHA-256. Only allowlisted paths (state, generated
system configuration, GUI TLS, certificate store) are accepted on restore.
The root helper creates/lists/downloads/deletes backups in
/etc/scutarius/backups and restores them with a pre-restore snapshot + rollback.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile

FORMAT_VERSION = 1
BACKUP_PREFIX = "scutarius-config-"
MAX_ARCHIVE_BYTES = 12_000_000
MAX_TOTAL_BYTES = 25_000_000
MAX_FILE_BYTES = 10_000_000
MAX_FILES = 500
MANIFEST_NAME = "manifest.json"

BACKUP_ID_RE = re.compile(r"^scutarius-config-\d{8}-\d{6}-[a-f0-9]{8}\.tar\.gz$")
CERT_ID_RE = re.compile(r"^[a-f0-9]{8,32}$")
CERT_FILES = {"cert.pem", "key.pem", "req.csr", "chain.pem", "meta.json"}

STATE_FILES = (
    "config.json",
    "users.json",
    "ntp.json",
    "interfaces.json",
    "interfaces.applied.json",
    "filter-chains.json",
    "filter-rules.json",
    "nat-rules.json",
    "address-lists.json",
    "wireguard.json",
    "ipsec.json",
    "openconnect.json",
    "openconnect-groups.json",
    "openconnect-ldap.json",
    "openconnect-radius.json",
    "openconnect-totp.json",
    "suricata.json",
    "routing.json",
    "qos.json",
    "scripts.json",
    "netwatch.json",
    "dns-filter.json",
    "monitoring.json",
    "multiwan.json",
    "pki.json",
    "ipsec-profiles.json",
    "acme.json",
    "pbr.json",
    "ddns.json",
    "kernel-routes.json",
    "schema.json",
)

# State files carrying credentials/secrets; excluded unless include_secrets.
SENSITIVE_STATE_FILES = {
    "users.json",
    "ipsec.json",
    "openconnect-radius.json",
    "openconnect-totp.json",
    "monitoring.json",
    "acme.json",
    "ddns.json",
}

# archive relative path -> (absolute source path, mode, owner, group, sensitive)
# owner/group are applied on restore; mode is octal permission bits.
SYSTEM_FILES: dict[str, tuple[str, int, str, str, bool]] = {
    "nftables.conf": ("/etc/nftables.conf", 0o644, "root", "root", False),
    "dnsmasq/scutarius.conf": ("/etc/dnsmasq.d/scutarius.conf", 0o644, "root", "root", False),
    "dnsmasq/scutarius-filter.conf": ("/etc/dnsmasq.d/scutarius-filter.conf", 0o644, "root", "root", False),
    "suricata/scutarius-custom.rules": ("/etc/suricata/rules/scutarius-custom.rules", 0o644, "root", "root", False),
    "suricata/disable.conf": ("/etc/suricata/disable.conf", 0o644, "root", "root", False),
    "suricata/suricata.yaml": ("/etc/suricata/suricata.yaml", 0o644, "root", "root", False),
    "snmp/snmpd.conf": ("/etc/snmp/snmpd.conf", 0o640, "root", "Debian-snmp", True),
    "rsyslog/60-scutarius-remote.conf": ("/etc/rsyslog.d/60-scutarius-remote.conf", 0o644, "root", "root", False),
    "cron/scutarius-scripts": ("/etc/cron.d/scutarius-scripts", 0o644, "root", "root", False),
    "frr/frr.conf": ("/etc/frr/frr.conf", 0o640, "root", "frr", False),
    "frr/daemons": ("/etc/frr/daemons", 0o644, "root", "root", False),
    "systemd/suricata-override.conf": (
        "/etc/systemd/system/suricata.service.d/override.conf",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/dnsmasq-startlimit.conf": (
        "/etc/systemd/system/dnsmasq.service.d/10-scutarius-startlimit.conf",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius.service": ("/etc/systemd/system/scutarius.service", 0o644, "root", "root", False),
    "systemd/scutarius-l2.service": ("/etc/systemd/system/scutarius-l2.service", 0o644, "root", "root", False),
    "systemd/scutarius-qos.service": ("/etc/systemd/system/scutarius-qos.service", 0o644, "root", "root", False),
    "systemd/scutarius-netwatch.service": (
        "/etc/systemd/system/scutarius-netwatch.service",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius-netwatch.timer": (
        "/etc/systemd/system/scutarius-netwatch.timer",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius-multiwan.service": (
        "/etc/systemd/system/scutarius-multiwan.service",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius-multiwan.timer": (
        "/etc/systemd/system/scutarius-multiwan.timer",
        0o644,
        "root",
        "root",
        False,
    ),
    "multiwan/scutarius-multiwan-apply": (
        "/usr/local/sbin/scutarius-multiwan-apply",
        0o755,
        "root",
        "root",
        False,
    ),
    "fail2ban/jail.local": ("/etc/fail2ban/jail.local", 0o644, "root", "root", False),
    "chrony/scutarius.conf": ("/etc/chrony/conf.d/scutarius.conf", 0o644, "root", "root", False),
    "chrony/scutarius.sources": ("/etc/chrony/sources.d/scutarius.sources", 0o644, "root", "root", False),
    "radvd.conf": ("/etc/radvd.conf", 0o644, "root", "root", False),
    "kea/kea-dhcp6.conf": ("/etc/kea/kea-dhcp6.conf", 0o644, "root", "root", False),
    "netplan/60-scutarius.yaml": ("/etc/netplan/60-scutarius.yaml", 0o600, "root", "root", False),
    "wireguard/wg0.conf": ("/etc/wireguard/wg0.conf", 0o600, "root", "root", True),
    "wireguard/server.key": ("/etc/wireguard/server.key", 0o600, "root", "root", True),
    "wireguard/server.pub": ("/etc/scutarius/wg-server.pub", 0o644, "scutarius", "scutarius", False),
    "strongswan/10-psk.conf": ("/etc/swanctl/conf.d/10-psk.conf", 0o600, "root", "root", True),
    "strongswan/20-connections.conf": (
        "/etc/swanctl/conf.d/20-connections.conf",
        0o644,
        "root",
        "root",
        False,
    ),
    "ocserv/ocserv.conf": ("/etc/ocserv/ocserv.conf", 0o640, "root", "ocserv", True),
    "ocserv/ocpasswd": ("/etc/ocserv/ocpasswd", 0o640, "root", "ocserv", True),
    "ocserv/auth.json": ("/etc/ocserv/auth.json", 0o600, "root", "root", True),
    "ocserv/pam.conf": ("/etc/pam.d/ocserv", 0o644, "root", "root", False),
    "ocserv/ssl/server.crt": ("/etc/ocserv/ssl/server.crt", 0o640, "root", "ocserv", False),
    "ocserv/ssl/server.key": ("/etc/ocserv/ssl/server.key", 0o640, "root", "ocserv", True),
    "strongswan/30-scutarius-s2s.conf": (
        "/etc/swanctl/conf.d/30-scutarius-s2s.conf",
        0o644,
        "root",
        "root",
        False,
    ),
    "strongswan/50-scutarius-s2s-secrets.conf": (
        "/etc/swanctl/conf.d/50-scutarius-s2s-secrets.conf",
        0o600,
        "root",
        "root",
        True,
    ),
    "systemd/scutarius-acme-renew.service": (
        "/etc/systemd/system/scutarius-acme-renew.service",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius-acme-renew.timer": (
        "/etc/systemd/system/scutarius-acme-renew.timer",
        0o644,
        "root",
        "root",
        False,
    ),
    "systemd/scutarius-pbr.service": (
        "/etc/systemd/system/scutarius-pbr.service",
        0o644,
        "root",
        "root",
        False,
    ),
    "pbr/scutarius-pbr-apply": (
        "/usr/local/sbin/scutarius-pbr-apply",
        0o755,
        "root",
        "root",
        False,
    ),
}

# Backed up for completeness but never restored directly (regenerated by the
# apply chain / deliberately deferred because applying netplan via a restore
# could cut off management access; use the Interfaces apply flow instead).
RESTORE_SKIP_PREFIXES = ("netplan/", "scripts/")
RESTORE_SKIP_PATHS = {
    "state/schema.json",
}

TLS_FILES: dict[str, tuple[str, int, str, str, bool]] = {
    "tls/cert.pem": ("/etc/scutarius/tls/cert.pem", 0o644, "scutarius", "scutarius", False),
    "tls/key.pem": ("/etc/scutarius/tls/key.pem", 0o600, "scutarius", "scutarius", True),
}


class BackupError(ValueError):
    pass


def is_backup_id(value: object) -> bool:
    return bool(BACKUP_ID_RE.fullmatch(str(value or "")))


def classify_sensitive(archive_path: str) -> bool:
    path = str(archive_path or "")
    if path.startswith("state/"):
        name = path.split("/", 1)[1]
        return name == "secret.key" or name in SENSITIVE_STATE_FILES
    if path.startswith("certificates/"):
        return path.endswith("/key.pem") or path.endswith("/meta.json")
    if path.startswith("pki/"):
        return path.endswith("ca.key") or path.endswith("/key.pem")
    if path.startswith("acme/"):
        return path.endswith("privkey.pem")
    if path.startswith("wireguard/"):
        return path.endswith(".conf") or path.endswith(".key")
    if path in TLS_FILES:
        return TLS_FILES[path][4]
    if path in SYSTEM_FILES:
        return SYSTEM_FILES[path][4]
    if path.startswith("scripts/"):
        return False
    return True


def category(archive_path: str) -> str:
    path = str(archive_path or "")
    if path.startswith("state/"):
        return "state"
    if path.startswith("state/"):
        return "state"
    if path.startswith("pki/"):
        return "pki"
    if path.startswith("acme/"):
        return "acme"
    if path.startswith("tls/"):
        return "tls"
    if path.startswith("certificates/"):
        return "certificates"
    if path.startswith("scripts/"):
        return "scripts"
    first = path.split("/", 1)[0]
    if first in {
        "nftables.conf",
        "dnsmasq",
        "suricata",
        "snmp",
        "rsyslog",
        "cron",
        "frr",
        "systemd",
        "fail2ban",
        "chrony",
        "netplan",
        "wireguard",
        "strongswan",
        "multiwan",
        "ocserv",
        "systemd",
        "radvd.conf",
        "kea",
        "pbr",
    }:
        return "system"
    return "other"


def _allowed_non_dynamic(path: str) -> bool:
    if path == MANIFEST_NAME:
        return True
    if path.startswith("state/"):
        name = path[len("state/"):]
        return name in STATE_FILES or name == "secret.key"
    if path.startswith("scripts/"):
        rest = path[len("scripts/"):]
        return bool(re.fullmatch(r"scutarius-script-[a-z0-9][a-z0-9_-]{3,31}", rest))
    if path in SYSTEM_FILES or path in TLS_FILES:
        return True
    return False


def is_allowed_archive_path(path: str) -> bool:
    text = str(path or "")
    if not text or text.startswith("/") or "\\" in text:
        return False
    parts = text.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if _allowed_non_dynamic(text):
        return True
    if text.startswith("certificates/"):
        rest = text[len("certificates/"):]
        bits = rest.split("/")
        if len(bits) == 2 and CERT_ID_RE.fullmatch(bits[0]) and bits[1] in CERT_FILES:
            return True
    if text.startswith("wireguard/"):
        return bool(re.fullmatch(r"wireguard/wg[0-9]{1,3}\.(conf|key|pub)", text))
    if text.startswith("pki/ca/"):
        return text[len("pki/ca/"):] in ("ca.crt", "ca.key", "ca.crl", "index.txt", "serial", "ca.cnf")
    if text.startswith("pki/issued/"):
        bits = text[len("pki/issued/"):].split("/")
        return (
            len(bits) == 2
            and bool(re.fullmatch(r"[a-f0-9]{12}", bits[0]))
            and bits[1] in ("cert.pem", "key.pem", "req.csr")
        )
    if text.startswith("acme/live/"):
        bits = text[len("acme/live/"):].split("/")
        return (
            len(bits) == 2
            and bool(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", bits[0]))
            and bits[1] in ("fullchain.pem", "privkey.pem", "cert.pem", "chain.pem")
        )
    return False


def is_restore_path(path: str) -> bool:
    text = str(path or "")
    if text == MANIFEST_NAME or text in RESTORE_SKIP_PATHS:
        return False
    if any(text.startswith(prefix) for prefix in RESTORE_SKIP_PREFIXES):
        return False
    return is_allowed_archive_path(text)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def build_manifest_entries(files: dict[str, bytes]) -> list[dict]:
    entries: list[dict] = []
    for path in sorted(files):
        data = bytes(files[path])
        entries.append(
            {
                "path": path,
                "size": len(data),
                "sha256": sha256_hex(data),
                "category": category(path),
                "sensitive": classify_sensitive(path),
            }
        )
    return entries


def select_prune(items: list[dict], keep: int) -> list[str]:
    """Given backup list entries sorted newest first, return ids to delete."""
    if keep < 0:
        keep = 0
    ids = [str(item.get("id") or "") for item in items if isinstance(item, dict)]
    return [ident for ident in ids[keep:] if is_backup_id(ident)]


def validate_tar_bytes(data: bytes, max_schema_version: int) -> dict:
    raw = bytes(data or b"")
    if not raw:
        raise BackupError("Archiv ist leer")
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise BackupError(
            f"Archiv zu gross (max. {MAX_ARCHIVE_BYTES // 1000000} MB)"
        )
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise BackupError(f"Archiv ist kein gueltiges tar.gz: {exc}") from exc
    if len(members) > MAX_FILES:
        raise BackupError(f"Zu viele Dateien im Archiv (max. {MAX_FILES})")
    total = 0
    for member in members:
        name = member.name
        if name.startswith("./"):
            name = name[2:]
        if name.endswith("/") and member.isdir():
            continue
        if not member.isfile():
            raise BackupError(f"Archiv enthaelt kein regulaere Datei: {member.name!r}")
        if not is_allowed_archive_path(name):
            raise BackupError(f"Archivpfad ist nicht erlaubt: {name!r}")
        if name in files:
            raise BackupError(f"Doppelter Archivpfad: {name}")
        if member.size > MAX_FILE_BYTES:
            raise BackupError(f"Datei {name} zu gross (max. {MAX_FILE_BYTES // 1000000} MB)")
        total += int(member.size)
        if total > MAX_TOTAL_BYTES:
            raise BackupError("Archiv enthaelt zu viele Daten (max. 25 MB entpackt)")
        handle = None
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar2:
                handle = tar2.extractfile(member)
                payload = handle.read() if handle is not None else b""
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise BackupError(f"Archivdatei {name} nicht lesbar: {exc}") from exc
        if len(payload) != int(member.size):
            raise BackupError(f"Datei {name} ist unvollstaendig")
        files[name] = payload
    if MANIFEST_NAME not in files:
        raise BackupError("manifest.json fehlt im Archiv")
    try:
        manifest = json.loads(files[MANIFEST_NAME].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BackupError("manifest.json ist kein gueltiges JSON") from exc
    if not isinstance(manifest, dict):
        raise BackupError("manifest.json ist korrupt")
    if manifest.get("format_version") != FORMAT_VERSION:
        raise BackupError("Unbekannte Backup-Formatversion")
    try:
        schema_version = int(manifest.get("schema_version") or 0)
    except (TypeError, ValueError) as exc:
        raise BackupError("manifest.json: schema_version ungueltig") from exc
    if schema_version < 1 or schema_version > int(max_schema_version):
        raise BackupError(
            f"Backup-Schema {schema_version} wird von dieser Version nicht unterstuetzt"
        )
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise BackupError("manifest.json: files fehlt oder ist leer")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise BackupError("manifest.json: Dateieintrag ist korrupt")
        path = str(entry.get("path") or "")
        if path in seen or not is_allowed_archive_path(path) or path == MANIFEST_NAME:
            raise BackupError(f"manifest.json: ungueltiger Pfad {path!r}")
        seen.add(path)
        if path not in files:
            raise BackupError(f"Datei fehlt im Archiv: {path}")
        payload = files[path]
        try:
            expected_size = int(entry.get("size"))
        except (TypeError, ValueError) as exc:
            raise BackupError(f"manifest.json: Groesse fuer {path} ungueltig") from exc
        if expected_size != len(payload):
            raise BackupError(f"Groesse stimmt nicht fuer {path}")
        if str(entry.get("sha256") or "").lower() != sha256_hex(payload):
            raise BackupError(f"Pruefsumme stimmt nicht fuer {path}")
    extra = set(files) - {MANIFEST_NAME} - seen
    if extra:
        raise BackupError(f"Archiv enthaelt nicht im Manifest gefuehrte Dateien: {sorted(extra)[0]}")
    for path, payload in files.items():
        if path.startswith("state/") and path.endswith(".json"):
            try:
                json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise BackupError(f"State-Datei {path} ist kein gueltiges JSON") from exc
    return {
        "manifest": manifest,
        "files": files,
        "summary": summarize_manifest(manifest, files),
    }


def summarize_manifest(manifest: dict, files: dict[str, bytes]) -> dict:
    entries = manifest.get("files") or []
    counts: dict[str, int] = {}
    sensitive = 0
    restore = 0
    skipped = 0
    total_size = 0
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "")
        cat = str(entry.get("category") or category(path))
        counts[cat] = counts.get(cat, 0) + 1
        if classify_sensitive(path):
            sensitive += 1
        if is_restore_path(path):
            restore += 1
        else:
            skipped += 1
        try:
            total_size += int(entry.get("size") or 0)
        except (TypeError, ValueError):
            pass
    hostname = str(manifest.get("hostname") or "")
    created_at = manifest.get("created_at") or 0
    try:
        created_at = int(created_at)
    except (TypeError, ValueError):
        created_at = 0
    return {
        "format_version": manifest.get("format_version"),
        "hostname": hostname,
        "created_at": created_at,
        "schema_version": manifest.get("schema_version"),
        "files": len(entries),
        "categories": counts,
        "sensitive_files": sensitive,
        "restore_files": restore,
        "skipped_files": skipped,
        "total_size": total_size,
        "warnings": build_warnings(manifest, counts, sensitive),
    }


def build_warnings(manifest: dict, counts: dict[str, int] | None = None, sensitive: int = 0) -> list[str]:
    warnings: list[str] = []
    if sensitive:
        warnings.append("Enthaelt Geheimnisse (Passwoerter/Schluessel/Secrets) - sicher aufbewahren")
    hostname = str(manifest.get("hostname") or "")
    if hostname and hostname != "fw01":
        warnings.append(f"Erstellt auf Host {hostname!r} (aktuell fw01)")
    if (counts or {}).get("other"):
        warnings.append("Enthaelt unbekannte Dateikategorien")
    return warnings
