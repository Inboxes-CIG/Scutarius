"""Active/passive 2-node cluster state, sync archives and helpers.

State file: /etc/scutarius/cluster.json (node-local configuration).
Runtime data (last sync, hashes, ban snapshot) lives in
/etc/scutarius/cluster-runtime.json and is node-local as well.

The cluster is master-authoritative: only the VRRP master pushes shared
configuration and DHCP leases to the standby. Shared state excludes node-local
files (interfaces.json, config.json, schema.json, cluster*.json); shared
network fields (zones, static DHCP/DNS entries, DNS upstream) and shared
config.json keys are carried as overlays and merged on the standby.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import ipaddress
import json
import re
import socket
import tarfile
import time

import configbackup as cfgmod
import diagnostics

CLUSTER_FILE = "cluster.json"
CLUSTER_RUNTIME_FILE = "cluster-runtime.json"
CLUSTER_DIR = "/etc/scutarius/cluster"
CLUSTER_KEY_FILE = "/etc/scutarius/cluster/id_ed25519"
CLUSTER_PUB_FILE = "/etc/scutarius/cluster/id_ed25519.pub"
CLUSTER_KNOWN_HOSTS = "/etc/scutarius/cluster/known_hosts"
CLUSTER_HISTORY_DIR = "/etc/scutarius/cluster/history"
CONNTRACKD_CONF = "/etc/conntrackd/conntrackd.conf"
CONNTRACKD_SERVICE = "conntrackd"
SYNC_USER = "fwadmin"
SYNC_FORCED_COMMAND = "sudo -n /usr/local/sbin/scutarius-root cluster-receive"

ARCHIVE_FORMAT_VERSION = 1
ARCHIVE_KIND = "scutarius-cluster"
ARCHIVE_PREFIX = "scutarius-cluster-"
MAX_ARCHIVE_BYTES = 12_000_000
MAX_TOTAL_BYTES = 25_000_000
MAX_FILE_BYTES = 10_000_000
MAX_FILES = 500
MANIFEST_NAME = "manifest.json"

ROLES = ("primary", "secondary")
ROLE_LABELS = {
    "primary": "Bevorzugt Master (primär)",
    "secondary": "Standby (sekundär)",
}
NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
IFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
JAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
PUBKEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|"
    r"ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com) [A-Za-z0-9+/=]+"
    r"(?: [^\r\n]{0,200})?$"
)
HOSTKEY_RE = re.compile(
    r"^\S+ (ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|"
    r"ecdsa-sha2-nistp521) [A-Za-z0-9+/=]+(?: [^\r\n]{0,200})?$"
)
PEER_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,252}$")

NODE_LOCAL_STATE_FILES = {
    "config.json",
    "interfaces.json",
    "interfaces.applied.json",
    "schema.json",
    CLUSTER_FILE,
    CLUSTER_RUNTIME_FILE,
}
SHARED_STATE_FILES = tuple(
    name for name in cfgmod.STATE_FILES if name not in NODE_LOCAL_STATE_FILES
)
# config.json keys that are node-local and never overwritten by cluster sync.
NODE_LOCAL_CONFIG_KEYS = {
    "site_name",
    "hostname",
    "fqdn",
    "wan_if",
    "lan_if",
    "lan_ip",
    "management_interface",
    "management_ip",
    "wg_endpoint",
}
# interfaces.json fields shared between both nodes; interfaces/vrrp stay local.
SHARED_INTERFACE_KEYS = ("zones", "dhcp_static", "dns_static", "dns")

LEASE_FILES = {
    "dnsmasq": "/var/lib/misc/dnsmasq.leases",
    "kea": "/var/lib/kea/kea-leases6.csv",
}
LEASE_MAX_BYTES = 5_000_000
BAN_TOMBSTONE_TTL = 86400
MAX_BAN_ENTRIES = 5000

DEFAULT_STATE = {
    "version": 1,
    "enabled": False,
    "node_id": "",
    "role": "primary",
    "peer_host": "",
    "peer_port": 22,
    "sync_interface": "lan0",
    "sync_local_ip": "",
    "sync_peer_ip": "",
    "peer_public_key": "",
    "peer_host_key": "",
    "sync_on_apply": True,
    "sync_interval_seconds": 60,
    "history_keep": 5,
    "lease_sync": True,
    "fail2ban_sync": True,
    "conntrackd": True,
    "conntrackd_port": 3780,
}


class ClusterError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(
    value: object,
    what: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        number = default
    else:
        if isinstance(value, bool):
            raise ClusterError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise ClusterError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if number < minimum or number > maximum:
        raise ClusterError(f"{what} muss zwischen {minimum} und {maximum} liegen")
    return number


def _clean_text(value: object, max_len: int = 4000) -> str:
    text = str(value or "").strip()
    if len(text) > max_len:
        raise ClusterError(f"Wert ist zu lang (max. {max_len} Zeichen)")
    if any(ord(ch) < 32 and ch not in ("\n", "\t") for ch in text):
        raise ClusterError("Wert enthaelt Steuerzeichen")
    return text


def validate_public_key(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 4096 or "\n" in text or "\r" in text or not PUBKEY_RE.fullmatch(text):
        raise ClusterError("Ungueltiger oeffentlicher SSH-Schluessel")
    return text


def validate_host_key(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 4096 or "\n" in text or "\r" in text or not HOSTKEY_RE.fullmatch(text):
        raise ClusterError("Ungueltiger SSH-Host-Key (known_hosts-Zeile erwartet)")
    return text


def _normalize_ip(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ClusterError(f"{what} ist keine gueltige IP-Adresse: {value!r}") from exc


def _normalize_host(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return diagnostics.clean_host(text, what).lower()
    except diagnostics.DiagnosticsError as exc:
        raise ClusterError(str(exc)) from exc


def default_state(hostname: str = "") -> dict:
    state = dict(DEFAULT_STATE)
    state["node_id"] = (hostname or socket.gethostname() or "fw01").strip()[:64]
    return state


def normalize_state(raw: object, hostname: str = "") -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ClusterError("Cluster-Konfiguration ist korrupt")
    node_id = str(raw.get("node_id") or hostname or socket.gethostname() or "fw01").strip()
    if not NODE_ID_RE.fullmatch(node_id):
        raise ClusterError("Node-ID: 1-64 Zeichen (Buchstaben, Ziffern, . _ -)")
    role = str(raw.get("role") or "primary").strip().lower()
    if role not in ROLES:
        raise ClusterError("Cluster-Rolle muss primary oder secondary sein")
    peer_host = _normalize_host(raw.get("peer_host"), "Peer-Host")
    peer_port = _int(raw.get("peer_port"), "Peer-SSH-Port", 22, 1, 65535)
    sync_interface = str(raw.get("sync_interface") or "lan0").strip().lower()
    if not IFACE_RE.fullmatch(sync_interface):
        raise ClusterError("Ungueltiges Sync-Interface")
    sync_local_ip = _normalize_ip(raw.get("sync_local_ip"), "Lokale Sync-IP")
    sync_peer_ip = _normalize_ip(raw.get("sync_peer_ip"), "Peer-Sync-IP")
    if sync_local_ip and sync_peer_ip:
        if ipaddress.ip_address(sync_local_ip).version != ipaddress.ip_address(sync_peer_ip).version:
            raise ClusterError("Lokale Sync-IP und Peer-Sync-IP muessen dieselbe IP-Familie haben")
    return {
        "version": 1,
        "enabled": _bool(raw.get("enabled"), False),
        "node_id": node_id,
        "role": role,
        "peer_host": peer_host,
        "peer_port": peer_port,
        "sync_interface": sync_interface,
        "sync_local_ip": sync_local_ip,
        "sync_peer_ip": sync_peer_ip,
        "peer_public_key": validate_public_key(raw.get("peer_public_key")),
        "peer_host_key": validate_host_key(raw.get("peer_host_key")),
        "sync_on_apply": _bool(raw.get("sync_on_apply"), True),
        "sync_interval_seconds": _int(
            raw.get("sync_interval_seconds"), "Sync-Intervall", 60, 5, 3600
        ),
        "history_keep": _int(raw.get("history_keep"), "Sync-Historie", 5, 1, 20),
        "lease_sync": _bool(raw.get("lease_sync"), True),
        "fail2ban_sync": _bool(raw.get("fail2ban_sync"), True),
        "conntrackd": _bool(raw.get("conntrackd"), True),
        "conntrackd_port": _int(
            raw.get("conntrackd_port"), "conntrackd-Port", 3780, 1, 65535
        ),
    }


def effective_peer_ip(state: dict) -> str:
    """Return the IP used for sync/SSH and conntrackd."""
    for key in ("sync_peer_ip", "peer_host"):
        value = str(state.get(key) or "").strip()
        if not value:
            continue
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            continue
    return ""


def local_sync_ip(state: dict) -> str:
    value = str(state.get("sync_local_ip") or "").strip()
    if value:
        return value
    return ""


def preflight_errors(
    state: dict,
    interfaces_state: dict | None = None,
    config: dict | None = None,
    schema_version: int = 0,
) -> list[str]:
    errors: list[str] = []
    if not state.get("enabled"):
        return errors
    if not state.get("peer_host") and not state.get("sync_peer_ip"):
        errors.append("Peer-Host oder Peer-Sync-IP fehlt")
    if not effective_peer_ip(state):
        errors.append("Peer-Adresse muss eine IP sein (oder Peer-Sync-IP setzen)")
    if not state.get("peer_public_key"):
        errors.append("Oeffentlicher Cluster-Schluessel des Peers fehlt")
    if not state.get("peer_host_key"):
        errors.append("SSH-Host-Key des Peers fehlt (Host-Pinning)")
    if state.get("sync_local_ip") and state.get("sync_peer_ip"):
        if state["sync_local_ip"] == state["sync_peer_ip"]:
            errors.append("Lokale Sync-IP und Peer-Sync-IP sind identisch")
    if not state.get("sync_interface"):
        errors.append("Sync-Interface fehlt")
    if interfaces_state:
        vrrp = interfaces_state.get("vrrp") or []
        names = {
            str(item.get("name") or "")
            for item in interfaces_state.get("interfaces") or []
            if isinstance(item, dict)
        }
        for entry in vrrp:
            if not isinstance(entry, dict):
                continue
            for iface in entry.get("track_interfaces") or []:
                if iface not in names:
                    errors.append(
                        f"VRRP {entry.get('name')}: Track-Interface {iface} ist nicht konfiguriert"
                    )
    if config is not None and not str(config.get("management_ip") or "").strip():
        errors.append("Management-IP fehlt")
    return errors


# --------------------------------------------------------------------------
# Shared state overlays and sync archive
# --------------------------------------------------------------------------
def extract_shared_config(config: dict) -> dict:
    return {
        key: value
        for key, value in (config or {}).items()
        if key not in NODE_LOCAL_CONFIG_KEYS
    }


def merge_shared_config(local: dict, shared: dict) -> dict:
    merged = dict(local or {})
    for key, value in (shared or {}).items():
        if key in NODE_LOCAL_CONFIG_KEYS:
            continue
        merged[key] = value
    return merged


def extract_shared_interfaces(state: dict) -> dict:
    result = {
        key: copy.deepcopy(state.get(key))
        for key in SHARED_INTERFACE_KEYS
        if key in (state or {})
    }
    settings: dict[str, dict] = {}
    for item in (state or {}).get("interfaces") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        settings[str(item["name"])] = {
            key: copy.deepcopy(item.get(key))
            for key in ("zone", "dhcp_server", "dns", "ipv6_server")
            if key in item
        }
    result["interface_settings"] = settings
    return result


def merge_shared_interfaces(local: dict, shared: dict) -> dict:
    merged = copy.deepcopy(local or {})
    for key in SHARED_INTERFACE_KEYS:
        if key in (shared or {}):
            merged[key] = copy.deepcopy(shared[key])
    settings = (shared or {}).get("interface_settings")
    if isinstance(settings, dict) and settings:
        interfaces = merged.get("interfaces") or []
        by_name = {
            str(item.get("name")): item
            for item in interfaces
            if isinstance(item, dict) and item.get("name")
        }
        missing = sorted(set(settings) - set(by_name))
        if missing:
            raise ClusterError(
                "Interfaces fehlen lokal (Cluster verlangt gleiche Interface-Namen): "
                + ", ".join(missing[:8])
            )
        for name, values in settings.items():
            if not isinstance(values, dict):
                continue
            target = by_name[name]
            for key in ("zone", "dhcp_server", "dns", "ipv6_server"):
                if key in values:
                    target[key] = copy.deepcopy(values[key])
    return merged


def _allowed_archive_path(path: str) -> bool:
    text = str(path or "")
    if not text or text.startswith("/") or "\\" in text:
        return False
    if text == MANIFEST_NAME:
        return True
    if text in ("shared/config.json", "shared/interfaces.json"):
        return True
    if text.startswith("state/"):
        name = text[len("state/"):]
        return name in SHARED_STATE_FILES or name == "secret.key"
    if text in cfgmod.TLS_FILES:
        return True
    if text.startswith("certificates/"):
        bits = text[len("certificates/"):].split("/")
        return (
            len(bits) == 2
            and bool(cfgmod.CERT_ID_RE.fullmatch(bits[0]))
            and bits[1] in cfgmod.CERT_FILES
        )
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


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def compute_config_hash(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        if path == MANIFEST_NAME:
            continue
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256_hex(files[path]).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def build_archive(
    files: dict[str, bytes],
    *,
    node_id: str,
    hostname: str,
    schema_version: int,
    product_version: str,
    created_at: int | None = None,
) -> bytes:
    if MANIFEST_NAME in files:
        raise ClusterError("manifest.json darf nicht als Nutzdatei uebergeben werden")
    if len(files) > MAX_FILES:
        raise ClusterError("Zu viele Dateien fuer das Cluster-Archiv")
    total = 0
    entries = []
    for path in sorted(files):
        if not _allowed_archive_path(path) or path == MANIFEST_NAME:
            raise ClusterError(f"Archivpfad ist nicht erlaubt: {path!r}")
        data = bytes(files[path])
        if len(data) > MAX_FILE_BYTES:
            raise ClusterError(f"Datei {path} ist zu gross")
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise ClusterError("Cluster-Archiv ist zu gross")
        entries.append(
            {
                "path": path,
                "size": len(data),
                "sha256": sha256_hex(data),
            }
        )
    if not entries:
        raise ClusterError("Keine gemeinsamen Dateien fuer den Cluster-Sync")
    manifest = {
        "format_version": ARCHIVE_FORMAT_VERSION,
        "kind": ARCHIVE_KIND,
        "created_at": int(created_at if created_at is not None else time.time()),
        "node_id": node_id,
        "hostname": hostname,
        "schema_version": int(schema_version),
        "product_version": product_version,
        "config_hash": compute_config_hash(files),
        "files": entries,
    }
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", compresslevel=6) as tar:
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size = len(manifest_bytes)
        info.mtime = int(manifest["created_at"])
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(manifest_bytes))
        for path in sorted(files):
            data = bytes(files[path])
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mtime = int(manifest["created_at"])
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    payload = buffer.getvalue()
    if len(payload) > MAX_ARCHIVE_BYTES:
        raise ClusterError("Cluster-Archiv ueberschreitet die Groessenbegrenzung")
    return payload


def validate_archive(data: bytes, max_schema_version: int) -> dict:
    raw = bytes(data or b"")
    if not raw:
        raise ClusterError("Cluster-Archiv ist leer")
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise ClusterError("Cluster-Archiv ist zu gross")
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            members = tar.getmembers()
            if len(members) > MAX_FILES:
                raise ClusterError("Zu viele Dateien im Cluster-Archiv")
            total = 0
            for member in members:
                name = member.name[2:] if member.name.startswith("./") else member.name
                if name.endswith("/") and member.isdir():
                    continue
                if not member.isfile():
                    raise ClusterError(f"Kein regulaere Datei im Archiv: {member.name!r}")
                if not _allowed_archive_path(name):
                    raise ClusterError(f"Archivpfad ist nicht erlaubt: {name!r}")
                if name in files:
                    raise ClusterError(f"Doppelter Archivpfad: {name}")
                if member.size > MAX_FILE_BYTES:
                    raise ClusterError(f"Datei {name} ist zu gross")
                total += int(member.size)
                if total > MAX_TOTAL_BYTES:
                    raise ClusterError("Cluster-Archiv enthaelt zu viele Daten")
                handle = tar.extractfile(member)
                payload = handle.read() if handle is not None else b""
                if len(payload) != int(member.size):
                    raise ClusterError(f"Datei {name} ist unvollstaendig")
                files[name] = payload
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ClusterError(f"Cluster-Archiv ist kein gueltiges tar.gz: {exc}") from exc
    if MANIFEST_NAME not in files:
        raise ClusterError("manifest.json fehlt im Cluster-Archiv")
    try:
        manifest = json.loads(files[MANIFEST_NAME].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ClusterError("manifest.json ist kein gueltiges JSON") from exc
    if not isinstance(manifest, dict):
        raise ClusterError("manifest.json ist korrupt")
    if manifest.get("format_version") != ARCHIVE_FORMAT_VERSION:
        raise ClusterError("Unbekannte Cluster-Archivversion")
    if manifest.get("kind") != ARCHIVE_KIND:
        raise ClusterError("Archiv ist kein Cluster-Sync-Archiv")
    try:
        schema_version = int(manifest.get("schema_version") or 0)
    except (TypeError, ValueError) as exc:
        raise ClusterError("manifest.json: schema_version ungueltig") from exc
    if schema_version < 1 or schema_version > int(max_schema_version):
        raise ClusterError(
            f"Cluster-Archiv-Schema {schema_version} wird von dieser Version nicht unterstuetzt"
        )
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise ClusterError("manifest.json: files fehlt oder ist leer")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ClusterError("manifest.json: Dateieintrag ist korrupt")
        path = str(entry.get("path") or "")
        if path in seen or not _allowed_archive_path(path) or path == MANIFEST_NAME:
            raise ClusterError(f"manifest.json: ungueltiger Pfad {path!r}")
        seen.add(path)
        if path not in files:
            raise ClusterError(f"Datei fehlt im Cluster-Archiv: {path}")
        payload = files[path]
        try:
            expected_size = int(entry.get("size"))
        except (TypeError, ValueError) as exc:
            raise ClusterError(f"manifest.json: Groesse fuer {path} ungueltig") from exc
        if expected_size != len(payload):
            raise ClusterError(f"Groesse stimmt nicht fuer {path}")
        if str(entry.get("sha256") or "").lower() != sha256_hex(payload):
            raise ClusterError(f"Pruefsumme stimmt nicht fuer {path}")
    extra = set(files) - {MANIFEST_NAME} - seen
    if extra:
        raise ClusterError(f"Archiv enthaelt nicht im Manifest gefuehrte Dateien: {sorted(extra)[0]}")
    for path, payload in files.items():
        if path.startswith("state/") and path.endswith(".json"):
            try:
                json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ClusterError(f"State-Datei {path} ist kein gueltiges JSON") from exc
    for path in ("shared/config.json", "shared/interfaces.json"):
        if path in files:
            try:
                parsed = json.loads(files[path].decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ClusterError(f"{path} ist kein gueltiges JSON") from exc
            if not isinstance(parsed, dict):
                raise ClusterError(f"{path} ist kein JSON-Objekt")
    expected_hash = str(manifest.get("config_hash") or "")
    actual_hash = compute_config_hash(files)
    if expected_hash and expected_hash != actual_hash:
        raise ClusterError("config_hash im Manifest stimmt nicht")
    manifest["config_hash"] = actual_hash
    return {"manifest": manifest, "files": files, "config_hash": actual_hash}


# --------------------------------------------------------------------------
# Lease sync payload
# --------------------------------------------------------------------------
def encode_lease_files(files: dict[str, bytes]) -> dict:
    result: dict[str, str] = {}
    for key, path in LEASE_FILES.items():
        if key not in files:
            continue
        data = bytes(files[key])
        if len(data) > LEASE_MAX_BYTES:
            raise ClusterError(f"Lease-Datei {path} ist zu gross")
        if b"\x00" in data:
            raise ClusterError(f"Lease-Datei {path} enthaelt Binaerdaten")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ClusterError(f"Lease-Datei {path} ist nicht UTF-8") from exc
        result[key] = base64.b64encode(data).decode("ascii")
    return result


def decode_lease_files(payload: object) -> dict[str, bytes]:
    if not isinstance(payload, dict):
        raise ClusterError("Lease-Sync-Payload ist korrupt")
    result: dict[str, bytes] = {}
    for key, value in payload.items():
        if key not in LEASE_FILES:
            raise ClusterError(f"Unbekannte Lease-Quelle: {key!r}")
        if not isinstance(value, str):
            raise ClusterError("Lease-Daten muessen Base64-Strings sein")
        try:
            data = base64.b64decode(value.encode("ascii"), validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ClusterError(f"Lease-Daten fuer {key} sind kein gueltiges Base64") from exc
        if len(data) > LEASE_MAX_BYTES:
            raise ClusterError(f"Lease-Datei {key} ist zu gross")
        if b"\x00" in data:
            raise ClusterError(f"Lease-Datei {key} enthaelt Binaerdaten")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ClusterError(f"Lease-Datei {key} ist nicht UTF-8") from exc
        result[key] = data
    return result


# --------------------------------------------------------------------------
# Fail2ban ban sync helpers
# --------------------------------------------------------------------------
def _ban_map(raw: object) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    if not isinstance(raw, dict):
        return result
    count = 0
    for jail, entries in raw.items():
        jail_name = str(jail or "").strip()
        if not JAIL_RE.fullmatch(jail_name) or not isinstance(entries, dict):
            continue
        for ip, ts in entries.items():
            if count >= MAX_BAN_ENTRIES:
                break
            try:
                ip_text = str(ipaddress.ip_address(str(ip)))
            except ValueError:
                continue
            try:
                ts_value = int(ts)
            except (TypeError, ValueError):
                continue
            if ts_value <= 0:
                continue
            result.setdefault(jail_name, {})[ip_text] = ts_value
            count += 1
    return result


def normalize_ban_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raw = {}
    return {
        "bans": _ban_map(raw.get("bans")),
        "tombstones": _ban_map(raw.get("tombstones")),
    }


def merge_ban_state(
    local_bans: dict[str, dict[str, int]],
    local_tombstones: dict[str, dict[str, int]],
    remote_bans: dict[str, dict[str, int]],
    remote_tombstones: dict[str, dict[str, int]],
    now: int | None = None,
) -> dict:
    now = int(now if now is not None else time.time())
    bans: dict[str, dict[str, int]] = {}
    tombstones: dict[str, dict[str, int]] = {}
    jails = set(local_bans) | set(local_tombstones) | set(remote_bans) | set(remote_tombstones)
    for jail in sorted(jails):
        if not JAIL_RE.fullmatch(jail):
            continue
        ips = (
            set((local_bans.get(jail) or {}))
            | set((local_tombstones.get(jail) or {}))
            | set((remote_bans.get(jail) or {}))
            | set((remote_tombstones.get(jail) or {}))
        )
        for ip in sorted(ips):
            ban_ts = max(
                int((local_bans.get(jail) or {}).get(ip, 0) or 0),
                int((remote_bans.get(jail) or {}).get(ip, 0) or 0),
            )
            tomb_ts = max(
                int((local_tombstones.get(jail) or {}).get(ip, 0) or 0),
                int((remote_tombstones.get(jail) or {}).get(ip, 0) or 0),
            )
            # Unban wins on ties; old tombstones expire.
            if tomb_ts and tomb_ts >= ban_ts:
                if now - tomb_ts <= BAN_TOMBSTONE_TTL:
                    tombstones.setdefault(jail, {})[ip] = tomb_ts
                continue
            if ban_ts > 0:
                bans.setdefault(jail, {})[ip] = ban_ts
            elif tomb_ts and now - tomb_ts <= BAN_TOMBSTONE_TTL:
                tombstones.setdefault(jail, {})[ip] = tomb_ts
    return {"bans": bans, "tombstones": tombstones}


def parse_bans_payload(payload: object) -> dict:
    if not isinstance(payload, dict):
        raise ClusterError("Fail2ban-Sync-Payload ist korrupt")
    state = normalize_ban_state(payload)
    return state


# --------------------------------------------------------------------------
# Renderers
# --------------------------------------------------------------------------
def render_known_hosts(state: dict) -> str:
    key = str(state.get("peer_host_key") or "").strip()
    if not key:
        return ""
    # SSH connects to effective_peer_ip() (sync_peer_ip when set), so the
    # known_hosts host field must match that address even if the key was
    # scanned via peer_host on the management network.
    peer = effective_peer_ip(state)
    parts = key.split(None, 2)
    if peer and len(parts) >= 2:
        key = f"{peer} {parts[1]}" + (f" {parts[2]}" if len(parts) > 2 else "")
    return f"# GENERATED by scutarius cluster\n{key}\n"


def render_authorized_key(state: dict, local_public_key: str) -> str:
    """Managed authorized_keys entry for the peer cluster key."""
    peer_key = str(state.get("peer_public_key") or "").strip()
    if not peer_key:
        return ""
    peer_ip = effective_peer_ip(state)
    options = [f'command="{SYNC_FORCED_COMMAND}"', "restrict"]
    if peer_ip:
        options.insert(0, f'from="{peer_ip}"')
    return f'# scutarius-cluster begin\n{",".join(options)} {peer_key}\n# scutarius-cluster end\n'


def render_conntrackd_conf(state: dict) -> str:
    peer_ip = effective_peer_ip(state)
    local_ip = local_sync_ip(state)
    iface = str(state.get("sync_interface") or "lan0")
    port = int(state.get("conntrackd_port") or 3780)
    if ":" in local_ip or ":" in peer_ip:
        addr_lines = [
            f"        IPv6_address {local_ip}",
            f"        IPv6_Destination_Address {peer_ip}",
        ]
    else:
        addr_lines = [
            f"        IPv4_address {local_ip}",
            f"        IPv4_Destination_Address {peer_ip}",
        ]
    lines = [
        "# ============================================================================",
        "# Scutarius cluster conntrackd - GENERATED by scutarius (cluster.py)",
        "# Manual edits are overwritten by Cluster apply.",
        "# ============================================================================",
        "General {",
        "    HashSize 32768",
        "    HashLimit 65535",
        "    Syslog on",
        "    LockFile /var/lock/conntrack.lock",
        "    UNIX {",
        "        Path /var/run/conntrackd.ctl",
        "    }",
        "    SocketBufferSize 262142",
        "    SocketBufferSizeMaxGrown 655355",
        "    Systemd on",
        "}",
        "Sync {",
        "    Mode FTFW {",
        "        ResendQueueSize 131072",
        "        CommitTimeout 180",
        "        PurgeTimeout 60",
        "    }",
        "    UDP {",
        *addr_lines,
        f"        Port {port}",
        f"        Interface {iface}",
        "        SndSocketBuffer 1249280",
        "        RcvSocketBuffer 1249280",
        "        Checksum yes",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def render_sync_units(interval_seconds: int = 60) -> dict[str, str]:
    interval = max(5, min(int(interval_seconds), 3600))
    root = "/usr/local/sbin/scutarius-root"
    units: dict[str, str] = {}

    def service(desc: str, action: str) -> str:
        return (
            "[Unit]\n"
            f"Description={desc}\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n"
            "\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"ExecStart={root} {action}\n"
            "TimeoutStartSec=300\n"
        )

    def timer(desc: str, unit: str, secs: int) -> str:
        return (
            "[Unit]\n"
            f"Description={desc}\n"
            "\n"
            "[Timer]\n"
            f"OnBootSec={secs}s\n"
            f"OnUnitActiveSec={secs}s\n"
            "AccuracySec=2s\n"
            f"Unit={unit}\n"
            "\n"
            "[Install]\n"
            "WantedBy=timers.target\n"
        )

    def path_unit(desc: str, unit: str, paths: list[str]) -> str:
        lines = [
            "[Unit]",
            f"Description={desc}",
            "",
            "[Path]",
        ]
        for item in paths:
            lines.append(f"PathChanged={item}")
        lines += ["Unit=" + unit, "", "[Install]", "WantedBy=paths.target"]
        return "\n".join(lines) + "\n"

    units["scutarius-cluster-config-sync.service"] = service(
        "scutarius cluster config sync", "cluster-sync"
    )
    units["scutarius-cluster-config-sync.timer"] = timer(
        "scutarius cluster config sync timer",
        "scutarius-cluster-config-sync.service",
        interval,
    )
    units["scutarius-cluster-lease-sync.service"] = service(
        "scutarius cluster DHCP lease sync", "cluster-lease-sync"
    )
    units["scutarius-cluster-lease-sync.timer"] = timer(
        "scutarius cluster DHCP lease sync timer",
        "scutarius-cluster-lease-sync.service",
        15,
    )
    units["scutarius-cluster-lease-sync.path"] = path_unit(
        "scutarius cluster DHCP lease file watcher",
        "scutarius-cluster-lease-sync.service",
        list(LEASE_FILES.values()),
    )
    units["scutarius-cluster-fail2ban-sync.service"] = service(
        "scutarius cluster fail2ban ban sync", "cluster-fail2ban-sync"
    )
    units["scutarius-cluster-fail2ban-sync.timer"] = timer(
        "scutarius cluster fail2ban ban sync timer",
        "scutarius-cluster-fail2ban-sync.service",
        15,
    )
    units["scutarius-cluster-fail2ban-sync.path"] = path_unit(
        "scutarius cluster fail2ban log watcher",
        "scutarius-cluster-fail2ban-sync.service",
        ["/var/log/fail2ban.log"],
    )
    return units
