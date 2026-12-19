"""strongSwan site-to-site connections for fw01 (Phase 13).

State lives in /etc/scutarius/ipsec.json version 2 ({psk, connections}); the
legacy {"psk": ...} form upgrades transparently. The root helper renders
/etc/swanctl/conf.d/30-scutarius-s2s.conf (+ secrets) and copies PKI certs/keys
into /etc/swanctl/x509|private, then validates with `swanctl --load-all`.
"""

from __future__ import annotations

import ipaddress
import re
import uuid

import diagnostics

STATE_FILE = "ipsec.json"
CONNECTIONS_CONF = "/etc/swanctl/conf.d/30-scutarius-s2s.conf"
SECRETS_CONF = "/etc/swanctl/conf.d/50-scutarius-s2s-secrets.conf"
CERT_DIR = "/etc/swanctl/x509"
KEY_DIR = "/etc/swanctl/private"

MAX_CONNECTIONS = 50
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
PEER_ID_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")
PROFILE_ID_RE = re.compile(r"^[a-f0-9]{12}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.,:+-]{1,200}$")
DPD_DELAY_RE = re.compile(r"^\d+[smh]?$")
AUTH_TYPES = ("psk", "pubkey")
DPD_ACTIONS = ("clear", "restart", "trap")


class S2sError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise S2sError(f"{what} fehlt")
    if len(text) > max_len:
        raise S2sError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise S2sError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise S2sError(f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)")
    return ident


def _network_list(value: object, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [part for part in re.split(r"[\s,;]+", value) if part]
    elif isinstance(value, list):
        items = value
    else:
        raise S2sError(f"{what} muss eine Liste sein")
    if len(items) > 8:
        raise S2sError(f"{what}: hoechstens 8 Netze erlaubt")
    result: list[str] = []
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise S2sError(f"{what}: ungueliges Netz {item!r} (CIDR erwartet)") from exc
        value_text = str(network)
        if value_text not in result:
            result.append(value_text)
    return result


def _proposal_list(value: object, default: str) -> str:
    text = re.sub(r"\s+", "", str(value or "")).strip()
    if not text:
        return default
    if len(text) > 200 or not TOKEN_RE.fullmatch(text):
        raise S2sError("Proposals enthalten ungueltige Zeichen")
    return text


def _peer_id(value: object, fallback: str, what: str) -> str:
    text = _text(value, what, 128) or fallback
    if not PEER_ID_RE.fullmatch(text):
        raise S2sError(f"{what} enthaelt ungueltige Zeichen (Buchstaben, Ziffern, . _ @ -)")
    return text


def normalize_connection(raw: object, cert_ids: set[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise S2sError("Verbindung ist korrupt")
    ident = _ident(raw.get("id"))
    name = str(raw.get("name") or "").strip().lower()
    if not NAME_RE.fullmatch(name):
        raise S2sError(f"Ungueltiger Verbindungsname {raw.get('name')!r} (Kleinbuchstaben, Ziffern, _ -, 2-32 Zeichen)")
    remote_raw = str(raw.get("remote_host") or "").strip()
    try:
        remote_host = diagnostics.clean_host(remote_raw, "Remote-Host")
    except diagnostics.DiagnosticsError as exc:
        raise S2sError(str(exc)) from exc
    version_raw = str(raw.get("version") or "2").strip()
    if version_raw not in ("1", "2"):
        raise S2sError("IKE-Version muss 1 oder 2 sein")
    auth = str(raw.get("auth") or "psk").strip().lower()
    if auth not in AUTH_TYPES:
        raise S2sError("Authentifizierung muss psk oder pubkey sein")
    local_cert_id = str(raw.get("local_cert_id") or "").strip().lower()
    remote_cert_id = str(raw.get("remote_cert_id") or "").strip().lower()
    for label, value in (("Lokales Zertifikat", local_cert_id), ("Remote-Zertifikat", remote_cert_id)):
        if value and cert_ids is not None and value not in cert_ids:
            raise S2sError(f"{label} {value} existiert nicht in der PKI")
    if auth == "pubkey" and not local_cert_id:
        raise S2sError("Zertifikats-Authentifizierung braucht ein lokales Zertifikat aus der PKI")
    psk = str(raw.get("psk") or "")
    if any(ch in psk for ch in '"\\\n\r'):
        raise S2sError("PSK enthaelt ungueltige Zeichen")
    if auth == "psk" and len(psk) > 128:
        raise S2sError("PSK ist zu lang (max. 128 Zeichen)")
    dpd_delay = str(raw.get("dpd_delay") or "30s").strip()
    if not DPD_DELAY_RE.fullmatch(dpd_delay):
        raise S2sError("DPD-Verzoegerung muss z. B. 30s sein")
    dpd_action = str(raw.get("dpd_action") or "restart").strip().lower()
    if dpd_action not in DPD_ACTIONS:
        raise S2sError("DPD-Aktion muss clear, restart oder trap sein")
    start_action = str(raw.get("start_action") or "trap").strip().lower()
    if start_action not in ("none", "trap", "start"):
        raise S2sError("Start-Aktion muss none, trap oder start sein")
    profile_id = str(raw.get("profile_id") or "").strip().lower()
    if profile_id and not PROFILE_ID_RE.fullmatch(profile_id):
        raise S2sError("Ungueltige IPsec-Profil-ID")
    return {
        "id": ident,
        "name": name,
        "enabled": _bool(raw.get("enabled"), True),
        "profile_id": profile_id,
        "remote_host": remote_host,
        "local_id": _peer_id(raw.get("local_id"), "fw01", "Lokale ID"),
        "remote_id": _peer_id(raw.get("remote_id"), remote_host, "Remote-ID"),
        "version": int(version_raw),
        "auth": auth,
        "psk": psk,
        "local_cert_id": local_cert_id,
        "remote_cert_id": remote_cert_id,
        "proposals": _proposal_list(raw.get("proposals"), "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048"),
        "esp_proposals": _proposal_list(raw.get("esp_proposals"), "aes256gcm16-ecp384,aes256-sha256-modp2048"),
        "local_ts": _network_list(raw.get("local_ts"), "Lokale Traffic-Selector"),
        "remote_ts": _network_list(raw.get("remote_ts"), "Remote Traffic-Selector"),
        "dpd_delay": dpd_delay,
        "dpd_action": dpd_action,
        "start_action": start_action,
        "mobike": _bool(raw.get("mobike"), True),
    }


def default_connection() -> dict:
    return {
        "id": uuid.uuid4().hex[:12],
        "name": "site-a-site",
        "enabled": False,
        "profile_id": "",
        "remote_host": "203.0.113.10",
        "local_id": "fw01",
        "remote_id": "fw02",
        "version": 2,
        "auth": "psk",
        "psk": "",
        "local_cert_id": "",
        "remote_cert_id": "",
        "proposals": "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048",
        "esp_proposals": "aes256gcm16-ecp384,aes256-sha256-modp2048",
        "local_ts": [],
        "remote_ts": [],
        "dpd_delay": "30s",
        "dpd_action": "restart",
        "start_action": "trap",
        "mobike": True,
    }


def normalize_state(raw: object, cert_ids: set[str] | None = None) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise S2sError("IPsec-State ist korrupt")
    psk = str(raw.get("psk") or "")
    if any(ch in psk for ch in '"\\\n\r'):
        raise S2sError("Globaler PSK enthaelt ungueltige Zeichen")
    raw_connections = raw.get("connections")
    if raw_connections is None:
        raw_connections = []
    if not isinstance(raw_connections, list):
        raise S2sError("connections muss eine Liste sein")
    if len(raw_connections) > MAX_CONNECTIONS:
        raise S2sError(f"Hoechstens {MAX_CONNECTIONS} Site-to-Site-Verbindungen erlaubt")
    connections: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    for item in raw_connections:
        conn = normalize_connection(item, cert_ids)
        if conn["id"] in ids:
            raise S2sError(f"Doppelte Verbindungs-ID {conn['id']}")
        if conn["name"] in names:
            raise S2sError(f"Doppelter Verbindungsname {conn['name']!r}")
        ids.add(conn["id"])
        names.add(conn["name"])
        connections.append(conn)
    return {"version": 2, "psk": psk, "connections": connections}


def default_state() -> dict:
    return {"version": 2, "psk": "", "connections": []}


def render_connections(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 strongSwan Site-to-Site - GENERATED by scutarius (s2s.py)",
        "# Manual edits are overwritten by IPsec apply.",
        "# ============================================================================",
        "",
        "connections {",
    ]
    enabled = [c for c in state.get("connections") or [] if c.get("enabled")]
    if not enabled:
        lines.append("    # (keine aktiven Site-to-Site-Verbindungen)")
    for conn in enabled:
        local_ts = ", ".join(conn.get("local_ts") or []) or "0.0.0.0/0"
        remote_ts = ", ".join(conn.get("remote_ts") or []) or "0.0.0.0/0"
        lines += [
            f"    {conn['name']} {{",
            f"        version = {conn.get('version', 2)}",
            "        local_addrs = %any",
            f"        remote_addrs = {conn['remote_host']}",
            f"        proposals = {conn.get('proposals', '')}",
            f"        dpd_delay = {conn.get('dpd_delay', '30s')}",
        ]
        if conn.get("version") == 2 and conn.get("mobike"):
            lines.append("        mobike = yes")
        auth = conn.get("auth", "psk")
        lines += ["        local {", f"            auth = {auth}", f"            id = {conn.get('local_id', 'fw01')}"]
        if auth == "pubkey" and conn.get("local_cert_id"):
            lines.append(f"            certs = scutarius-{conn['local_cert_id']}.crt")
        lines += ["        }", "        remote {", f"            auth = {auth}", f"            id = {conn.get('remote_id', '')}"]
        if auth == "pubkey" and conn.get("remote_cert_id"):
            lines.append(f"            certs = scutarius-{conn['remote_cert_id']}.crt")
        lines += [
            "        }",
            "",
            "        children {",
            f"            {conn['name']} {{",
            f"                local_ts = {local_ts}",
            f"                remote_ts = {remote_ts}",
            f"                esp_proposals = {conn.get('esp_proposals', '')}",
            f"                dpd_action = {conn.get('dpd_action', 'restart')}",
            f"                start_action = {conn.get('start_action', 'trap')}",
            "            }",
            "        }",
            "    }",
            "",
        ]
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_secrets(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 strongSwan S2S secrets - GENERATED by scutarius (s2s.py)",
        "# Manual edits are overwritten by IPsec apply.",
        "# ============================================================================",
        "",
        "secrets {",
    ]
    global_psk = str(state.get("psk") or "")
    entries = 0
    for conn in state.get("connections") or []:
        if not conn.get("enabled") or conn.get("auth") != "psk":
            continue
        secret = str(conn.get("psk") or "") or global_psk
        if not secret:
            continue
        lines += [
            f"    ike-{conn['name']} {{",
            f"        id = {conn.get('local_id', 'fw01')}",
            f'        secret = "{secret}"',
            "    }",
        ]
        entries += 1
    if not entries:
        lines.append("    # (keine PSK-Secrets fuer Site-to-Site)")
    lines.append("}")
    return "\n".join(lines) + "\n"


def summary(state: dict) -> dict:
    connections = state.get("connections") or []
    return {
        "connections": len(connections),
        "enabled": sum(1 for c in connections if c.get("enabled")),
        "psk_set": bool(state.get("psk")),
    }
