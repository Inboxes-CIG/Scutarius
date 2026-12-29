"""strongSwan site-to-site connections for fw01 (Phase 13).

State lives in /etc/scutarius/ipsec.json version 2 ({psk, connections}); the
legacy {"psk": ...} form upgrades transparently. The root helper renders
/etc/swanctl/conf.d/30-scutarius-s2s.conf (+ secrets) and copies PKI certs/keys
into /etc/swanctl/x509|private, then validates with `swanctl --load-all`.
"""

from __future__ import annotations

import ipaddress
import re
import time
import uuid

import config as appconfig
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
IPSEC_MODES = ("vti", "policy")
VTI_IF_RE = re.compile(r"^vti-[a-z0-9][a-z0-9_-]{0,10}$")
VTI_MARK_MIN = 50000
VTI_MARK_MAX = 59999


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


def normalize_connection(
    raw: object,
    cert_ids: set[str] | None = None,
    default_local_id: str | None = None,
) -> dict:
    if not isinstance(raw, dict):
        raise S2sError("Verbindung ist korrupt")
    ident = _ident(raw.get("id"))
    name = str(raw.get("name") or "").strip().lower()
    if not NAME_RE.fullmatch(name):
        raise S2sError(f"Ungueltiger Verbindungsname {raw.get('name')!r} (Kleinbuchstaben, Ziffern, _ -, 2-32 Zeichen)")
    dynamic_remote = _bool(raw.get("dynamic_remote"), False)
    remote_raw = str(raw.get("remote_host") or "").strip()
    if remote_raw.lower() in ("%any", "any", "*", "dynamic", "dynamisch"):
        dynamic_remote = True
        remote_raw = ""
    if dynamic_remote:
        remote_host = ""
    else:
        try:
            remote_host = diagnostics.clean_host(remote_raw, "Remote-Host")
        except diagnostics.DiagnosticsError as exc:
            raise S2sError(str(exc)) from exc
    version_raw = str(raw.get("version") or "2").strip()
    if version_raw not in ("1", "2"):
        raise S2sError("IKE-Version muss 1 oder 2 sein")
    if dynamic_remote and version_raw != "2":
        raise S2sError("Dynamischer Partner: IKEv2 ist erforderlich")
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
    if auth == "psk" and psk and len(psk) < 8:
        raise S2sError("PSK muss mindestens 8 Zeichen haben")
    dpd_delay = str(raw.get("dpd_delay") or "30s").strip()
    if not DPD_DELAY_RE.fullmatch(dpd_delay):
        raise S2sError("DPD-Verzoegerung muss z. B. 30s sein")
    dpd_action = str(raw.get("dpd_action") or "restart").strip().lower()
    if dpd_action not in DPD_ACTIONS:
        raise S2sError("DPD-Aktion muss clear, restart oder trap sein")
    start_action = str(raw.get("start_action") or "trap").strip().lower()
    if start_action not in ("none", "trap", "start"):
        raise S2sError("Start-Aktion muss none, trap oder start sein")
    if dynamic_remote:
        start_action = "none"
    profile_id = str(raw.get("profile_id") or "").strip().lower()
    if profile_id and not PROFILE_ID_RE.fullmatch(profile_id):
        raise S2sError("Ungueltige IPsec-Profil-ID")
    mode_raw = str(raw.get("mode") or "").strip().lower()
    if not mode_raw:
        mode = "policy" if dynamic_remote else "vti"
    else:
        mode = mode_raw
    if mode not in IPSEC_MODES:
        raise S2sError("Modus muss vti (route-based) oder policy (policy-based) sein")
    if dynamic_remote and mode != "policy":
        raise S2sError(
            "Dynamischer Partner: nur Policy-based Modus moeglich (VTI benoetigt feste Remote-IP)"
        )
    if dynamic_remote:
        vti_if = ""
        mark = 0
    else:
        vti_if = str(raw.get("vti_if") or "").strip().lower()
        if vti_if and not VTI_IF_RE.fullmatch(vti_if):
            raise S2sError(
                "Ungueltiges VTI-Interface (vti-..., max. 15 Zeichen: Kleinbuchstaben, Ziffern, _ -)"
            )
        mark_raw = raw.get("mark")
        if mark_raw is None or (
            not isinstance(mark_raw, bool) and str(mark_raw).strip() in ("", "0")
        ):
            mark = 0
        else:
            if isinstance(mark_raw, bool):
                raise S2sError("Ungueltiger VTI-Mark")
            try:
                mark = int(str(mark_raw).strip())
            except ValueError as exc:
                raise S2sError("Ungueltiger VTI-Mark") from exc
            if not VTI_MARK_MIN <= mark <= VTI_MARK_MAX:
                raise S2sError(f"VTI-Mark muss zwischen {VTI_MARK_MIN} und {VTI_MARK_MAX} liegen")
    local_ts = _network_list(raw.get("local_ts"), "Lokale Traffic-Selector")
    remote_ts = _network_list(raw.get("remote_ts"), "Remote Traffic-Selector")
    if dynamic_remote:
        if not local_ts or not remote_ts:
            raise S2sError(
                "Dynamischer Partner: lokale und Remote-Netze (Traffic-Selector) muessen angegeben werden"
            )
        for label, networks in (("Lokale", local_ts), ("Remote", remote_ts)):
            if any(ipaddress.ip_network(net, strict=False).prefixlen == 0 for net in networks):
                raise S2sError(
                    f"Dynamischer Partner: {label} Netze duerfen kein 0.0.0.0/0 oder ::/0 enthalten"
                )
    if dynamic_remote and not str(raw.get("remote_id") or "").strip():
        raise S2sError("Dynamischer Partner: Remote-ID ist Pflicht")
    remote_id = _peer_id(
        raw.get("remote_id"),
        "" if dynamic_remote else remote_host,
        "Remote-ID",
    )
    return {
        "id": ident,
        "name": name,
        "enabled": _bool(raw.get("enabled"), True),
        "profile_id": profile_id,
        "mode": mode,
        "vti_if": vti_if,
        "mark": mark,
        "dynamic_remote": dynamic_remote,
        "remote_host": remote_host,
        "local_id": _peer_id(
            raw.get("local_id"),
            default_local_id or appconfig.effective_fqdn(),
            "Lokale ID",
        ),
        "remote_id": remote_id,
        "version": int(version_raw),
        "auth": auth,
        "psk": psk,
        "local_cert_id": local_cert_id,
        "remote_cert_id": remote_cert_id,
        "proposals": _proposal_list(raw.get("proposals"), "aes256gcm16-prfsha384-ecp384,aes256-sha256-prfsha256-modp2048"),
        "esp_proposals": _proposal_list(raw.get("esp_proposals"), "aes256gcm16-ecp384,aes256-sha256-modp2048"),
        "local_ts": local_ts,
        "remote_ts": remote_ts,
        "dpd_delay": dpd_delay,
        "dpd_action": dpd_action,
        "start_action": start_action,
        "mobike": True if dynamic_remote else _bool(raw.get("mobike"), True),
    }


def default_connection(local_id: str | None = None) -> dict:
    return {
        "id": uuid.uuid4().hex[:12],
        "name": "site-a-site",
        "enabled": False,
        "profile_id": "",
        "mode": "vti",
        "vti_if": "",
        "mark": 0,
        "dynamic_remote": False,
        "remote_host": "203.0.113.10",
        "local_id": local_id or appconfig.effective_fqdn(),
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


def normalize_state(
    raw: object,
    cert_ids: set[str] | None = None,
    default_local_id: str | None = None,
) -> dict:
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
        conn = normalize_connection(item, cert_ids, default_local_id)
        if conn["id"] in ids:
            raise S2sError(f"Doppelte Verbindungs-ID {conn['id']}")
        if conn["name"] in names:
            raise S2sError(f"Doppelter Verbindungsname {conn['name']!r}")
        ids.add(conn["id"])
        names.add(conn["name"])
        connections.append(conn)
    vti_conns = [c for c in connections if c["mode"] == "vti"]
    used_vti: set[str] = set()
    used_marks: set[int] = set()
    for conn in vti_conns:
        if conn["vti_if"]:
            if conn["vti_if"] in used_vti:
                raise S2sError(f"Doppeltes VTI-Interface {conn['vti_if']}")
            used_vti.add(conn["vti_if"])
        if conn["mark"]:
            if conn["mark"] in used_marks:
                raise S2sError(f"Doppelter VTI-Mark {conn['mark']}")
            used_marks.add(conn["mark"])
    for conn in vti_conns:
        if not conn["vti_if"]:
            base = "vti-" + re.sub(r"[^a-z0-9_-]", "-", conn["name"])[:11].strip("-_")
            if base == "vti-":
                base = "vti-site"
            candidate = base[:15].rstrip("-_")
            if candidate in used_vti:
                suffix = 2
                while True:
                    tail = f"-{suffix}"
                    candidate = base[: 15 - len(tail)].rstrip("-_") + tail
                    if candidate not in used_vti:
                        break
                    suffix += 1
            conn["vti_if"] = candidate
            used_vti.add(candidate)
        if not conn["mark"]:
            allocated = 0
            for value in range(VTI_MARK_MIN, VTI_MARK_MAX + 1):
                if value not in used_marks:
                    allocated = value
                    break
            if not allocated:
                raise S2sError("Keine freien VTI-Marks mehr verfuegbar")
            conn["mark"] = allocated
            used_marks.add(allocated)
    return {"version": 2, "psk": psk, "connections": connections}


def default_state() -> dict:
    return {"version": 2, "psk": "", "connections": []}


def merge_psk(form_psk: object, existing_psk: object = "", clear: bool = False) -> str:
    """Resolve the PSK form field: empty keeps an existing per-connection key."""
    if clear:
        return ""
    value = str(form_psk or "")
    if value:
        return value
    return str(existing_psk or "")


def render_connections(state: dict, default_local_id: str | None = None) -> str:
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
    local_id_fallback = default_local_id or appconfig.effective_fqdn()
    for conn in enabled:
        local_ts = ", ".join(conn.get("local_ts") or []) or "0.0.0.0/0"
        remote_ts = ", ".join(conn.get("remote_ts") or []) or "0.0.0.0/0"
        remote_addr = "%any" if conn.get("dynamic_remote") else conn["remote_host"]
        lines += [
            f"    {conn['name']} {{",
            f"        version = {conn.get('version', 2)}",
            "        local_addrs = %any",
            f"        remote_addrs = {remote_addr}",
            f"        proposals = {conn.get('proposals', '')}",
            f"        dpd_delay = {conn.get('dpd_delay', '30s')}",
        ]
        if conn.get("version") == 2 and conn.get("mobike"):
            lines.append("        mobike = yes")
        auth = conn.get("auth", "psk")
        lines += ["        local {", f"            auth = {auth}", f"            id = {conn.get('local_id') or local_id_fallback}"]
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
        ]
        mark = int(conn.get("mark") or 0)
        if conn.get("mode", "vti") == "vti" and mark > 0:
            lines += [
                f"                mark_in = {mark}",
                f"                mark_out = {mark}",
            ]
        lines += [
            f"                dpd_action = {conn.get('dpd_action', 'restart')}",
            f"                start_action = {conn.get('start_action', 'trap')}",
            "            }",
            "        }",
            "    }",
            "",
        ]
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_secrets(state: dict, default_local_id: str | None = None) -> str:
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
    local_id_fallback = default_local_id or appconfig.effective_fqdn()
    for conn in state.get("connections") or []:
        if not conn.get("enabled") or conn.get("auth") != "psk":
            continue
        secret = str(conn.get("psk") or "") or global_psk
        if not secret:
            continue
        local_id = conn.get("local_id") or local_id_fallback
        remote_id = conn.get("remote_id") or (
            "" if conn.get("dynamic_remote") else conn.get("remote_host") or ""
        )
        # Bind the secret to both peer identities. strongSwan prefers secrets
        # matching both IDs and ranks a wildcard global secret higher than a
        # secret that only matches the local ID, which would otherwise make a
        # per-connection PSK ineffective whenever a global PSK is configured.
        block = [
            f"    ike-{conn['name']} {{",
            f"        id1 = {local_id}",
        ]
        if remote_id:
            block.append(f"        id2 = {remote_id}")
        block += [
            f'        secret = "{secret}"',
            "    }",
        ]
        lines += block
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


def _duration_seconds(text: object) -> int:
    total = 0
    for value, unit in re.findall(r"(\d+)\s*([dhms])", str(text or "")):
        total += int(value) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total


def _split_addr_port(value: object) -> tuple[str, str]:
    addr = str(value or "").strip()
    port = ""
    match = re.match(r"^(.*?)\[(\d+)\]$", addr)
    if match:
        addr = match.group(1).strip()
        port = match.group(2)
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    return addr, port


def _parse_sa_endpoint(text: object) -> tuple[str, str, str]:
    raw = str(text or "").strip()
    ident = ""
    rest = raw
    match = re.match(r"^'((?:[^'\\]|\\.)*)'\s*@\s*(.+)$", raw)
    if match:
        ident = match.group(1).replace("\\'", "'")
        rest = match.group(2).strip()
    else:
        match = re.match(r"^(\S+)\s+@\s*(.+)$", raw)
        if match:
            ident = match.group(1)
            rest = match.group(2).strip()
    addr, port = _split_addr_port(rest)
    return ident, addr, port


def parse_swanctl_sas(text: object, now: int | None = None) -> dict:
    """Parse `swanctl --list-sas` human-readable output into IKE/CHILD SAs."""
    now = int(now if now is not None else time.time())
    ikes: list[dict] = []
    sas: list[dict] = []
    current_ike: dict | None = None
    current_child: dict | None = None

    for raw_line in str(text or "").splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        if indent == 0:
            if current_ike is not None:
                ikes.append(current_ike)
            current_ike = None
            current_child = None
            match = re.match(
                r"^(?P<name>.+?):\s+#(?P<uid>\d+),\s*(?P<state>[^,]+),\s*"
                r"(?P<version>IKEv[12]),\s*(?P<spis>.*)$",
                stripped,
            )
            if not match:
                continue
            current_ike = {
                "name": match.group("name").strip(),
                "uniqueid": match.group("uid"),
                "state": match.group("state").strip(),
                "version": match.group("version"),
                "spis": match.group("spis").strip(),
                "local_id": "",
                "local_ip": "",
                "local_port": "",
                "remote_id": "",
                "remote_ip": "",
                "remote_port": "",
                "proposal": "",
                "established_s": 0,
                "rekey_in_s": 0,
            }
            continue

        if current_ike is None:
            continue

        child_match = re.match(
            r"^(?P<name>.+?):\s+#(?P<uid>\d+),\s+reqid\s+(?P<reqid>\d+),\s*"
            r"(?P<state>[^,]+),\s*(?P<mode>[^,]+),\s*(?P<proposal>.+)$",
            stripped,
        )
        if child_match:
            proposal = child_match.group("proposal").strip()
            protocol = proposal.split(":", 1)[0].strip() if ":" in proposal else proposal
            current_child = {
                "connection": current_ike["name"],
                "name": child_match.group("name").strip(),
                "uniqueid": child_match.group("uid"),
                "reqid": child_match.group("reqid"),
                "state": child_match.group("state").strip(),
                "mode": child_match.group("mode").strip(),
                "proposal": proposal,
                "protocol": protocol,
                "installed_s": 0,
                "rekey_in_s": 0,
                "expires_in_s": 0,
                "spi_in": "",
                "spi_out": "",
                "bytes_in": 0,
                "packets_in": 0,
                "bytes_out": 0,
                "packets_out": 0,
                "in_ago_s": 0,
                "out_ago_s": 0,
                "local_ts": [],
                "remote_ts": [],
            }
            sas.append(current_child)
            continue

        if stripped.startswith("local "):
            rest = stripped[len("local"):].strip()
            if current_child is None:
                ident, addr, port = _parse_sa_endpoint(rest)
                current_ike["local_id"] = ident
                current_ike["local_ip"] = addr
                current_ike["local_port"] = port
            else:
                current_child["local_ts"].extend(rest.split())
            continue

        if stripped.startswith("remote "):
            rest = stripped[len("remote"):].strip()
            if current_child is None:
                ident, addr, port = _parse_sa_endpoint(rest)
                current_ike["remote_id"] = ident
                current_ike["remote_ip"] = addr
                current_ike["remote_port"] = port
            else:
                current_child["remote_ts"].extend(rest.split())
            continue

        if current_child is None:
            if stripped.startswith("established"):
                match = re.search(r"established\s+(.+?)\s+ago", stripped)
                if match:
                    current_ike["established_s"] = _duration_seconds(match.group(1))
                match = re.search(r"rekeying\s+in\s+(.+?)(?:,|$)", stripped)
                if match:
                    current_ike["rekey_in_s"] = _duration_seconds(match.group(1))
                continue
            if not current_ike["proposal"] and ("/" in stripped or "-" in stripped):
                current_ike["proposal"] = stripped[:240]
            continue

        if stripped.startswith("installed"):
            match = re.search(r"installed\s+(.+?)\s+ago", stripped)
            if match:
                current_child["installed_s"] = _duration_seconds(match.group(1))
            match = re.search(r"rekeying\s+in\s+(.+?)(?:,|$)", stripped)
            if match:
                current_child["rekey_in_s"] = _duration_seconds(match.group(1))
            match = re.search(r"expires\s+in\s+(.+?)(?:,|$)", stripped)
            if match:
                current_child["expires_in_s"] = _duration_seconds(match.group(1))
            continue

        traffic_match = re.match(r"^(in|out)\s+([^,]+),\s*(.*)$", stripped)
        if traffic_match:
            direction = traffic_match.group(1)
            current_child[f"spi_{direction}"] = traffic_match.group(2).strip()
            parts = [p.strip() for p in traffic_match.group(3).split(",")]
            for part in parts:
                if not part:
                    continue
                if part.endswith("bytes"):
                    try:
                        current_child[f"bytes_{direction}"] = int(part.split()[0])
                    except (ValueError, IndexError):
                        pass
                elif part.endswith("packets"):
                    try:
                        current_child[f"packets_{direction}"] = int(part.split()[0])
                    except (ValueError, IndexError):
                        pass
                elif part.endswith("ago"):
                    current_child[f"{direction}_ago_s"] = _duration_seconds(part)
            continue

    if current_ike is not None:
        ikes.append(current_ike)
    for ike in ikes:
        ike["established_at"] = max(0, now - int(ike.get("established_s") or 0))
    return {
        "ikes": ikes,
        "sas": sas,
        "active_ikes": len(ikes),
        "active_sas": len(sas),
        "parsed_at": now,
    }
