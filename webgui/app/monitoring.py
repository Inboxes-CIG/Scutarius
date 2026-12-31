"""Monitoring & notifications for fw01 (Phase 9).

State /etc/scutarius/monitoring.json (version 1):
  * snmp    - read-only SNMP v2c agent (community + allowed networks)
  * syslog  - remote syslog forwarding to multiple targets (rsyslog, UDP/TCP)
             with per-target source selection (all/audit/vpn/auth/firewall/ids/scripts);
             target kind "custos" renders the Scutarius Custos sender contract
             (imfile inputs, Custos tags/facilities, disk-queued TCP actions)
  * webhook - HTTP(S) notifications for Netwatch transitions + script failures

The root helper renders /etc/snmp/snmpd.conf and
/etc/rsyslog.d/60-scutarius-remote.conf, reloads the firewall (SNMP allow rules
for allowed networks from rules.py) and restarts the services with rollback.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse

import diagnostics

STATE_FILE = "monitoring.json"
SNMP_CONF_FILE = "/etc/snmp/snmpd.conf"
SYSLOG_CONF_FILE = "/etc/rsyslog.d/60-scutarius-remote.conf"
LOG_FILE = "/var/log/scutarius/monitoring.log"
BACKUP_PREFIX = "monitoring-"

DEFAULT_NETWORKS = ["192.168.56.0/24", "192.168.88.0/24"]
COMMUNITY_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_TEXT_RE = re.compile(r'^[^\x00-\x1f\x7f"\\#]{0,160}$')
URL_FORBIDDEN_RE = re.compile(r"[\s\x00-\x1f\x7f]")
WEBHOOK_EVENTS = ("netwatch", "scripts")

SYSLOG_MAX_TARGETS = 10
SYSLOG_KINDS = {
    "syslog": "Standard-Syslog",
    "custos": "Scutarius Custos (Sender)",
}
SYSLOG_SOURCES = {
    "all": "Alles (alle Syslog-Meldungen inkl. Audit-/VPN-/IDS-/Skript-Logs)",
    "audit": "Scutarius-Audit-Log (/var/log/scutarius/audit.log)",
    "vpn": "VPN-Verbindungsprotokoll (/var/log/scutarius/vpn.log)",
    "auth": "Authentifizierung (auth/authpriv + Scutarius-Auth-Log)",
    "firewall": "Firewall/Kernel (nftables-Logs, kern.*)",
    "ids": "IDS/IPS-Alerts (Suricata fast.log)",
    "scripts": "Skripte, Monitoring & Netzwerk-Logs",
}
# Scutarius Custos receiver contract (see Inboxes-CIG/Scutarius-Custos):
# one imfile input per source, tag/facility select the receiver parser and
# each action has its own disk-assisted queue against receiver outages.
CUSTOS_SOURCES = {
    "all": "Alles (Suricata EVE, Audit, Auth, Firewall)",
    "suricata": "Suricata EVE (Alerts, DNS, HTTP, TLS; /var/log/suricata/eve.json)",
    "audit": "Audit-Log (/var/log/audit/audit.log)",
    "auth": "Authentifizierung (/var/log/auth.log)",
    "firewall": "Firewall/Kernel (/var/log/kern.log, gefiltert)",
}
CUSTOS_SOURCE_ORDER = ("suricata", "audit", "auth", "firewall")
CUSTOS_IMFILE = {
    "suricata": ("/var/log/suricata/eve.json", "suricata-eve", "local0"),
    "audit": ("/var/log/audit/audit.log", "auditd", "local1"),
    "auth": ("/var/log/auth.log", "custos-auth", "local2"),
    "firewall": ("/var/log/kern.log", "custos-kern", "local3"),
}
CUSTOS_QUEUE_MAX = {
    "suricata": "512m",
    "audit": "256m",
    "auth": "256m",
    "firewall": "256m",
}
MAX_NETWORKS = 16
MAX_URL = 500
MAX_SECRET = 200


class MonitoringError(ValueError):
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
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise MonitoringError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise MonitoringError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise MonitoringError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise MonitoringError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise MonitoringError(f"{what} darf hoechstens {maximum} sein")
    return number


def _safe_text(value: object, what: str) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not SAFE_TEXT_RE.fullmatch(text):
        raise MonitoringError(f"{what} enthaelt ungueltige Zeichen (max. 160, kein \" \\ #)")
    return text


def normalize_network(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise MonitoringError("Netz (CIDR) fehlt")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise MonitoringError(f"Ungueltiges Netz {value!r} (CIDR erwartet)") from exc
    if network.prefixlen == 0:
        raise MonitoringError("0.0.0.0/0 und ::/0 sind nicht erlaubt (zu weit)")
    return str(network)


def normalize_networks(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise MonitoringError("Erlaubte Netze muessen eine Liste sein")
    if len(value) > MAX_NETWORKS:
        raise MonitoringError(f"Hoechstens {MAX_NETWORKS} erlaubte Netze")
    result: set[str] = set()
    for item in value:
        result.add(normalize_network(item))
    return sorted(result)


def parse_networks_input(value: object) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    return normalize_networks(re.split(r"[\s,;]+", text))


def normalize_snmp(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("SNMP-Konfiguration ist korrupt")
    community = (
        "public"
        if raw.get("community") is None
        else str(raw.get("community")).strip()
    )
    if not COMMUNITY_RE.fullmatch(community):
        raise MonitoringError(
            "SNMP-Community: 1-64 Zeichen (Buchstaben, Ziffern, . _ - erlaubt)"
        )
    enabled = _bool(raw.get("enabled"), False)
    networks = normalize_networks(raw.get("allowed_networks"))
    if enabled and not networks:
        raise MonitoringError("SNMP aktiv: mindestens ein erlaubtes Netz angeben")
    contact = _safe_text(raw.get("contact"), "SNMP-Kontakt")
    location = _safe_text(raw.get("location"), "SNMP-Standort")
    return {
        "enabled": enabled,
        "community": community,
        "allowed_networks": networks,
        "contact": contact,
        "location": location,
    }


def _normalize_syslog_kind(value: object) -> str:
    kind = str(value or "syslog").strip().lower()
    aliases = {
        "default": "syslog",
        "standard": "syslog",
        "scutarius-custos": "custos",
        "scutarius_custos": "custos",
    }
    kind = aliases.get(kind, kind)
    if kind not in SYSLOG_KINDS:
        raise MonitoringError(f"Unbekannter Syslog-Zieltyp: {value!r}")
    return kind


def _normalize_syslog_sources(value: object, kind: str = "syslog") -> list[str]:
    if value is None:
        return ["all"]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise MonitoringError("Syslog-Quellen muessen eine Liste sein")
    catalog = CUSTOS_SOURCES if kind == "custos" else SYSLOG_SOURCES
    order = CUSTOS_SOURCE_ORDER if kind == "custos" else tuple(SYSLOG_SOURCES)
    chosen = {str(item or "").strip().lower() for item in value if str(item or "").strip()}
    unknown = chosen - set(catalog)
    if unknown:
        raise MonitoringError(f"Unbekannte Syslog-Quellen: {', '.join(sorted(unknown))}")
    if not chosen:
        raise MonitoringError("Remote-Syslog-Ziel: mindestens eine Quelle auswaehlen")
    if "all" in chosen:
        return ["all"]
    return [name for name in order if name in chosen]


def _normalize_syslog_target(raw: object, fallback_id: str = "") -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("Syslog-Ziel ist korrupt")
    kind = _normalize_syslog_kind(raw.get("kind"))
    host_raw = str(raw.get("host") or "").strip()
    if not host_raw:
        raise MonitoringError("Remote-Syslog-Ziel: Server/Host angeben")
    try:
        host = diagnostics.clean_host(host_raw, "Syslog-Server").lower()
    except diagnostics.DiagnosticsError as exc:
        raise MonitoringError(str(exc)) from exc
    port = _int(raw.get("port"), "Syslog-Port", 514, 1, 65535)
    default_proto = "tcp" if kind == "custos" else "udp"
    proto = str(raw.get("proto") or default_proto).strip().lower()
    if proto not in ("udp", "tcp"):
        raise MonitoringError("Syslog-Protokoll muss udp oder tcp sein")
    if kind == "custos":
        # Scutarius Custos receives via imtcp; the sender snippet uses TCP.
        proto = "tcp"
    ident = str(raw.get("id") or "").strip().lower()
    if ident:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{3,31}", ident):
            raise MonitoringError("Ungueltige Syslog-Ziel-ID")
    else:
        ident = fallback_id
    name = _safe_text(raw.get("name"), "Syslog-Ziel-Name")[:64] or host
    return {
        "id": ident,
        "name": name,
        "kind": kind,
        "enabled": _bool(raw.get("enabled"), True),
        "host": host,
        "port": port,
        "proto": proto,
        "sources": _normalize_syslog_sources(raw.get("sources"), kind),
    }


def normalize_syslog(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("Syslog-Konfiguration ist korrupt")
    if "targets" in raw:
        raw_targets = raw.get("targets")
        if not isinstance(raw_targets, list):
            raise MonitoringError("Syslog-targets muss eine Liste sein")
        legacy = False
    else:
        legacy = True
        # Validate legacy fields even when the target is disabled/empty.
        _int(raw.get("port"), "Syslog-Port", 514, 1, 65535)
        legacy_proto = str(raw.get("proto") or "udp").strip().lower()
        if legacy_proto not in ("udp", "tcp"):
            raise MonitoringError("Syslog-Protokoll muss udp oder tcp sein")
        host_raw = str(raw.get("host") or "").strip()
        raw_targets = []
        if host_raw or _bool(raw.get("enabled"), False):
            raw_targets = [
                {
                    "id": "legacy000001",
                    "name": "",
                    "enabled": _bool(raw.get("enabled"), False),
                    "host": host_raw,
                    "port": raw.get("port", 514),
                    "proto": raw.get("proto", "udp"),
                    "sources": ["all"],
                }
            ]
    if len(raw_targets) > SYSLOG_MAX_TARGETS:
        raise MonitoringError(f"Hoechstens {SYSLOG_MAX_TARGETS} Syslog-Ziele erlaubt")
    targets: list[dict] = []
    ids: set[str] = set()
    for index, item in enumerate(raw_targets):
        target = _normalize_syslog_target(item, fallback_id=f"target{index + 1:04d}")
        if target["id"] in ids:
            raise MonitoringError(f"Doppelte Syslog-Ziel-ID {target['id']}")
        ids.add(target["id"])
        targets.append(target)
    return {"targets": targets}


def normalize_webhook_url(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise MonitoringError("Webhook-URL fehlt")
    if len(raw) > MAX_URL:
        raise MonitoringError(f"Webhook-URL darf hoechstens {MAX_URL} Zeichen haben")
    if URL_FORBIDDEN_RE.search(raw):
        raise MonitoringError("Webhook-URL enthaelt Leer- oder Steuerzeichen")
    parts = urllib.parse.urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise MonitoringError("Webhook-URL muss mit http:// oder https:// beginnen")
    if not parts.netloc or not parts.hostname:
        raise MonitoringError("Webhook-URL braucht einen Host")
    if parts.username is not None or parts.password is not None:
        raise MonitoringError("Webhook-URL darf keine Zugangsdaten enthalten")
    try:
        port = parts.port
    except ValueError as exc:
        raise MonitoringError("Webhook-URL hat einen ungueltigen Port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise MonitoringError("Webhook-URL hat einen ungueltigen Port")
    return urllib.parse.urlunsplit(
        (scheme, parts.netloc, parts.path or "/", parts.query, "")
    )


def normalize_secret(value: object) -> str:
    text = str(value or "")
    if len(text) > MAX_SECRET:
        raise MonitoringError(f"Webhook-Secret darf hoechstens {MAX_SECRET} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise MonitoringError("Webhook-Secret enthaelt Steuerzeichen")
    return text


def normalize_webhook(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("Webhook-Konfiguration ist korrupt")
    enabled = _bool(raw.get("enabled"), False)
    url_raw = str(raw.get("url") or "").strip()
    url = normalize_webhook_url(url_raw) if url_raw else ""
    if enabled and not url:
        raise MonitoringError("Webhook aktiv: URL angeben")
    secret = normalize_secret(raw.get("secret"))
    raw_events = raw.get("events")
    if raw_events is None:
        raw_events = {}
    if not isinstance(raw_events, dict):
        raise MonitoringError("Webhook-Events muessen ein Objekt sein")
    unknown = set(raw_events) - set(WEBHOOK_EVENTS)
    if unknown:
        raise MonitoringError(f"Unbekannte Webhook-Events: {', '.join(sorted(unknown))}")
    events = {name: _bool(raw_events.get(name), name in WEBHOOK_EVENTS and raw_events.get(name) is None) for name in WEBHOOK_EVENTS}
    # Explicit form/state booleans: when key is absent in a saved state, keep
    # the default (enabled) for backwards compatibility; None is absent.
    for name in WEBHOOK_EVENTS:
        if name in raw_events and raw_events[name] is not None:
            events[name] = _bool(raw_events[name], True)
    if enabled and not any(events.values()):
        raise MonitoringError("Webhook aktiv: mindestens ein Event auswaehlen")
    return {
        "enabled": enabled,
        "url": url,
        "secret": secret,
        "events": events,
    }


def default_state() -> dict:
    return {
        "version": 1,
        "snmp": {
            "enabled": False,
            "community": "public",
            "allowed_networks": list(DEFAULT_NETWORKS),
            "contact": "",
            "location": "",
        },
        "syslog": {"targets": []},
        "webhook": {
            "enabled": False,
            "url": "",
            "secret": "",
            "events": {"netwatch": True, "scripts": True},
        },
    }


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("Monitoring-State ist korrupt")
    return {
        "version": 1,
        "snmp": normalize_snmp(raw.get("snmp")),
        "syslog": normalize_syslog(raw.get("syslog")),
        "webhook": normalize_webhook(raw.get("webhook")),
    }


def render_snmpd_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 SNMP - GENERATED by scutarius (monitoring.py)",
        "# Manual edits are overwritten by Ueberwachung apply.",
        "# ============================================================================",
    ]
    snmp = state.get("snmp") or {}
    if not snmp.get("enabled"):
        lines.append("# SNMP deaktiviert (keine Communities)")
        return "\n".join(lines) + "\n"
    location = str(snmp.get("location") or "").strip() or "fw01"
    contact = str(snmp.get("contact") or "").strip() or "admin@fw01.local"
    community = snmp.get("community", "public")
    lines += [
        "agentAddress udp:161,udp6:161",
        f'sysLocation "{location}"',
        f'sysContact "{contact}"',
        "sysName fw01",
        "sysServices 72",
        "# read-only communities, restricted to the allowed source networks",
    ]
    for item in snmp.get("allowed_networks") or []:
        network = ipaddress.ip_network(str(item), strict=False)
        directive = "rocommunity" if network.version == 4 else "rocommunity6"
        lines.append(f"{directive} {community} {network}")
    return "\n".join(lines) + "\n"


def syslog_enabled(state: dict) -> bool:
    syslog = state.get("syslog") or {}
    targets = syslog.get("targets") or []
    return any(bool(t.get("enabled")) for t in targets if isinstance(t, dict))


def syslog_target_ports(state: dict) -> list[int]:
    """Return sorted UDP/TCP destination ports of enabled syslog targets."""
    syslog = state.get("syslog") or {}
    ports: set[int] = set()
    for target in syslog.get("targets") or []:
        if not isinstance(target, dict) or not target.get("enabled"):
            continue
        try:
            port = int(target.get("port", 514))
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            ports.add(port)
    return sorted(ports)


def syslog_bpf_filter(state: dict) -> str:
    """Return a Suricata AF_PACKET BPF filter excluding remote syslog traffic."""
    ports = syslog_target_ports(state)
    if not ports:
        return ""
    if len(ports) == 1:
        return f"not (dst port {ports[0]})"
    return "not (" + " or ".join(f"dst port {port}" for port in ports) + ")"


def _render_custos_input(source: str) -> str:
    file_name, tag, facility = CUSTOS_IMFILE[source]
    return (
        'input(type="imfile"\n'
        f'      File="{file_name}"\n'
        f'      Tag="{tag}"\n'
        '      Severity="info"\n'
        f'      Facility="{facility}"\n'
        '      persistStateInterval="100"\n'
        '      reopenOnTruncate="on"\n'
        '      freshStartTail="on"\n'
        '      addMetadata="off"\n'
        '      readMode="0")'
    )


def _custos_queue_name(target_id: object, source: str) -> str:
    clean = re.sub(r"[^a-z0-9_]", "_", str(target_id or "target").lower())
    return f"custos_{clean}_{source}"


def _custos_action_lines(target: dict, source: str) -> list[str]:
    host = target.get("host", "")
    port = int(target.get("port", 514))
    queue_name = _custos_queue_name(target.get("id") or "target", source)
    return [
        'action(type="omfwd"',
        f'       target="{host}"',
        f'       port="{port}"',
        '       protocol="tcp"',
        '       template="RSYSLOG_ForwardFormat"',
        '       queue.type="Disk"',
        f'       queue.filename="{queue_name}"',
        f'       queue.maxdiskspace="{CUSTOS_QUEUE_MAX[source]}"',
        '       queue.saveonshutdown="on"',
        '       action.resumeRetryCount="-1"',
        '       action.resumeInterval="5")',
    ]


def _render_custos_target(target: dict) -> list[str]:
    host = target.get("host", "")
    port = int(target.get("port", 514))
    sources = target.get("sources") or ["all"]
    if "all" in sources:
        selected = list(CUSTOS_SOURCE_ORDER)
    else:
        selected = [source for source in CUSTOS_SOURCE_ORDER if source in sources]
    name = re.sub(r"[^A-Za-z0-9 _.:-]", "", str(target.get("name") or host))[:60]
    lines = [f"# Ziel: {name} -> {host}:{port}/tcp (Scutarius Custos)"]
    for source in selected:
        _, tag, _ = CUSTOS_IMFILE[source]
        if source == "firewall":
            condition = (
                '$syslogtag contains "custos-kern" and '
                '($msg contains "SCT_" or $msg contains "scutarius:" or $msg contains "SRC=")'
            )
        else:
            condition = f'$syslogtag contains "{tag}"'
        lines.append(f"if {condition} then {{")
        lines.extend("    " + line for line in _custos_action_lines(target, source))
        lines.append("}")
    return lines


def render_syslog_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 Remote-Syslog - GENERATED by scutarius (monitoring.py)",
        "# Manual edits are overwritten by Ueberwachung apply.",
        "# ============================================================================",
    ]
    syslog = state.get("syslog") or {}
    targets = [
        t for t in (syslog.get("targets") or [])
        if isinstance(t, dict) and t.get("enabled")
    ]
    if not targets:
        lines.append("# Remote-Syslog deaktiviert")
        return "\n".join(lines) + "\n"

    generic_targets = [t for t in targets if t.get("kind", "syslog") != "custos"]
    custos_targets = [t for t in targets if t.get("kind", "syslog") == "custos"]
    used_sources: set[str] = set()
    for target in generic_targets:
        used_sources.update(target.get("sources") or ["all"])
    wants_all = "all" in used_sources
    imfile_inputs: list[str] = []
    if wants_all or "audit" in used_sources:
        imfile_inputs.append(
            'input(type="imfile" File="/var/log/scutarius/audit.log" Tag="scutarius-audit" '
            'Severity="info" Facility="local5" addMetadata="off" freshStartTail="on" readMode="0")'
        )
    if wants_all or "vpn" in used_sources:
        imfile_inputs.append(
            'input(type="imfile" File="/var/log/scutarius/vpn.log" Tag="scutarius-vpn" '
            'Severity="info" Facility="local5" addMetadata="off" freshStartTail="on" readMode="0")'
        )
    if wants_all or "auth" in used_sources:
        imfile_inputs.append(
            'input(type="imfile" File="/var/log/scutarius/auth.log" Tag="scutarius-auth" '
            'Severity="info" Facility="local5" addMetadata="off" freshStartTail="on" readMode="0")'
        )
    if wants_all or "ids" in used_sources:
        imfile_inputs.append(
            'input(type="imfile" File="/var/log/suricata/fast.log" Tag="scutarius-ids" '
            'Severity="warning" Facility="local4" addMetadata="off" freshStartTail="on" readMode="0")'
        )
    if wants_all or "scripts" in used_sources:
        for file_name, tag, severity in (
            ("scripts.log", "scutarius-scripts", "info"),
            ("monitoring.log", "scutarius-monitoring", "info"),
            ("net.log", "scutarius-net", "info"),
        ):
            imfile_inputs.append(
                f'input(type="imfile" File="/var/log/scutarius/{file_name}" '
                f'Tag="{tag}" Severity="{severity}" Facility="local6" '
                'addMetadata="off" freshStartTail="on" readMode="0")'
            )
    custos_needed: set[str] = set()
    for target in custos_targets:
        sources = target.get("sources") or ["all"]
        if "all" in sources:
            custos_needed.update(CUSTOS_SOURCE_ORDER)
        else:
            custos_needed.update(
                source for source in CUSTOS_SOURCE_ORDER if source in sources
            )
    custos_inputs = [
        _render_custos_input(source)
        for source in CUSTOS_SOURCE_ORDER
        if source in custos_needed
    ]
    if imfile_inputs or custos_inputs:
        lines.append('module(load="imfile" mode="inotify")')
        lines.extend(imfile_inputs)
        lines.extend(custos_inputs)
        lines.append("")
    for target in generic_targets:
        host = target.get("host", "")
        port = int(target.get("port", 514))
        proto = target.get("proto", "udp")
        action = (
            f'action(type="omfwd" target="{host}" port="{port}" protocol="{proto}")'
        )
        sources = target.get("sources") or ["all"]
        name = re.sub(r"[^A-Za-z0-9 _.:-]", "", str(target.get("name") or host))[:60]
        lines.append(f"# Ziel: {name} -> {host}:{port}/{proto}")
        if "all" in sources:
            lines.append(f"*.* {action}")
            continue
        predicates: list[str] = []
        if "audit" in sources:
            predicates.append("$syslogtag startswith 'scutarius-audit'")
        if "vpn" in sources:
            predicates.append("$syslogtag startswith 'scutarius-vpn'")
        if "auth" in sources:
            predicates.append("$syslogfacility-text == 'authpriv'")
            predicates.append("$syslogfacility-text == 'auth'")
            predicates.append("$syslogtag startswith 'scutarius-auth'")
        if "firewall" in sources:
            predicates.append("$syslogfacility-text == 'kern'")
        if "ids" in sources:
            predicates.append("$syslogtag startswith 'scutarius-ids'")
        if "scripts" in sources:
            predicates.append("$syslogtag startswith 'scutarius-scripts'")
            predicates.append("$syslogtag startswith 'scutarius-monitoring'")
            predicates.append("$syslogtag startswith 'scutarius-net'")
        if not predicates:
            continue
        lines.append(f"if ({' or '.join(predicates)}) then {{")
        lines.append(f"    {action}")
        lines.append("}")
    for target in custos_targets:
        lines.extend(_render_custos_target(target))
    return "\n".join(lines) + "\n"


def summary(state: dict) -> dict:
    snmp = state.get("snmp") or {}
    syslog = state.get("syslog") or {}
    webhook = state.get("webhook") or {}
    targets = [t for t in (syslog.get("targets") or []) if isinstance(t, dict)]
    enabled_targets = [t for t in targets if t.get("enabled")]
    return {
        "snmp_enabled": bool(snmp.get("enabled")),
        "snmp_networks": len(snmp.get("allowed_networks") or []),
        "syslog_enabled": bool(enabled_targets),
        "syslog_targets": len(targets),
        "syslog_targets_enabled": len(enabled_targets),
        "syslog_target": ", ".join(
            f"{t.get('host')}:{t.get('port')}/{t.get('proto')}"
            for t in enabled_targets
        ),
        "webhook_enabled": bool(webhook.get("enabled")),
        "webhook_url": str(webhook.get("url") or ""),
        "webhook_secret_set": bool(webhook.get("secret")),
        "webhook_events": [
            name for name in WEBHOOK_EVENTS if (webhook.get("events") or {}).get(name)
        ],
    }


def firewall_signature(state: dict) -> tuple:
    snmp = state.get("snmp") or {}
    if not snmp.get("enabled"):
        return ("snmp", False, ())
    return (
        "snmp",
        True,
        tuple(sorted(str(item) for item in (snmp.get("allowed_networks") or []))),
    )
