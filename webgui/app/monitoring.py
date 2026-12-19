"""Monitoring & notifications for fw01 (Phase 9).

State /etc/scutarius/monitoring.json (version 1):
  * snmp    - read-only SNMP v2c agent (community + allowed networks)
  * syslog  - remote syslog forwarding (rsyslog, UDP/TCP)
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


def normalize_syslog(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise MonitoringError("Syslog-Konfiguration ist korrupt")
    enabled = _bool(raw.get("enabled"), False)
    host_raw = str(raw.get("host") or "").strip()
    if host_raw:
        try:
            host = diagnostics.clean_host(host_raw, "Syslog-Server").lower()
        except diagnostics.DiagnosticsError as exc:
            raise MonitoringError(str(exc)) from exc
    else:
        host = ""
    if enabled and not host:
        raise MonitoringError("Remote-Syslog aktiv: Server/Host angeben")
    port = _int(raw.get("port"), "Syslog-Port", 514, 1, 65535)
    proto = str(raw.get("proto") or "udp").strip().lower()
    if proto not in ("udp", "tcp"):
        raise MonitoringError("Syslog-Protokoll muss udp oder tcp sein")
    return {"enabled": enabled, "host": host, "port": port, "proto": proto}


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
        "syslog": {"enabled": False, "host": "", "port": 514, "proto": "udp"},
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


def render_syslog_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 Remote-Syslog - GENERATED by scutarius (monitoring.py)",
        "# Manual edits are overwritten by Ueberwachung apply.",
        "# ============================================================================",
    ]
    syslog = state.get("syslog") or {}
    if not syslog.get("enabled"):
        lines.append("# Remote-Syslog deaktiviert")
        return "\n".join(lines) + "\n"
    host = syslog.get("host", "")
    port = int(syslog.get("port", 514))
    proto = syslog.get("proto", "udp")
    lines.append(
        f'*.* action(type="omfwd" target="{host}" port="{port}" protocol="{proto}")'
    )
    return "\n".join(lines) + "\n"


def summary(state: dict) -> dict:
    snmp = state.get("snmp") or {}
    syslog = state.get("syslog") or {}
    webhook = state.get("webhook") or {}
    return {
        "snmp_enabled": bool(snmp.get("enabled")),
        "snmp_networks": len(snmp.get("allowed_networks") or []),
        "syslog_enabled": bool(syslog.get("enabled")),
        "syslog_target": (
            f"{syslog.get('host')}:{syslog.get('port')}/{syslog.get('proto')}"
            if syslog.get("enabled")
            else ""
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
