"""Policy-based routing rules for fw01 (Phase 15).

State /etc/scutarius/pbr.json (version 1). Rules match source/destination
networks, an incoming interface and optionally TCP/UDP ports, and select
either a Multi-WAN provider routing table or a dedicated table with a
gateway route. The root helper renders
/usr/local/sbin/scutarius-pbr-apply (ip rules with priorities 5000+slot,
fwmark rules for port matches, nft marking) plus a boot service.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import uuid

STATE_FILE = "pbr.json"
SCRIPT_PATH = "/usr/local/sbin/scutarius-pbr-apply"
UNIT_FILE = "/etc/systemd/system/scutarius-pbr.service"
RUNTIME_FILE = "/run/scutarius-pbr-state.json"
LOG_FILE = "/var/log/scutarius/pbr.log"
BACKUP_PREFIX = "pbr-"

MAX_RULES = 50
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
IFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
TARGET_TYPES = ("provider", "gateway")
PROTOS = ("any", "tcp", "udp")
PRIORITY_BASE = 5000
TABLE_BASE = 200
MARK_BASE = 20000


class PbrError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(value: object, what: str, default: int | None = None, minimum: int | None = None, maximum: int | None = None) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise PbrError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise PbrError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise PbrError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise PbrError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise PbrError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise PbrError(f"{what} fehlt")
    if len(text) > max_len:
        raise PbrError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise PbrError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise PbrError(f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)")
    return ident


def _network(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise PbrError(f"{what} muss eine IPv4-Adresse oder ein IPv4-CIDR sein: {value!r}") from exc
    if network.version != 4:
        raise PbrError(f"{what} muss IPv4 sein (IPv6-PBR wird nicht unterstuetzt)")
    return str(network)


def normalize_rule(raw: object, provider_ids: set[str] | None = None, interfaces: list[str] | None = None, index: int = 0) -> dict:
    if not isinstance(raw, dict):
        raise PbrError("PBR-Regel ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Regelname", 64, required=True)
    source = _network(raw.get("source"), "Quellnetz")
    dest = _network(raw.get("dest"), "Zielnetz")
    iface = str(raw.get("iface") or "").strip().lower()
    if iface:
        if not IFACE_RE.fullmatch(iface):
            raise PbrError(f"Ungueltiges Interface {raw.get('iface')!r}")
        if interfaces is not None and iface not in interfaces:
            raise PbrError(f"Interface {iface!r} ist nicht vorhanden")
    proto = str(raw.get("proto") or "any").strip().lower()
    if proto not in PROTOS:
        raise PbrError("Protokoll muss any, tcp oder udp sein")
    dport_raw = "" if raw.get("dport") is None else str(raw.get("dport")).strip()
    dport = 0
    if dport_raw and dport_raw != "0":
        if proto not in ("tcp", "udp"):
            raise PbrError("Port ist nur bei TCP/UDP erlaubt")
        dport = _int(dport_raw, "Zielport", None, 1, 65535)
    elif dport_raw == "0" and proto in ("tcp", "udp"):
        # Explicit 0 from a form is invalid; normalized saved state uses 0
        # only together with proto=any (no port).
        _int(dport_raw, "Zielport", None, 1, 65535)
    target_type = str(raw.get("target_type") or "provider").strip().lower()
    if target_type not in TARGET_TYPES:
        raise PbrError("Zieltyp muss provider oder gateway sein")
    provider_id = str(raw.get("provider_id") or "").strip().lower()
    gateway = ""
    gateway_iface = ""
    table_id = _int(raw.get("table_id"), "Routing-Tabelle", TABLE_BASE + int(index), TABLE_BASE, TABLE_BASE + 999)
    if target_type == "provider":
        if not provider_id:
            raise PbrError("Zieltyp provider braucht einen Provider aus Multi-WAN")
        if provider_ids is not None and provider_id not in provider_ids:
            raise PbrError(f"Provider {provider_id} existiert nicht (Multi-WAN)")
    else:
        gateway_raw = str(raw.get("gateway") or "").strip()
        if not gateway_raw:
            raise PbrError("Zieltyp gateway braucht ein Gateway")
        try:
            gateway_ip = ipaddress.ip_address(gateway_raw)
        except ValueError as exc:
            raise PbrError(f"Gateway muss eine IPv4-Adresse sein: {gateway_raw!r}") from exc
        if gateway_ip.version != 4:
            raise PbrError("Gateway muss eine IPv4-Adresse sein")
        gateway = str(gateway_ip)
        gateway_iface = str(raw.get("gateway_iface") or iface or "").strip().lower()
        if not IFACE_RE.fullmatch(gateway_iface):
            raise PbrError("Gateway-Interface ist ungueltig")
        if interfaces is not None and gateway_iface not in interfaces:
            raise PbrError(f"Gateway-Interface {gateway_iface!r} ist nicht vorhanden")
    if not source and not dest and not iface and proto == "any" and not dport:
        raise PbrError("Regel braucht mindestens ein Match-Kriterium (Quelle, Ziel, Interface oder Port)")
    return {
        "id": ident,
        "name": name,
        "description": _text(raw.get("description"), "Beschreibung", 160),
        "enabled": _bool(raw.get("enabled"), True),
        "priority": _int(raw.get("priority"), "Prioritaet", index + 1, 1, 100),
        "source": source,
        "dest": dest,
        "iface": iface,
        "proto": proto,
        "dport": dport,
        "target_type": target_type,
        "provider_id": provider_id if target_type == "provider" else "",
        "gateway": gateway,
        "gateway_iface": gateway_iface,
        "table_id": table_id,
    }


def default_state() -> dict:
    return {"version": 1, "rules": []}


def normalize_state(raw: object, provider_ids: set[str] | None = None, interfaces: list[str] | None = None) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise PbrError("PBR-State ist korrupt")
    raw_rules = raw.get("rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise PbrError("rules muss eine Liste sein")
    if len(raw_rules) > MAX_RULES:
        raise PbrError(f"Hoechstens {MAX_RULES} PBR-Regeln erlaubt")
    rules: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    priorities: set[int] = set()
    tables: set[int] = set()
    for index, item in enumerate(raw_rules):
        rule = normalize_rule(item, provider_ids, interfaces, index)
        if rule["id"] in ids:
            raise PbrError(f"Doppelte Regel-ID {rule['id']}")
        if rule["name"].casefold() in names:
            raise PbrError(f"Doppelter Regelname {rule['name']!r}")
        if rule["priority"] in priorities:
            raise PbrError(f"Prioritaet {rule['priority']} wird mehrfach verwendet")
        if rule["target_type"] == "gateway" and rule["table_id"] in tables:
            raise PbrError(f"Routing-Tabelle {rule['table_id']} wird mehrfach verwendet")
        ids.add(rule["id"]); names.add(rule["name"].casefold()); priorities.add(rule["priority"])
        if rule["target_type"] == "gateway":
            tables.add(rule["table_id"])
        rules.append(rule)
    rules.sort(key=lambda r: (r["priority"], r["name"].casefold()))
    return {"version": 1, "rules": rules}


def rule_ip_priority(rule: dict) -> int:
    return PRIORITY_BASE + int(rule.get("priority") or 1)


def rule_mark(rule: dict) -> int:
    return MARK_BASE + int(rule.get("priority") or 1)


def render_apply_script(state: dict, providers_by_id: dict[str, dict]) -> str:
    rules = [r for r in sorted(state.get("rules") or [], key=lambda r: int(r.get("priority") or 1)) if r.get("enabled", True)]
    lines = [
        "#!/bin/bash",
        "# scutarius managed policy-routing script - GENERATED by scutarius (pbr.py)",
        "# Manual edits are overwritten.",
        "set -u",
        "",
        "# Cleanup: reserved ip-rule priorities 5000-5099 and dedicated tables 200-249",
        "for p in $(seq 5000 5099); do while ip rule del priority $p 2>/dev/null; do :; done; done",
        "for t in $(seq 200 249); do ip route flush table $t 2>/dev/null || true; done",
        "nft delete table inet fw_pbr 2>/dev/null || true",
        "",
    ]
    needs_nft = False
    nft_rules: list[str] = []
    for rule in rules:
        priority = rule_ip_priority(rule)
        mark = rule_mark(rule)
        if rule.get("target_type") == "provider":
            provider = providers_by_id.get(str(rule.get("provider_id") or ""))
            if provider is None:
                lines.append(f"# Regel {rule['name']}: Provider fehlt - uebersprungen")
                continue
            table_id = int(provider.get("table_id") or 100)
        else:
            table_id = int(rule.get("table_id") or TABLE_BASE)
            iface_shell = shlex.quote(str(rule.get("gateway_iface") or ""))
            lines += [
                f"# Regel {rule['name']}: dedizierte Route via {rule.get('gateway')} dev {rule.get('gateway_iface')} table {table_id}",
                f"src=$(ip -4 -o addr show dev {iface_shell} scope global primary 2>/dev/null | awk '{{print $4}}' | head -1 | cut -d/ -f1)",
                f"if [ -n \"$src\" ]; then ip route add default via {shlex.quote(str(rule.get('gateway')))} dev {iface_shell} table {table_id} src \"$src\" 2>/dev/null || true; else ip route add default via {shlex.quote(str(rule.get('gateway')))} dev {iface_shell} table {table_id} 2>/dev/null || true; fi",
                "",
            ]
        proto = str(rule.get("proto") or "any")
        dport = int(rule.get("dport") or 0)
        uses_mark = bool(dport and proto in ("tcp", "udp"))
        if uses_mark:
            needs_nft = True
            parts: list[str] = [f"meta mark == 0"]
            if rule.get("iface"):
                parts.append(f"iifname {shlex.quote(str(rule['iface']))}")
            if rule.get("source"):
                parts.append(f"ip saddr {rule['source']}")
            if rule.get("dest"):
                parts.append(f"ip daddr {rule['dest']}")
            parts.append(f"{proto} dport {dport}")
            parts.append(f"meta mark set {mark}")
            nft_rules.append(" ".join(parts))
            lines.append(
                f"ip rule add fwmark {mark} lookup {table_id} priority {priority} 2>/dev/null || true"
            )
        else:
            selector: list[str] = []
            if rule.get("source"):
                selector.append(f"from {rule['source']}")
            if rule.get("dest"):
                selector.append(f"to {rule['dest']}")
            if rule.get("iface"):
                selector.append(f"iif {shlex.quote(str(rule['iface']))}")
            selector.append(f"lookup {table_id}")
            selector.append(f"priority {priority}")
            lines.append(f"ip rule add {' '.join(selector)} 2>/dev/null || true")
    if needs_nft:
        lines += [
            "",
            "nft add table inet fw_pbr",
            "nft add chain inet fw_pbr prerouting '{ type filter hook prerouting priority -150; policy accept; }'",
        ]
        for nft_rule in nft_rules:
            lines.append(f"nft add rule inet fw_pbr prerouting {nft_rule}")
    lines += ["", "exit 0", ""]
    return "\n".join(lines)


def summary(state: dict) -> dict:
    rules = state.get("rules") or []
    return {
        "rules": len(rules),
        "enabled": sum(1 for r in rules if r.get("enabled", True)),
        "providers": len({str(r.get("provider_id")) for r in rules if r.get("target_type") == "provider"}),
        "gateways": sum(1 for r in rules if r.get("target_type") == "gateway"),
    }
