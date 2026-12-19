"""Multi-WAN failover / weighted balancing for fw01 (Phase 11).

State /etc/scutarius/multiwan.json (version 1). The root helper renders
/usr/local/sbin/scutarius-multiwan-apply (policy routes per provider table,
fwmark rules, nftables connmark selection + per-provider masquerade) and a
systemd timer probes providers (ping/tcp/none) and reapplies on change.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import uuid

import diagnostics

STATE_FILE = "multiwan.json"
SCRIPT_PATH = "/usr/local/sbin/scutarius-multiwan-apply"
UNIT_FILE = "/etc/systemd/system/scutarius-multiwan.service"
TIMER_FILE = "/etc/systemd/system/scutarius-multiwan.timer"
RUNTIME_FILE = "/run/scutarius-multiwan-state.json"
LOG_FILE = "/var/log/scutarius/multiwan.log"
BACKUP_PREFIX = "multiwan-"

MODES = ("failover", "balance")
PROBE_TYPES = ("ping", "tcp", "none")
MAX_PROVIDERS = 8
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
IFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")


class MultiwanError(ValueError):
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
            raise MultiwanError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise MultiwanError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise MultiwanError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise MultiwanError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise MultiwanError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise MultiwanError(f"{what} fehlt")
    if len(text) > max_len:
        raise MultiwanError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise MultiwanError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise MultiwanError(f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)")
    return ident


def normalize_provider(raw: object, interfaces: list[str] | None = None, index: int = 0) -> dict:
    if not isinstance(raw, dict):
        raise MultiwanError("Provider ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Provider-Name", 64, required=True)
    iface = str(raw.get("iface") or "").strip().lower()
    if not IFACE_RE.fullmatch(iface) or iface == "lo":
        raise MultiwanError(f"Ungueltiges WAN-Interface {raw.get('iface')!r}")
    if interfaces is not None and iface not in interfaces:
        raise MultiwanError(f"Interface {iface!r} ist nicht vorhanden")
    gateway_raw = str(raw.get("gateway") or "").strip()
    gateway = ""
    if gateway_raw:
        try:
            gateway = str(ipaddress.ip_address(gateway_raw))
        except ValueError as exc:
            raise MultiwanError(f"Gateway muss eine IPv4-Adresse sein: {gateway_raw!r}") from exc
        if ipaddress.ip_address(gateway).version != 4:
            raise MultiwanError("Gateway muss eine IPv4-Adresse sein")
    probe_type = str(raw.get("probe_type") or "ping").strip().lower()
    if probe_type not in PROBE_TYPES:
        raise MultiwanError("Probe-Typ muss ping, tcp oder none sein")
    probe_host = ""
    probe_host_raw = str(raw.get("probe_host") or "").strip()
    if probe_host_raw or probe_type == "tcp":
        try:
            probe_host = diagnostics.clean_host(probe_host_raw, "Probe-Host")
        except diagnostics.DiagnosticsError as exc:
            raise MultiwanError(str(exc)) from exc
    if probe_type == "tcp":
        probe_port = _int(raw.get("probe_port"), "Probe-Port", None, 1, 65535)
    else:
        probe_port = _int(raw.get("probe_port"), "Probe-Port", 53, 1, 65535)
    table_id = _int(raw.get("table_id"), "Routing-Tabelle", 100 + int(index), 100, 1000)
    return {
        "id": ident,
        "name": name,
        "iface": iface,
        "enabled": _bool(raw.get("enabled"), True),
        "priority": _int(raw.get("priority"), "Prioritaet", int(index) + 1, 1, 100),
        "weight": _int(raw.get("weight"), "Gewicht", 1, 1, 10),
        "gateway": gateway,
        "probe_type": probe_type,
        "probe_host": probe_host,
        "probe_port": probe_port,
        "probe_interval_s": _int(raw.get("probe_interval_s"), "Probe-Intervall", 30, 10, 3600),
        "probe_timeout_ms": _int(raw.get("probe_timeout_ms"), "Probe-Timeout", 1000, 100, 5000),
        "table_id": table_id,
    }


def default_state() -> dict:
    return {"version": 1, "mode": "failover", "providers": []}


def normalize_state(raw: object, interfaces: list[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise MultiwanError("Multi-WAN-State ist korrupt")
    mode = str(raw.get("mode") or "failover").strip().lower()
    if mode not in MODES:
        raise MultiwanError("Modus muss failover oder balance sein")
    raw_providers = raw.get("providers")
    if raw_providers is None:
        raw_providers = []
    if not isinstance(raw_providers, list):
        raise MultiwanError("providers muss eine Liste sein")
    if len(raw_providers) > MAX_PROVIDERS:
        raise MultiwanError(f"Hoechstens {MAX_PROVIDERS} Provider erlaubt")
    providers: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    ifaces: set[str] = set()
    tables: set[int] = set()
    for index, item in enumerate(raw_providers):
        provider = normalize_provider(item, interfaces, index)
        if provider["id"] in ids:
            raise MultiwanError(f"Doppelte Provider-ID {provider['id']}")
        if provider["name"].casefold() in names:
            raise MultiwanError(f"Doppelter Provider-Name {provider['name']!r}")
        if provider["iface"] in ifaces:
            raise MultiwanError(f"Interface {provider['iface']} wird mehrfach verwendet")
        if provider["table_id"] in tables:
            raise MultiwanError(f"Routing-Tabelle {provider['table_id']} wird mehrfach verwendet")
        ids.add(provider["id"]); names.add(provider["name"].casefold())
        ifaces.add(provider["iface"]); tables.add(provider["table_id"])
        providers.append(provider)
    providers.sort(key=lambda p: (p["priority"], p["table_id"], p["name"].casefold()))
    return {"version": 1, "mode": mode, "providers": providers}


def enabled_providers(state: dict) -> list[dict]:
    return [p for p in state.get("providers") or [] if p.get("enabled", True)]


def effective_providers(state: dict, healthy_ids: set[str] | None = None) -> list[dict]:
    candidates = enabled_providers(state)
    if healthy_ids is not None:
        healthy = [p for p in candidates if p["id"] in healthy_ids]
        if healthy:
            candidates = healthy
    if not candidates:
        return []
    if state.get("mode") == "balance" and len(candidates) > 1:
        return candidates
    return candidates[:1]


def selection_signature(state: dict, healthy_ids: set[str] | None) -> tuple:
    active = effective_providers(state, healthy_ids)
    return (
        str(state.get("mode") or "failover"),
        tuple(
            (
                p["id"], p["iface"], int(p.get("table_id") or 0), int(p.get("weight") or 1),
                str(p.get("gateway") or ""),
            )
            for p in active
        ),
        tuple(sorted(healthy_ids or ())),
    )


def render_apply_script(
    state: dict,
    healthier_ids: set[str] | None,
    source_ifaces: list[str],
    ipsec_pool: str = "10.20.0.0/24",
    extra_exempt_nets: object = None,
) -> str:
    active = effective_providers(state, healthier_ids)
    providers = enabled_providers(state)
    lines = [
        "#!/bin/bash",
        "# scutarius managed multi-WAN script - GENERATED by scutarius (multiwan.py)",
        "# Manual edits are overwritten.",
        "set -u",
        "",
        "cleanup_table() {",
        "  local tid=\"$1\";",
        "  ip route flush table \"$tid\" 2>/dev/null || true;",
        "  while ip rule del table \"$tid\" 2>/dev/null; do :; done;",
        "}",
        "",
    ]
    # Cleanup all provider tables first (including tables of providers that
    # were deleted since the last apply: ids 100-107 are reserved).
    cleanup_ids = sorted(set(range(100, 108)) | {int(p["table_id"]) for p in providers})
    for tid in cleanup_ids:
        lines.append(f"cleanup_table {tid}")
    if active:
        lines.append("")
        for provider in active:
            iface = provider["iface"]
            tid = int(provider["table_id"])
            gw = str(provider.get("gateway") or "")
            lines += [
                f"# Provider {provider['name']} ({iface}, table {tid})",
                f"src=$(ip -4 -o addr show dev {shlex.quote(iface)} scope global primary 2>/dev/null | awk '{{print $4}}' | head -1 | cut -d/ -f1)",
                f"subnet=$(ip -4 -o route show dev {shlex.quote(iface)} scope link 2>/dev/null | awk '{{print $1}}' | head -1)",
                f"gw={shlex.quote(gw)}",
                'if [ -z "$gw" ]; then gw=$(ip route show default dev ' + shlex.quote(iface) + ' 2>/dev/null | awk \'{for(i=1;i<=NF;i++) if($i=="via") print $(i+1)}\' | head -1); fi',
                'if [ -n "$src" ]; then',
                f"  if [ -n \"$gw\" ]; then ip route add default via \"$gw\" dev {shlex.quote(iface)} table {tid} src \"$src\" metric 100 2>/dev/null || true; else ip route add default dev {shlex.quote(iface)} table {tid} src \"$src\" metric 100 2>/dev/null || true; fi",
                '  [ -n "$subnet" ] && ip route add "$subnet" dev ' + shlex.quote(iface) + f' scope link table {tid} src "$src" 2>/dev/null || true',
                f"  ip rule add from \"$src\" table {tid} priority $((1000 + {int(provider['table_id'])})) 2>/dev/null || true",
                f"  ip rule add fwmark {tid} table {tid} priority $((2000 + {int(provider['table_id'])})) 2>/dev/null || true",
                "fi",
                "",
            ]
    # widen cleanup for tables of now-disabled providers handled by cleanup above.
    lines += [
        "nft delete table inet fw_multiwan 2>/dev/null || true",
        "nft add table inet fw_multiwan",
        "nft add chain inet fw_multiwan prerouting '{ type filter hook prerouting priority -150; policy accept; }'",
        "nft add chain inet fw_multiwan postrouting '{ type nat hook postrouting priority srcnat; policy accept; }'",
    ]
    if active:
        ifaces_quoted = ", ".join(shlex.quote(s) for s in source_ifaces)
        first = active[0]
        is_balance = len(active) > 1 and state.get("mode") == "balance"
        if not is_balance:
            lines.append(f"nft add rule inet fw_multiwan prerouting iifname {{ {ifaces_quoted} }} ct state new meta mark set {int(first['table_id'])}")
        if is_balance:
            total = sum(int(p.get("weight") or 1) for p in active)
            cumulative = 0
            for provider in active[:-1]:
                cumulative += int(provider.get("weight") or 1)
                threshold = int(cumulative * 4294967295 / total)
                lines.append(
                    f"nft add rule inet fw_multiwan prerouting iifname {{ {ifaces_quoted} }} ct state new meta random '<=' {threshold} meta mark set {int(provider['table_id'])}"
                )
            last = active[-1]
            lines.append(f"nft add rule inet fw_multiwan prerouting iifname {{ {ifaces_quoted} }} ct state new meta mark set {int(last['table_id'])}")
        lines.append("nft add rule inet fw_multiwan prerouting ct mark != 0 meta mark set ct mark")
        lines.append("nft add rule inet fw_multiwan prerouting ct mark set meta mark")
        pool = str(ipsec_pool or "10.20.0.0/24")
        try:
            pool_net = str(ipaddress.ip_network(pool, strict=False))
        except ValueError:
            pool_net = "10.20.0.0/24"
        exempt_targets = [pool_net]
        if isinstance(extra_exempt_nets, (list, tuple)):
            for item in extra_exempt_nets:
                try:
                    net = ipaddress.ip_network(str(item), strict=False)
                except ValueError:
                    continue
                if net.version != 4 or net.prefixlen == 0:
                    continue
                text = str(net)
                if text not in exempt_targets:
                    exempt_targets.append(text)
        if len(exempt_targets) == 1:
            exempt_expr = f"ip daddr != {exempt_targets[0]}"
        else:
            exempt_expr = "ip daddr != { " + ", ".join(exempt_targets) + " }"
        for provider in active:
            lines.append(
                f"nft add rule inet fw_multiwan postrouting oifname {shlex.quote(provider['iface'])} {exempt_expr} masquerade"
            )
    lines += ["", "exit 0", ""]
    return "\n".join(lines)


def summary(state: dict) -> dict:
    providers = state.get("providers") or []
    return {
        "mode": state.get("mode", "failover"),
        "providers": len(providers),
        "enabled": sum(1 for p in providers if p.get("enabled", True)),
    }
