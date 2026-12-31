"""Suricata IDS/IPS state, custom rule management and rendering for fw01.

State file: /etc/scutarius/suricata.json (version 1):
  * mode: "ips" (inline NFQUEUE 0) or "ids" (AF_PACKET, alert-only)
  * ids_interface: capture interface used in IDS mode
  * rules: custom rules (structured fields rendered to Suricata rule syntax)

The root helper validates rules with ``suricata -T -S <candidate>``, checks
SID collisions with the base ruleset, writes the custom rule file, ensures
/etc/suricata/suricata.yaml loads it, writes the systemd override for the
selected mode and coordinates nftables (NFQUEUE chain only in IPS mode).
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import uuid
from pathlib import Path

SURICATA_STATE_FILE = "/etc/scutarius/suricata.json"
SURICATA_YAML = "/etc/suricata/suricata.yaml"
SURICATA_RULES_BASE = "/var/lib/suricata/rules/suricata.rules"
DISABLE_CONF_FILE = "/etc/suricata/disable.conf"
CUSTOM_RULES_FILE = "/etc/suricata/rules/scutarius-custom.rules"
OVERRIDE_FILE = "/etc/systemd/system/suricata.service.d/override.conf"
SERVICE_UNIT_FILE = "/etc/systemd/system/suricata.service"
DROP_CONF_FILE = "/etc/suricata/drop.conf"
SURICATA_BIN = "/usr/bin/suricata"

STATE_VERSION = 3
SID_MIN = 1000000
SID_MAX = 1999999
MAX_RULES = 500
MAX_DISABLED_SIDS = 5000

MODES = ("ips", "ids")
ACTIONS = ("alert", "drop", "reject", "pass")
DIRECTIONS = ("->", "<>")
PROTOS = (
    "ip",
    "tcp",
    "udp",
    "icmp",
    "http",
    "dns",
    "tls",
    "ssh",
    "smtp",
    "ftp",
    "smb",
    "dcerpc",
    "nfs",
    "ike",
    "krb5",
    "ntp",
    "dhcp",
    "quic",
    "mqtt",
    "pgsql",
    "rfb",
    "sip",
    "snmp",
    "tftp",
    "websocket",
    "dnp3",
    "modbus",
    "enip",
)
IFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
ALL_INTERFACES = "all"
RULE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
OPTION_FORBIDDEN_RE = re.compile(r"(?i)(?:^|;)\s*(?:sid|rev|msg)\s*:")
CATEGORY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _+.,()/-]{0,63}$")
MSG_RE = re.compile(r'msg:"([^"]*)"')


class SuricataError(ValueError):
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
            raise SuricataError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise SuricataError(f"{what} ist ungueltig")
        try:
            text = str(value).strip()
            if not re.fullmatch(r"-?\d+", text):
                raise ValueError(text)
            number = int(text)
        except (TypeError, ValueError) as exc:
            raise SuricataError(f"{what} ist ungueltig: {value!r}") from exc
    if minimum is not None and number < minimum:
        raise SuricataError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise SuricataError(f"{what} darf hoechstens {maximum} sein")
    return number


def default_state(ids_interface: str = "wan0") -> dict:
    iface = str(ids_interface or "wan0").strip().lower()
    if not IFACE_RE.fullmatch(iface) or iface == "lo":
        iface = "wan0"
    return {
        "version": STATE_VERSION,
        "mode": "ips",
        "ids_interface": iface,
        "rules": [],
        "disabled_sids": [],
        "drop_categories": [],
    }


def normalize_category(value: object) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        raise SuricataError("Drop-Kategorie darf nicht leer sein")
    if not CATEGORY_RE.fullmatch(text):
        raise SuricataError(f"Ungueltige Drop-Kategorie {value!r}")
    return text


def normalize_network(value: object, what: str) -> str:
    text = str(value or "any").strip()
    if not text:
        text = "any"
    low = text.lower()
    if low == "any":
        return "any"
    upper = text.upper()
    if upper in ("$HOME_NET", "$EXTERNAL_NET"):
        return upper
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise SuricataError(
            f"{what} muss 'any', $HOME_NET, $EXTERNAL_NET oder ein IPv4/IPv6-Netz sein: {value!r}"
        ) from exc
    return str(network)


def normalize_port(value: object, what: str) -> str:
    text = str(value or "any").strip()
    if not text:
        text = "any"
    if text.lower() == "any":
        return "any"
    single = re.fullmatch(r"(\d{1,5})", text)
    rng = re.fullmatch(r"(\d{1,5})-(\d{1,5})", text)
    if single:
        port = int(single.group(1))
        if 1 <= port <= 65535:
            return str(port)
    elif rng:
        low, high = int(rng.group(1)), int(rng.group(2))
        if 1 <= low <= high <= 65535:
            return f"{low}-{high}"
    raise SuricataError(f"{what} muss 'any', ein Port (1-65535) oder Range a-b sein: {value!r}")


def normalize_message(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise SuricataError("Meldung (msg) fehlt")
    if len(text) > 160:
        raise SuricataError("Meldung (msg) darf hoechstens 160 Zeichen haben")
    if any(ord(ch) < 32 or ch == 127 for ch in text):
        raise SuricataError("Meldung (msg) enthaelt Steuerzeichen")
    if any(ch in text for ch in '"\\;'):
        raise SuricataError('Meldung (msg) darf keine Anfuehrungszeichen, Backslashes oder Semikolons enthalten')
    return text


def normalize_options(value: object) -> str:
    text = str(value or "").strip()
    if len(text) > 1000:
        raise SuricataError("Optionen sind zu lang (max. 1000 Zeichen)")
    if any(ord(ch) < 32 or ch == 127 for ch in text):
        raise SuricataError("Optionen duerfen keine Steuerzeichen/Zeilenumbrueche enthalten")
    if OPTION_FORBIDDEN_RE.search(text):
        raise SuricataError(
            "Optionen duerfen kein eigenes sid/rev/msg enthalten (wird automatisch ergaenzt)"
        )
    stripped = text.rstrip(";").strip()
    return stripped + ";" if stripped else ""


def normalize_rule(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise SuricataError("Regel ist korrupt")
    ident = str(raw.get("id") or "").strip() or uuid.uuid4().hex[:12]
    if not RULE_ID_RE.fullmatch(ident):
        raise SuricataError("Ungueltige Regel-ID")
    action = str(raw.get("action") or "alert").strip().lower()
    if action not in ACTIONS:
        raise SuricataError("Aktion muss alert, drop, reject oder pass sein")
    proto = str(raw.get("proto") or "ip").strip().lower()
    if proto not in PROTOS:
        raise SuricataError(f"Ungueltiges Protokoll {proto!r}")
    src = normalize_network(raw.get("src"), "Quelle")
    sport = normalize_port(raw.get("sport"), "Quellport")
    direction = str(raw.get("direction") or "->").strip()
    if direction not in DIRECTIONS:
        raise SuricataError("Richtung muss -> oder <> sein")
    dst = normalize_network(raw.get("dst"), "Ziel")
    dport = normalize_port(raw.get("dport"), "Zielport")
    msg = normalize_message(raw.get("msg"))
    options = normalize_options(raw.get("options"))
    sid = _int(raw.get("sid"), "SID", minimum=SID_MIN, maximum=SID_MAX)
    rev = _int(raw.get("rev"), "Revision", 1, 1, 65535)
    return {
        "id": ident,
        "action": action,
        "proto": proto,
        "src": src,
        "sport": sport,
        "direction": direction,
        "dst": dst,
        "dport": dport,
        "msg": msg,
        "options": options,
        "sid": sid,
        "rev": rev,
        "enabled": _bool(raw.get("enabled"), True),
    }


def _clean_note(value: object) -> str:
    text = re.sub(r"[ \t]+", " ", str(value or "")).strip()
    if len(text) > 160:
        raise SuricataError("Notiz darf hoechstens 160 Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise SuricataError("Notiz enthaelt Steuerzeichen")
    return text


def normalize_disabled_entry(raw: object) -> dict:
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = {"sid": raw}
    if not isinstance(raw, dict):
        raise SuricataError("SID-Disable-Eintrag ist korrupt")
    sid = _int(raw.get("sid"), "SID", minimum=1, maximum=4294967295)
    note = _clean_note(raw.get("note"))
    created_at = _int(
        raw.get("created_at"), "Erstellungszeit", 0, 0, 4294967295
    )
    return {"sid": sid, "note": note, "created_at": created_at}


def normalize_state(raw: object, interface_names: list[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise SuricataError("Suricata-Zustand ist korrupt")
    mode = str(raw.get("mode") or "ips").strip().lower()
    if mode not in MODES:
        raise SuricataError("Modus muss ips oder ids sein")
    allowed: list[str] | None = None
    if interface_names is not None:
        allowed = [
            str(name).strip().lower()
            for name in interface_names
            if str(name).strip() and str(name).strip().lower() != "lo"
            and IFACE_RE.fullmatch(str(name).strip().lower())
        ]
    iface_raw = str(raw.get("ids_interface") or "").strip().lower()
    if not iface_raw:
        if allowed:
            iface_raw = "wan0" if "wan0" in allowed else allowed[0]
        else:
            iface_raw = "wan0"
    if iface_raw != ALL_INTERFACES and (
        not IFACE_RE.fullmatch(iface_raw) or iface_raw == "lo"
    ):
        raise SuricataError(f"Ungueltiges IDS-Interface {iface_raw!r}")
    if allowed is not None and iface_raw != ALL_INTERFACES and iface_raw not in allowed:
        if mode == "ids":
            raise SuricataError(
                f"IDS-Interface {iface_raw!r} ist nicht konfiguriert"
            )
        # The IDS capture interface is inactive in IPS mode. Fresh-install
        # states written with the legacy default "wan0" (or an interface that
        # was renamed later) must not block firewall/Suricata apply in IPS
        # mode: fall back to a known interface, preferring wan0 if present.
        iface_raw = (
            "wan0"
            if "wan0" in (allowed or [])
            else (allowed[0] if allowed else "wan0")
        )
    raw_rules = raw.get("rules") or []
    if not isinstance(raw_rules, list):
        raise SuricataError("Suricata-Regeln muessen eine Liste sein")
    if len(raw_rules) > MAX_RULES:
        raise SuricataError(f"Hoechstens {MAX_RULES} Custom-Regeln erlaubt")
    rules: list[dict] = []
    ids_seen: set[str] = set()
    sids_seen: set[int] = set()
    for item in raw_rules:
        rule = normalize_rule(item)
        if rule["id"] in ids_seen:
            raise SuricataError(f"Doppelte Regel-ID {rule['id']}")
        ids_seen.add(rule["id"])
        if rule["sid"] in sids_seen:
            raise SuricataError(f"Doppelte SID {rule['sid']}")
        sids_seen.add(rule["sid"])
        rules.append(rule)
    raw_disabled = raw.get("disabled_sids") or []
    if not isinstance(raw_disabled, list):
        raise SuricataError("disabled_sids muss eine Liste sein")
    if len(raw_disabled) > MAX_DISABLED_SIDS:
        raise SuricataError(f"Hoechstens {MAX_DISABLED_SIDS} deaktivierte SIDs erlaubt")
    disabled: list[dict] = []
    disabled_seen: set[int] = set()
    for item in raw_disabled:
        entry = normalize_disabled_entry(item)
        if entry["sid"] in disabled_seen:
            raise SuricataError(f"SID {entry['sid']} ist doppelt deaktiviert")
        if entry["sid"] in sids_seen:
            raise SuricataError(
                f"SID {entry['sid']} ist eine Custom-Regel und wird ueber deren Aktiv-Schalter gesteuert"
            )
        disabled_seen.add(entry["sid"])
        disabled.append(entry)
    disabled.sort(key=lambda item: item["sid"])
    raw_drop = raw.get("drop_categories") or []
    if not isinstance(raw_drop, list):
        raise SuricataError("drop_categories muss eine Liste sein")
    if len(raw_drop) > 200:
        raise SuricataError("Hoechstens 200 Drop-Kategorien erlaubt")
    drop_categories: list[str] = []
    for item in raw_drop:
        category = normalize_category(item)
        if category in drop_categories:
            raise SuricataError(f"Doppelte Drop-Kategorie {category!r}")
        drop_categories.append(category)
    drop_categories.sort()
    return {
        "version": STATE_VERSION,
        "mode": mode,
        "ids_interface": iface_raw,
        "rules": rules,
        "disabled_sids": disabled,
        "drop_categories": drop_categories,
    }


def suggest_sid(state: dict) -> int:
    used = {int(rule.get("sid", 0)) for rule in state.get("rules") or [] if isinstance(rule, dict)}
    candidate = max(used, default=SID_MIN - 1) + 1
    if candidate <= SID_MAX:
        return candidate
    for candidate in range(SID_MIN, SID_MAX + 1):
        if candidate not in used:
            return candidate
    return SID_MAX


def render_rule_line(rule: dict) -> str:
    parts = [
        rule["action"],
        rule["proto"],
        rule["src"],
        rule["sport"],
        rule["direction"],
        rule["dst"],
        rule["dport"],
    ]
    inner = f'msg:"{rule["msg"]}";'
    options = str(rule.get("options") or "").strip()
    if options:
        inner += " " + options.rstrip(";") + ";"
    inner += f' sid:{int(rule["sid"])}; rev:{int(rule.get("rev", 1))};'
    return " ".join(parts) + f" ({inner})"


def render_custom_rules(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 Suricata custom rules - GENERATED by scutarius (Phase 6)",
        "# Source: /etc/scutarius/suricata.json - manual edits are overwritten.",
        "# ============================================================================",
    ]
    enabled = [rule for rule in state.get("rules") or [] if rule.get("enabled", True)]
    if not enabled:
        lines.append("# (keine aktiven Custom-Regeln)")
    for rule in enabled:
        lines.append(render_rule_line(rule))
    return "\n".join(lines) + "\n"


def ensure_custom_rule_file(yaml_text: str, path: str = CUSTOM_RULES_FILE) -> str:
    """Ensure yaml's top-level rule-files list contains ``path``."""
    lines = yaml_text.splitlines()
    idx = next(
        (i for i, line in enumerate(lines) if re.match(r"^rule-files\s*:\s*(#.*)?$", line)),
        None,
    )
    if idx is None:
        return yaml_text.rstrip("\n") + f"\n\nrule-files:\n  - {path}\n"
    last_item = idx
    j = idx + 1
    while j < len(lines):
        line = lines[j]
        stripped = line.strip()
        if not stripped:
            j += 1
            continue
        if not (line.startswith(" ") or line.startswith("\t")):
            break
        if stripped.startswith("-"):
            last_item = j
            if stripped[1:].strip() == path:
                return yaml_text
        j += 1
    lines.insert(last_item + 1, f"  - {path}")
    result = "\n".join(lines)
    if yaml_text.endswith("\n"):
        result += "\n"
    return result


# ---------------------------------------------------------------------------
# Dynamic HOME_NET (interfaces + VPN pools)
# ---------------------------------------------------------------------------
def _home_network(value: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse a usable local network; wildcards and special ranges are ignored."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.prefixlen == 0:
        return None
    if (
        network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or network.is_unspecified
    ):
        return None
    return network


def normalize_home_networks(values: object) -> list[str]:
    """Canonicalise, deduplicate, collapse contained nets and sort deterministically."""
    if not isinstance(values, (list, tuple, set)):
        return []
    parsed: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
    for value in values:
        network = _home_network(value)
        if network is not None:
            parsed.setdefault(str(network), network)
    ordered = sorted(
        parsed.values(),
        key=lambda net: (net.version, int(net.network_address), net.prefixlen),
    )
    kept: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for network in ordered:
        if any(
            network.version == other.version and network.subnet_of(other)
            for other in kept
        ):
            continue
        kept.append(network)
    return [str(network) for network in kept]


def collect_home_networks(
    interfaces_state: object = None,
    cfg: object = None,
    wireguard_state: object = None,
    openconnect_state: object = None,
    openconnect_groups: object = None,
    openvpn_state: object = None,
    ipsec_state: object = None,
) -> list[str]:
    """Derive Suricata HOME_NET from configured internal networks.

    Sources:
      * all non-WAN L3 interfaces from interfaces.json (IPv4 + IPv6; bridge
        members and bond slaves excluded), falling back to cfg.lan_net only
        while no adopted interface state exists,
      * enabled WireGuard interface subnets,
      * enabled OpenConnect global/group pools,
      * enabled OpenVPN user-VPN/S2S pools and S2S local networks,
      * enabled IPsec local traffic selectors (never remote_ts).

    Remote partner networks, wildcard routes and link-local/loopback ranges
    are never added to HOME_NET.
    """
    networks: list[str] = []

    def add(value: object) -> None:
        text = str(value or "").strip()
        if text:
            networks.append(text)

    if isinstance(interfaces_state, dict) and interfaces_state.get("adopted"):
        items = [
            item
            for item in (interfaces_state.get("interfaces") or [])
            if isinstance(item, dict)
        ]
        enslaved: set[str] = set()
        for item in items:
            kind = str(item.get("kind") or "").strip().lower()
            if kind == "bridge":
                for member in item.get("members") or []:
                    name = str(member or "").strip().lower()
                    if name:
                        enslaved.add(name)
            elif kind == "bond":
                for slave in item.get("slaves") or []:
                    name = str(slave or "").strip().lower()
                    if name:
                        enslaved.add(name)
        for item in items:
            name = str(item.get("name") or "").strip().lower()
            zone = str(item.get("zone") or "").strip().lower()
            if not name or name in enslaved or zone == "wan":
                continue
            for address in item.get("addresses") or []:
                try:
                    parsed = ipaddress.ip_interface(str(address).strip())
                except ValueError:
                    continue
                add(parsed.network)
    elif isinstance(cfg, dict) and cfg.get("lan_net"):
        add(cfg.get("lan_net"))

    if isinstance(wireguard_state, dict):
        for item in wireguard_state.get("interfaces") or []:
            if isinstance(item, dict) and _bool(item.get("enabled"), True):
                add(item.get("network"))

    if isinstance(openconnect_state, dict) and _bool(
        openconnect_state.get("enabled"), True
    ):
        add(openconnect_state.get("network"))
        add(openconnect_state.get("ipv6_network"))
        groups = (
            openconnect_groups.get("groups")
            if isinstance(openconnect_groups, dict)
            else []
        )
        for group in groups or []:
            if isinstance(group, dict):
                add(group.get("network"))
                add(group.get("ipv6_network"))

    if isinstance(openvpn_state, dict):
        user_vpn = openvpn_state.get("user_vpn")
        if isinstance(user_vpn, dict) and _bool(user_vpn.get("enabled"), False):
            add(user_vpn.get("network"))
            add(user_vpn.get("ipv6_network"))
        s2s = openvpn_state.get("s2s")
        if isinstance(s2s, dict) and _bool(s2s.get("enabled"), False):
            add(s2s.get("network"))
            add(s2s.get("ipv6_network"))
            for network in s2s.get("local_networks") or []:
                add(network)

    if isinstance(ipsec_state, dict):
        for conn in ipsec_state.get("connections") or []:
            if isinstance(conn, dict) and _bool(conn.get("enabled"), False):
                for network in conn.get("local_ts") or []:
                    add(network)

    return normalize_home_networks(networks)


def update_home_net(yaml_text: str, networks: object) -> str:
    """Set the active HOME_NET variable in suricata.yaml (idempotent)."""
    normalized = normalize_home_networks(networks)
    if not normalized:
        return yaml_text
    value = ",".join(normalized)
    lines = yaml_text.splitlines()
    found = False
    changed = False
    active = re.compile(r"^([ \t]*)HOME_NET[ \t]*:")
    for index, line in enumerate(lines):
        match = active.match(line)
        if not match:
            continue
        found = True
        new_line = f'{match.group(1)}HOME_NET: "[{value}]"'
        if line != new_line:
            lines[index] = new_line
            changed = True
    if not found:
        inserted = False
        for index, line in enumerate(lines):
            match = re.match(r"^([ \t]*)address-groups[ \t]*:\s*(?:#.*)?$", line)
            if not match:
                continue
            base_indent = len(match.group(1))
            child_indent = " " * (base_indent + 2)
            for sibling in lines[index + 1 :]:
                if not sibling.strip() or sibling.lstrip().startswith("#"):
                    continue
                indent = len(sibling) - len(sibling.lstrip(" \t"))
                if indent <= base_indent:
                    break
                child_indent = sibling[:indent]
                break
            lines.insert(index + 1, f'{child_indent}HOME_NET: "[{value}]"')
            inserted = True
            break
        if not inserted:
            for index, line in enumerate(lines):
                if re.match(r"^vars[ \t]*:\s*(?:#.*)?$", line):
                    lines.insert(
                        index + 1,
                        f'  address-groups:\n    HOME_NET: "[{value}]"',
                    )
                    inserted = True
                    break
        if not inserted:
            if lines and lines[-1].strip():
                lines.append("")
            lines.extend(["vars:", "  address-groups:", f'    HOME_NET: "[{value}]"'])
        changed = True
    if not changed:
        return yaml_text
    result = "\n".join(lines)
    if yaml_text.endswith("\n"):
        result += "\n"
    return result


def parse_home_net(yaml_text: str) -> list[str]:
    """Return the active HOME_NET list from suricata.yaml in canonical form."""
    for line in yaml_text.splitlines():
        match = re.match(r"^[ \t]*HOME_NET[ \t]*:\s*(.*)$", line)
        if not match:
            continue
        value = match.group(1).strip()
        if value.startswith('"'):
            end = value.find('"', 1)
            value = value[1:end] if end >= 0 else value[1:]
        elif value.startswith("'"):
            end = value.find("'", 1)
            value = value[1:end] if end >= 0 else value[1:]
        else:
            value = value.split("#", 1)[0].strip()
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]
        parts = [part.strip() for part in value.split(",") if part.strip()]
        return normalize_home_networks(parts)
    return []


def normalize_capture_interfaces(names: object) -> list[str]:
    """Return sorted, unique, usable system interface names for AF_PACKET."""
    if not isinstance(names, (list, tuple, set)):
        return []
    result: list[str] = []
    for value in names:
        name = str(value or "").strip().lower()
        if not name or name == "lo" or name == ALL_INTERFACES:
            continue
        if not IFACE_RE.fullmatch(name):
            continue
        if name not in result:
            result.append(name)
    return sorted(result)


def live_capture_interfaces() -> list[str]:
    """Return current non-loopback, non-bridge/bond-slave interfaces."""
    names: list[str] = []
    try:
        names = [name for _index, name in socket.if_nameindex()]
    except OSError:
        try:
            names = [path.name for path in Path("/sys/class/net").iterdir()]
        except OSError:
            names = []
    sys_net = Path("/sys/class/net")
    filtered: list[str] = []
    for name in normalize_capture_interfaces(names):
        if (sys_net / name / "master").exists():
            continue
        filtered.append(name)
    return filtered


def normalize_bpf_filter(value: object) -> str:
    """Validate a simple AF_PACKET BPF capture filter string."""
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        return ""
    if (
        len(text) > 240
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in text)
        or any(ch in text for ch in '"\\')
    ):
        raise SuricataError("Ungueltiger BPF-Filter")
    return text


def _render_af_packet_block(interfaces: list[str], bpf_filter: str = "") -> list[str]:
    lines = ["af-packet:"]
    filter_text = normalize_bpf_filter(bpf_filter)
    for index, name in enumerate(interfaces):
        lines.extend(
            [
                f"  - interface: {name}",
                "    cluster-type: cluster_flow",
                f"    cluster-id: {99 + index}",
                "    defrag: yes",
            ]
        )
        if filter_text:
            lines.append(f'    bpf-filter: "{filter_text}"')
    return lines


def update_af_packet(
    yaml_text: str, interfaces: object, bpf_filter: object = ""
) -> str:
    """Replace suricata.yaml's af-packet list with the given live interfaces."""
    normalized = normalize_capture_interfaces(interfaces)
    if not normalized:
        return yaml_text
    block = _render_af_packet_block(normalized, str(bpf_filter or ""))
    lines = yaml_text.splitlines()
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if re.match(r"^af-packet[ \t]*:\s*(?:#.*)?$", line)
        ),
        None,
    )
    if start is None:
        insert_at = next(
            (
                index
                for index, line in enumerate(lines)
                if re.match(r"^[A-Za-z0-9_.-]+[ \t]*:", line)
                and not line.startswith("af-packet")
            ),
            len(lines),
        )
        # Prefer placing the block before outputs/capture later sections.
        out_index = next(
            (
                index
                for index, line in enumerate(lines)
                if re.match(r"^outputs[ \t]*:", line)
            ),
            None,
        )
        insert_at = out_index if out_index is not None else insert_at
        prefix = lines[:insert_at]
        suffix = lines[insert_at:]
        if prefix and prefix[-1].strip():
            prefix = prefix + [""]
        new_lines = prefix + block + ([""] + suffix if suffix else [])
    else:
        end = len(lines)
        for index in range(start + 1, len(lines)):
            line = lines[index]
            if not line.strip():
                continue
            if line.startswith((" ", "\t", "#")):
                continue
            end = index
            break
        trailing = [""] if end < len(lines) else []
        new_lines = lines[:start] + block + trailing + lines[end:]
    result = "\n".join(new_lines)
    if yaml_text.endswith("\n"):
        result += "\n"
    return result


def parse_af_packet_bpf_filter(yaml_text: str) -> str:
    """Return the bpf-filter configured in suricata.yaml's af-packet section."""
    lines = yaml_text.splitlines()
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if re.match(r"^af-packet[ \t]*:\s*(?:#.*)?$", line)
        ),
        None,
    )
    if start is None:
        return ""
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith((" ", "\t", "#")):
            break
        match = re.match(
            r'^[ \t]*(?:-[ \t]*)?bpf-filter[ \t]*:[ \t]*"([^"]*)"[ \t]*(?:#.*)?$',
            line,
        )
        if match:
            return match.group(1)
    return ""


def parse_af_packet_interfaces(yaml_text: str) -> list[str]:
    """Return interface names configured in suricata.yaml's af-packet section."""
    lines = yaml_text.splitlines()
    start = next(
        (
            index
            for index, line in enumerate(lines)
            if re.match(r"^af-packet[ \t]*:\s*(?:#.*)?$", line)
        ),
        None,
    )
    if start is None:
        return []
    found: list[str] = []
    for line in lines[start + 1 :]:
        if line.strip() and not line.startswith((" ", "\t", "#")):
            break
        match = re.match(
            r"^[ \t]*(?:-[ \t]*)?interface[ \t]*:[ \t]*([a-z0-9][a-z0-9_.-]{0,14})[ \t]*(?:#.*)?$",
            line,
        )
        if match and match.group(1) != "default":
            found.append(match.group(1))
    return normalize_capture_interfaces(found)


def _systemd_exec_start(mode: str, ids_interface: str) -> str:
    if mode == "ids":
        iface = str(ids_interface or "").strip().lower()
        if iface == ALL_INTERFACES:
            return (
                "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml "
                "--af-packet"
            )
        if not IFACE_RE.fullmatch(iface) or iface == "lo":
            raise SuricataError(f"Ungueltiges IDS-Interface {ids_interface!r}")
        return (
            f"ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml "
            f"--af-packet={iface}"
        )
    if mode == "ips":
        return "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0"
    raise SuricataError("Modus muss ips oder ids sein")


def render_systemd_unit(mode: str, ids_interface: str) -> str:
    """Render the local suricata.service unit (avoids vendor /var/run warning)."""
    exec_start = _systemd_exec_start(mode, ids_interface)
    return (
        "# /etc/systemd/system/suricata.service\n"
        "# GENERATED by scutarius (Phase 45)\n"
        "# Local unit overriding Ubuntu's vendor suricata.service: it uses\n"
        "# Type=notify plus \"-D\" (rejected by Suricata 8) and a legacy\n"
        "# PID-file path that makes systemd log a warning on every\n"
        "# daemon-reload. Run Suricata in the foreground without PIDFile.\n"
        "[Unit]\n"
        "Description=Suricata IDS/IDP daemon\n"
        "After=network.target network-online.target\n"
        "Requires=network-online.target\n"
        "Documentation=man:suricata(8) man:suricatasc(8)\n"
        "Documentation=https://suricata.io/documentation/\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=\n"
        f"{exec_start}\n"
        "ExecReload=/usr/bin/suricatasc -c reload-rules\n"
        "Restart=on-failure\n"
        "ProtectSystem=full\n"
        "ProtectHome=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def render_systemd_override(mode: str, ids_interface: str) -> str:
    exec_start = _systemd_exec_start(mode, ids_interface)
    return (
        "# /etc/systemd/system/suricata.service.d/override.conf\n"
        "# GENERATED by scutarius (Phase 6)\n"
        "[Unit]\n"
        "# Override for the packaged suricata.service: Ubuntu's unit uses Type=notify\n"
        "# plus \"-D\" (daemonize), which Suricata 8 rejects. Run it in the foreground.\n"
        "# IPS: forwarded packets are queued by nftables to NFQUEUE 0.\n"
        "# IDS: AF_PACKET capture interface, alert-only (no NFQUEUE).\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "PIDFile=\n"
        "ExecStart=\n"
        f"{exec_start}\n"
        "ExecReload=/usr/bin/suricatasc -c reload-rules\n"
        "ExecStop=\n"
    )


def base_sid_collisions(base_text: str | bytes, sids: list[int] | set[int]) -> list[int]:
    """Return custom SIDs that also exist in the base ruleset."""
    wanted = {int(sid) for sid in sids}
    if not wanted or not base_text:
        return []
    if isinstance(base_text, bytes):
        found = {int(m) for m in re.findall(rb"\bsid\s*:\s*(\d+)\s*;", base_text)}
    else:
        found = {int(m) for m in re.findall(r"\bsid\s*:\s*(\d+)\s*;", base_text)}
    return sorted(wanted & found)


# ---------------------------------------------------------------------------
# SID disable management (suricata-update disable.conf)
# ---------------------------------------------------------------------------
def render_disable_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# /etc/suricata/disable.conf - GENERATED by scutarius (SID disable management)",
        "# Source: /etc/scutarius/suricata.json - manual edits are overwritten.",
        "# Format: Suricata-Update disable-conf (one plain SID per line).",
        "# ============================================================================",
    ]
    entries = sorted(
        state.get("disabled_sids") or [], key=lambda item: int(item.get("sid", 0))
    )
    if not entries:
        lines.append("# (keine deaktivierten SIDs)")
    for entry in entries:
        sid = int(entry["sid"])
        note = str(entry.get("note") or "").strip()
        if note:
            lines.append(f"# {sid}: {note}")
        lines.append(str(sid))
    return "\n".join(lines) + "\n"


def parse_disable_sids(text: object) -> set[int]:
    sids: set[int] = set()
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^(\d+)(?:\s+#.*)?$", line)
        if match:
            sids.add(int(match.group(1)))
    return sids


def active_rule_sids(base_text: str | bytes) -> set[int]:
    """Return SIDs of non-commented alert/drop/reject/pass lines."""
    if isinstance(base_text, bytes):
        text = base_text.decode("utf-8", "replace")
    else:
        text = str(base_text or "")
    active: set[int] = set()
    for line in text.splitlines():
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        if not re.match(r"^(?:alert|drop|reject|pass)\s", stripped):
            continue
        match = re.search(r"\bsid\s*:\s*(\d+)\s*;", stripped)
        if match:
            active.add(int(match.group(1)))
    return active


def _parse_base_rule_line(line: str) -> dict | None:
    stripped = line.strip()
    match = re.match(r"^(#\s*)?(alert|drop|reject|pass)\s+(.*)$", stripped)
    if not match:
        return None
    body = match.group(3)
    sid_match = re.search(r"\bsid\s*:\s*(\d+)\s*;", body)
    if not sid_match:
        return None
    msg_match = re.search(r'\bmsg\s*:\s*"((?:\\.|[^"\\])*)"', body)
    msg = msg_match.group(1) if msg_match else ""
    msg = msg.replace('\\"', '"').replace("\\\\", "\\")
    return {
        "sid": int(sid_match.group(1)),
        "action": match.group(2),
        "msg": msg,
        "active": match.group(1) is None,
        "line": stripped[:320],
    }


def lookup_base_rules(
    sids: list[int] | set[int], path: str | Path = SURICATA_RULES_BASE
) -> dict[int, dict]:
    wanted = {int(sid) for sid in sids}
    if not wanted:
        return {}
    rules_path = Path(path)
    found: dict[int, dict] = {}
    try:
        with open(rules_path, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                if "sid:" not in raw:
                    continue
                parsed = _parse_base_rule_line(raw)
                if parsed is None or parsed["sid"] not in wanted:
                    continue
                sid = parsed["sid"]
                if sid not in found or (parsed["active"] and not found[sid]["active"]):
                    found[sid] = parsed
                if len(found) == len(wanted):
                    break
    except OSError:
        return found
    return found


def search_base_rules(
    query: object,
    limit: int = 50,
    path: str | Path = SURICATA_RULES_BASE,
) -> list[dict]:
    text = str(query or "").strip()
    if not text:
        return []
    limit = max(1, min(int(limit), 200))
    digits = text.isdigit()
    needle = text.casefold()
    candidates: list[tuple[int, int, dict]] = []
    try:
        with open(Path(path), "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                if "sid:" not in raw:
                    continue
                parsed = _parse_base_rule_line(raw)
                if parsed is None:
                    continue
                if digits:
                    sid_text = str(parsed["sid"])
                    if text == sid_text:
                        score = 0
                    elif sid_text.startswith(text):
                        score = 1
                    elif text in sid_text:
                        score = 2
                    else:
                        continue
                else:
                    haystack = f"{parsed['msg']} {parsed['line']}".casefold()
                    if needle not in haystack:
                        continue
                    score = 3
                candidates.append((score, parsed["sid"], parsed))
    except OSError:
        return []
    results: list[dict] = []
    seen: set[int] = set()
    for _score, sid, parsed in sorted(candidates, key=lambda item: (item[0], item[1])):
        if sid in seen:
            continue
        seen.add(sid)
        results.append(parsed)
        if len(results) >= limit:
            break
    return results


# ---------------------------------------------------------------------------
# Rule category management (suricata-update drop.conf)
# ---------------------------------------------------------------------------
HIGH_CONFIDENCE_DROP_CATEGORIES = frozenset({
    "ET MALWARE",
    "ET CNC",
    "ET EXPLOIT",
    "ET EXPLOIT_KIT",
    "ET ATTACK_RESPONSE",
    "ET WEB_SERVER",
    "ET SHELLCODE",
    "ET WORM",
    "ET COINMINER",
})
CAUTION_DROP_CATEGORIES = frozenset({
    "ET POLICY",
    "ET INFO",
    "ET SCAN",
    "ET HUNTING",
    "ET ADWARE_PUP",
    "ET GAMES",
    "ET CHAT",
    "ET P2P",
    "ET USER_AGENTS",
    "ET DYN_DNS",
    "ET TOR",
    "ET FILE_SHARING",
    "ET WEB_SPECIFIC_APPS",
    "ET MOBILE_MALWARE",
    "ET CURRENT_EVENTS",
    "ET COMPROMISED",
    "ET PHISHING",
    "ET DNS",
})


def category_hint(name: str) -> str:
    category = str(name or "").strip()
    if category in HIGH_CONFIDENCE_DROP_CATEGORIES:
        return "recommended"
    if category in CAUTION_DROP_CATEGORIES or category.startswith(("GPL ", "SURICATA ")):
        return "caution"
    return ""


def category_from_message(message: str) -> str:
    words = str(message or "").split()
    if not words:
        return ""
    if len(words) >= 2 and words[0].upper() in ("ET", "GPL", "SURICATA"):
        return f"{words[0]} {words[1]}"
    return words[0]


def _text_lines(text: str | bytes) -> list[str]:
    if isinstance(text, bytes):
        return text.decode("utf-8", "replace").splitlines()
    return str(text or "").splitlines()


def list_base_categories(base_text: str | bytes) -> list[dict]:
    """Return active base rule categories with rule and drop counts."""
    counts: dict[str, int] = {}
    drops: dict[str, int] = {}
    for line in _text_lines(base_text):
        match = re.match(r"^(alert|drop|reject|pass)\s", line)
        if not match:
            continue
        msg = MSG_RE.search(line)
        if not msg:
            continue
        category = category_from_message(msg.group(1))
        if not category:
            continue
        counts[category] = counts.get(category, 0) + 1
        if match.group(1) == "drop":
            drops[category] = drops.get(category, 0) + 1
    result = [
        {"name": name, "count": count, "dropped": drops.get(name, 0)}
        for name, count in counts.items()
    ]
    result.sort(key=lambda item: (-item["count"], item["name"]))
    return result


def _rule_has_noalert(line: str) -> bool:
    """Return True for rules carrying a noalert option (e.g. flowbits:noalert).

    suricata-update leaves such rules with the ``alert`` action because they
    never emit alerts anyway; they must not be treated as a failed drop
    override.
    """
    return bool(re.search(r"(?<![A-Za-z0-9_])noalert(?![A-Za-z0-9_])", line))


def categories_still_alert(base_text: str | bytes, categories: set[str] | list[str]) -> list[str]:
    wanted = {str(item) for item in (categories or [])}
    if not wanted:
        return []
    still: set[str] = set()
    for line in _text_lines(base_text):
        if not re.match(r"^alert\s", line):
            continue
        if _rule_has_noalert(line):
            continue
        msg = MSG_RE.search(line)
        if not msg:
            continue
        category = category_from_message(msg.group(1))
        if category in wanted:
            still.add(category)
    return sorted(still)


def render_drop_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# /etc/suricata/drop.conf - GENERATED by scutarius (rule category drop overrides)",
        "# Source: /etc/scutarius/suricata.json - manual edits are overwritten.",
        "# Format: Suricata-Update drop-conf (category message-prefix regexes).",
        "# ============================================================================",
    ]
    categories = sorted({normalize_category(item) for item in (state.get("drop_categories") or [])})
    if not categories:
        lines.append("# (keine Drop-Kategorien)")
    for category in categories:
        lines.append(f"# Kategorie: {category}")
        lines.append(f're:msg:"{re.escape(category)}(?:\\s|")')
    return "\n".join(lines) + "\n"


def parse_drop_conf_categories(text: object) -> set[str]:
    categories: set[str] = set()
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if line.startswith("# Kategorie: "):
            try:
                categories.add(normalize_category(line[len("# Kategorie: ") :]))
            except SuricataError:
                continue
    return categories


# --------------------------------------------------------------------------
# EVE alert parsing/filtering for the WebGUI
# --------------------------------------------------------------------------
def _alert_endpoint(ip: str, port: object) -> str:
    if port is None or str(port).strip() == "":
        return ip
    return f"{ip}:{port}"


EVE_EVENT_TYPES = (
    "alert",
    "anomaly",
    "dhcp",
    "dns",
    "fileinfo",
    "flow",
    "ftp",
    "http",
    "netflow",
    "nfs",
    "smtp",
    "ssh",
    "stats",
    "tls",
)
EVE_RAW_LIMIT = 16000


def eve_alert_record(event: dict) -> dict | None:
    """Normalize one raw EVE alert event for the alerts table."""
    if not isinstance(event, dict) or event.get("event_type") != "alert":
        return None
    alert = event.get("alert") if isinstance(event.get("alert"), dict) else {}
    src_ip = str(event.get("src_ip") or "")
    dst_ip = str(event.get("dest_ip") or "")
    src_port = event.get("src_port")
    dst_port = event.get("dest_port")
    raw_severity = alert.get("severity", 3)
    try:
        severity = int(raw_severity)
    except (TypeError, ValueError):
        severity = 3
    sid = alert.get("signature_id", alert.get("sid", ""))
    if sid is None:
        sid = ""
    return {
        "time": event.get("timestamp", ""),
        "signature": alert.get("signature", ""),
        "sid": sid,
        "rev": alert.get("rev", ""),
        "gid": alert.get("gid", ""),
        "severity": severity,
        "action": str(alert.get("action", "") or ""),
        "category": alert.get("category", ""),
        "in_iface": str(event.get("in_iface") or event.get("interface") or ""),
        "iface_source": "event" if (event.get("in_iface") or event.get("interface")) else "",
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "src": _alert_endpoint(src_ip, src_port),
        "dst": _alert_endpoint(dst_ip, dst_port),
        "proto": event.get("proto", ""),
        "app_proto": event.get("app_proto", ""),
        "direction": event.get("direction", ""),
        "pkt_src": event.get("pkt_src", ""),
    }


def parse_eve_alerts(text: str, limit: int = 100) -> list[dict]:
    """Parse the newest Suricata EVE alert events (newest first)."""
    try:
        count = max(1, min(int(limit), 500))
    except (TypeError, ValueError):
        count = 100
    events: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        record = eve_alert_record(event)
        if record is not None:
            events.append(record)
    return events[-count:][::-1]


def _eve_dict(event: dict, key: str) -> dict:
    value = event.get(key)
    return value if isinstance(value, dict) else {}


def _eve_first(mapping: dict, keys: tuple[str, ...], default: object = "") -> object:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, "", [], {}):
            return value
    return default


def _eve_short(value: object, limit: int = 120) -> str:
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            text = str(value)
    else:
        text = str(value or "")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def eve_event_summary(event: dict) -> str:
    """Build a human-readable one-line summary for an EVE event."""
    etype = str(event.get("event_type") or "")
    if etype == "alert":
        alert = _eve_dict(event, "alert")
        signature = str(alert.get("signature") or alert.get("category") or "Alert")
        sid = alert.get("signature_id", alert.get("sid", ""))
        action = str(alert.get("action") or "")
        parts = [signature]
        if sid not in (None, ""):
            parts.append(f"SID {sid}")
        if action:
            parts.append(action)
        return " - ".join(parts)
    if etype in ("dns", "dns_query"):
        dns = _eve_dict(event, "dns")
        queries = dns.get("queries") if isinstance(dns.get("queries"), list) else []
        answers = dns.get("answers") if isinstance(dns.get("answers"), list) else []
        query = queries[0] if queries and isinstance(queries[0], dict) else {}
        qname = query.get("rrname") or dns.get("rrname") or dns.get("query") or ""
        qtype = query.get("rrtype") or dns.get("rrtype") or dns.get("type") or ""
        text = " ".join(str(part) for part in (qname, qtype) if part)
        rcode = str(dns.get("rcode") or "")
        if rcode and rcode.upper() not in ("NOERROR", "0"):
            text += f" [{rcode}]"
        if answers:
            values = []
            for answer in answers[:3]:
                if not isinstance(answer, dict):
                    continue
                rdata = answer.get("rdata") or answer.get("rrname") or ""
                if rdata:
                    values.append(str(rdata))
            if values:
                text += " -> " + ", ".join(values)
                if len(answers) > 3:
                    text += f" (+{len(answers) - 3})"
        return text or "DNS"
    if etype == "http":
        http = _eve_dict(event, "http")
        method = str(_eve_first(http, ("http_method", "method"), ""))
        host = str(http.get("hostname") or http.get("host") or "")
        url = str(http.get("url") or http.get("uri") or "")
        status = http.get("status")
        text = " ".join(part for part in (method, (host + url) if host or url else "") if part)
        if status not in (None, ""):
            text = f"{text} -> {status}".strip()
        return text or "HTTP"
    if etype == "tls":
        tls = _eve_dict(event, "tls")
        sni = str(tls.get("sni") or tls.get("subject") or "")
        version = str(tls.get("version") or tls.get("tls_version") or "")
        parts = [part for part in (sni, f"({version})" if version else "") if part]
        return " ".join(parts) or "TLS"
    if etype == "flow":
        flow = _eve_dict(event, "flow")
        state = str(flow.get("state") or "")
        pkts = int(flow.get("pkts_toserver") or 0) + int(flow.get("pkts_toclient") or 0)
        nbytes = int(flow.get("bytes_toserver") or 0) + int(flow.get("bytes_toclient") or 0)
        parts = [f"state={state}" if state else "", f"{pkts} Pakete", f"{nbytes} Bytes"]
        app = str(event.get("app_proto") or "")
        if app and app != "failed":
            parts.append(f"app={app}")
        return " - ".join(part for part in parts if part)
    if etype == "netflow":
        nf = _eve_dict(event, "netflow")
        pkts = int(nf.get("pkts") or 0)
        nbytes = int(nf.get("bytes") or 0)
        proto = str(event.get("proto") or nf.get("proto") or "")
        # proto may be numeric in netflow
        if proto.isdigit() and proto == "6":
            proto = "TCP"
        elif proto.isdigit() and proto == "17":
            proto = "UDP"
        parts = [proto, f"{pkts} Pakete", f"{nbytes} Bytes"]
        return " - ".join(part for part in parts if part) or "Netflow"
    if etype == "anomaly":
        anomaly = _eve_dict(event, "anomaly")
        an_type = str(anomaly.get("type") or "")
        event_name = str(anomaly.get("event") or "")
        text = ": ".join(part for part in (an_type, event_name) if part)
        return text or "Anomalie"
    if etype == "fileinfo":
        fi = _eve_dict(event, "fileinfo")
        filename = str(fi.get("filename") or fi.get("magic") or "")
        size = fi.get("size")
        parts = [filename]
        if size not in (None, ""):
            parts.append(f"{size} Bytes")
        return " - ".join(part for part in parts if part) or "Datei"
    if etype == "dhcp":
        dhcp = _eve_dict(event, "dhcp")
        dtype = str(_eve_first(dhcp, ("dhcp_type", "type"), ""))
        hostname = str(dhcp.get("hostname") or "")
        assigned = str(dhcp.get("assigned_ip") or dhcp.get("client_ip") or "")
        parts = [dtype, hostname, assigned]
        return " - ".join(part for part in parts if part) or "DHCP"
    if etype == "ssh":
        ssh = _eve_dict(event, "ssh")
        client = ssh.get("client") if isinstance(ssh.get("client"), dict) else {}
        server = ssh.get("server") if isinstance(ssh.get("server"), dict) else {}
        cv = str(client.get("software_version") or client.get("proto_version") or "")
        sv = str(server.get("software_version") or server.get("proto_version") or "")
        parts = [f"client={cv}" if cv else "", f"server={sv}" if sv else ""]
        return " - ".join(part for part in parts if part) or "SSH"
    if etype == "smtp":
        smtp = _eve_dict(event, "smtp")
        helo = str(smtp.get("helo") or "")
        mail_from = str(smtp.get("mail_from") or "")
        rcpts = smtp.get("rcpt_to")
        rcpt = ", ".join(str(item) for item in rcpts[:3]) if isinstance(rcpts, list) else ""
        parts = [f"helo={helo}" if helo else "", f"from={mail_from}" if mail_from else "", f"to={rcpt}" if rcpt else ""]
        return " - ".join(part for part in parts if part) or "SMTP"
    if etype == "ftp":
        ftp = _eve_dict(event, "ftp")
        command = str(ftp.get("command") or "")
        args = str(ftp.get("command_data") or ftp.get("arg") or "")
        completion = str(ftp.get("completion_code") or "")
        parts = [f"{command} {args}".strip() if command else "", completion]
        return " - ".join(part for part in parts if part) or "FTP"
    if etype == "nfs":
        nfs = _eve_dict(event, "nfs")
        proc = str(nfs.get("procedure") or nfs.get("rpc") or "")
        return proc or "NFS"
    if etype == "stats":
        stats = _eve_dict(event, "stats")
        uptime = stats.get("uptime")
        decoder = _eve_dict(stats, "decoder")
        pkts = decoder.get("pkts", "")
        nbytes = decoder.get("bytes", "")
        return f"uptime={uptime}s - {pkts} Pakete - {nbytes} Bytes"
    return etype or "event"


def format_eve_event(event: dict) -> dict:
    """Prepare one raw EVE JSON event for the GUI."""
    if not isinstance(event, dict):
        event = {}
    etype = str(event.get("event_type") or "event")
    src_ip = str(event.get("src_ip") or "")
    dst_ip = str(event.get("dest_ip") or event.get("dest_ip") or "")
    src_port = event.get("src_port")
    dst_port = event.get("dest_port")
    try:
        raw_json = json.dumps(event, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        raw_json = str(event)
    truncated = False
    if len(raw_json) > EVE_RAW_LIMIT:
        raw_json = raw_json[:EVE_RAW_LIMIT] + "\n... (gekuerzt)"
        truncated = True
    severity = ""
    if etype == "alert":
        alert = _eve_dict(event, "alert")
        raw_sev = alert.get("severity", "")
        severity = str(raw_sev)
    return {
        "time": str(event.get("timestamp") or ""),
        "event_type": etype,
        "severity": severity,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "src": _alert_endpoint(src_ip, src_port),
        "dst": _alert_endpoint(dst_ip, dst_port),
        "proto": str(event.get("proto") or ""),
        "app_proto": str(event.get("app_proto") or ""),
        "in_iface": str(event.get("in_iface") or event.get("interface") or ""),
        "iface_source": "event" if (event.get("in_iface") or event.get("interface")) else "",
        "summary": eve_event_summary(event),
        "raw_json": raw_json,
        "raw_truncated": truncated,
    }


def parse_eve_events(
    text: str,
    limit: int = 300,
    event_type: str = "",
    skip_stats: bool = True,
) -> list[dict]:
    """Parse the newest EVE events (all types by default, stats skipped)."""
    try:
        count = max(1, min(int(limit), 500))
    except (TypeError, ValueError):
        count = 300
    wanted = str(event_type or "").strip().lower()
    events: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        etype = str(event.get("event_type") or "").lower()
        if wanted and etype != wanted:
            continue
        if skip_stats and not wanted and etype == "stats":
            continue
        events.append(format_eve_event(event))
    return events[-count:][::-1]


def filter_eve_events(
    events: list[dict],
    event_type: str = "",
    src: str = "",
    dst: str = "",
    query: str = "",
) -> list[dict]:
    """Filter prepared EVE events by type, source, destination and free text."""
    etype_q = str(event_type or "").strip().casefold()
    query_q = str(query or "").strip().casefold()
    result: list[dict] = []
    for event in events or []:
        if not isinstance(event, dict):
            continue
        if etype_q and str(event.get("event_type") or "").strip().casefold() != etype_q:
            continue
        if not _match_alert_ip(src, str(event.get("src_ip") or ""), str(event.get("src") or "")):
            continue
        if not _match_alert_ip(dst, str(event.get("dst_ip") or ""), str(event.get("dst") or "")):
            continue
        if query_q:
            haystack = (
                str(event.get("summary") or "")
                + "\n"
                + str(event.get("raw_json") or "")
                + "\n"
                + str(event.get("event_type") or "")
                + "\n"
                + str(event.get("app_proto") or "")
            ).casefold()
            if query_q not in haystack:
                continue
        result.append(event)
    return result


def resolve_alert_interfaces(alerts: list[dict], interfaces: list[dict] | None) -> list[dict]:
    """Fill a best-effort interface name when EVE has no ``in_iface``.

    NFQUEUE/IPS alerts in Suricata's EVE JSON often omit ``in_iface``. In that
    case match the source IP first (incoming side), then the destination IP,
    against the configured interface subnets. Existing EVE values win.
    """
    networks: list[tuple[int, ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for item in interfaces or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip().lower()
        if not name:
            continue
        for address in item.get("addresses") or []:
            try:
                iface = ipaddress.ip_interface(str(address))
            except ValueError:
                continue
            networks.append((iface.version, iface.network, name))

    def match(ip_text: str) -> str:
        try:
            address = ipaddress.ip_address(str(ip_text or "").strip())
        except ValueError:
            return ""
        for version, network, name in networks:
            if version == address.version and address in network:
                return name
        return ""

    resolved: list[dict] = []
    for entry in alerts or []:
        if not isinstance(entry, dict):
            continue
        alert = dict(entry)
        raw = str(alert.get("in_iface") or "").strip().lower()
        if raw:
            alert["in_iface"] = raw
            alert["iface_source"] = "event"
        else:
            src_match = match(str(alert.get("src_ip") or ""))
            dst_match = match(str(alert.get("dst_ip") or ""))
            if src_match:
                alert["in_iface"] = src_match
                alert["iface_source"] = "subnet-src"
            elif dst_match:
                alert["in_iface"] = dst_match
                alert["iface_source"] = "subnet-dst"
            else:
                alert["in_iface"] = ""
                alert["iface_source"] = ""
        resolved.append(alert)
    return resolved


def _match_alert_ip(query: str, ip_text: str, combined: str) -> bool:
    query = str(query or "").strip()
    if not query:
        return True
    if "/" in query:
        try:
            network = ipaddress.ip_network(query, strict=False)
            return ipaddress.ip_address(ip_text) in network
        except ValueError:
            return False
    try:
        wanted = ipaddress.ip_address(query)
    except ValueError:
        pass
    else:
        try:
            return ipaddress.ip_address(ip_text) == wanted
        except ValueError:
            return False
    needle = query.casefold()
    return needle in str(ip_text or "").casefold() or needle in str(combined or "").casefold()


def filter_alerts(
    alerts: list[dict],
    action: str = "",
    src: str = "",
    dst: str = "",
) -> list[dict]:
    """Filter parsed alerts by action, source (IP/CIDR/text) and destination."""
    action_q = str(action or "").strip().casefold()
    result: list[dict] = []
    for alert in alerts or []:
        if not isinstance(alert, dict):
            continue
        if action_q and str(alert.get("action") or "").strip().casefold() != action_q:
            continue
        src_ip = str(alert.get("src_ip") or "")
        dst_ip = str(alert.get("dst_ip") or "")
        if not _match_alert_ip(src, src_ip, str(alert.get("src") or "")):
            continue
        if not _match_alert_ip(dst, dst_ip, str(alert.get("dst") or "")):
            continue
        result.append(alert)
    return result
