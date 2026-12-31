"""OpenConnect (ocserv) settings, VPN groups, LDAP/AD settings and rendering.

State files (all in /etc/scutarius):
  * openconnect.json        global server settings
  * openconnect-groups.json VPN groups (pool, split tunnel, filter, LDAP groups)
  * openconnect-ldap.json   LDAP/AD authentication + explicit user bindings

The root helper validates everything again, renders /etc/ocserv/ocserv.conf,
/etc/ocserv/config-per-group/*, /etc/ocserv/auth.json and /etc/pam.d/ocserv.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import struct
import time
import urllib.parse

import config as appconfig

OCSERV_CONF = "/etc/ocserv/ocserv.conf"
OCSERV_PASSWD = "/etc/ocserv/ocpasswd"
OCSERV_CERT = "/etc/ocserv/ssl/server.crt"
OCSERV_KEY = "/etc/ocserv/ssl/server.key"
OCSERV_SOCKET = "/run/ocserv-socket"
OCSERV_OCCTL_SOCKET = "/run/ocserv-occtl.socket"
OCSERV_PID = "/run/ocserv.pid"
OCSERV_GROUPS_DIR = "/etc/ocserv/config-per-group/"
OCSERV_AUTH_JSON = "/etc/ocserv/auth.json"
PAM_OCSERV = "/etc/pam.d/ocserv"
VPN_AUTH_SCRIPT = "/usr/local/sbin/scutarius-vpn-auth"

USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
LDAP_USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
GROUP_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,21}")
DESC_RE = re.compile(r"[^\w .\-]")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}")
PATH_RE = re.compile(r"/[A-Za-z0-9._/-]{1,255}")
PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
ULA_NETS = (ipaddress.ip_network("fc00::/7"),)
IPV6_GLOBAL_MIN_PREFIX = 48
IPV6_GLOBAL_MAX_PREFIX = 64
IPV6_POOL_MAX_PREFIX = 112
IPV6_CLIENT_SUBNET_PREFIX = 128
DEFAULT_DNS = ("1.1.1.1", "9.9.9.9")
RADIUS_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
RADIUS_NAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
TOTP_ISSUER_SUFFIX = " VPN"
TOTP_STEP = 30
TOTP_DIGITS = 6


class OpenConnectError(ValueError):
    pass


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _as_bool(value: object, default: bool, what: str) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "on", "yes", "ja"):
        return True
    if text in ("0", "false", "off", "no", "nein", ""):
        return False
    raise OpenConnectError(f"Ungueltiger Wert fuer {what}: {value!r}")


def _as_int(value: object, default: int, what: str, low: int, high: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise OpenConnectError(f"Ungueltiger Wert fuer {what}: {value!r}")
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise OpenConnectError(f"Ungueltiger Wert fuer {what}: {value!r}") from exc
    if not low <= number <= high:
        raise OpenConnectError(f"{what} muss zwischen {low} und {high} liegen")
    return number


def _clean_text(value: object, max_len: int = 64) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    text = re.sub(r"[^\w .\-/()]", "", text)
    return text[:max_len].strip()


def _clean_desc(value: object, fallback: str = "") -> str:
    text = DESC_RE.sub("", str(value or "")).strip()[:48]
    return text or fallback


def _split_tokens(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[,\s;]+", value.strip())
    elif isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(re.split(r"[,\s;]+", str(item).strip()))
    else:
        raise OpenConnectError("Ungueltige Liste")
    return [part.strip() for part in parts if part.strip()]


def _split_lines(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = value.splitlines()
    elif isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    else:
        raise OpenConnectError("Ungueltige Liste")
    return [item.strip() for item in items if item.strip()]


def _valid_port(value: object) -> str:
    text = str(value).strip()
    if re.fullmatch(r"\d{1,5}", text):
        port = int(text)
        if 1 <= port <= 65535:
            return str(port)
        raise OpenConnectError(f"Port ausserhalb 1-65535: {text}")
    match = re.fullmatch(r"(\d{1,5})-(\d{1,5})", text)
    if match:
        low, high = int(match.group(1)), int(match.group(2))
        if 1 <= low <= high <= 65535:
            return f"{low}-{high}"
    raise OpenConnectError(f"Ungueltiger Port: {text!r}")


def _private_v4_network(value: object, what: str) -> ipaddress.IPv4Network:
    text = str(value or "").strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise OpenConnectError(f"Ungueltiges {what}: {text!r}") from exc
    if network.version != 4:
        raise OpenConnectError(f"{what} muss IPv4 sein")
    if network.prefixlen > 30:
        raise OpenConnectError(f"{what} muss mindestens 2 Adressen (/30) bieten")
    if not any(network.subnet_of(private) for private in PRIVATE_NETS):
        raise OpenConnectError(f"{what} muss ein privates IPv4-Netz (RFC1918) sein")
    return network


def _private_v6_network(
    value: object,
    what: str,
    min_prefix: int = IPV6_GLOBAL_MIN_PREFIX,
    max_prefix: int = IPV6_POOL_MAX_PREFIX,
) -> ipaddress.IPv6Network:
    text = str(value or "").strip()
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise OpenConnectError(f"Ungueltiges {what}: {text!r}") from exc
    if network.version != 6:
        raise OpenConnectError(f"{what} muss IPv6 sein")
    if not any(network.subnet_of(ula) for ula in ULA_NETS):
        raise OpenConnectError(
            f"{what} muss ein ULA-Netz (fc00::/7, z. B. fd30::/48) sein"
        )
    if not min_prefix <= network.prefixlen <= max_prefix:
        raise OpenConnectError(
            f"{what} muss Praefix /{min_prefix} bis /{max_prefix} haben"
        )
    return network


def _normalize_dns(value: object, required: bool = True) -> list[str]:
    if isinstance(value, str):
        parts = re.split(r"[,\s;]+", value.strip())
    elif isinstance(value, (list, tuple)):
        parts = [
            part
            for item in value
            for part in re.split(r"[,\s;]+", str(item).strip())
        ]
    elif value is None:
        parts = []
    else:
        raise OpenConnectError("DNS-Server ungueltig")
    servers: list[str] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        try:
            address = ipaddress.ip_address(part)
        except ValueError as exc:
            raise OpenConnectError(f"Ungueltiger DNS-Server: {part!r}") from exc
        text = str(address)
        if text not in servers:
            servers.append(text)
    if required and not servers:
        raise OpenConnectError("Mindestens ein DNS-Server ist erforderlich")
    if len(servers) > 4:
        raise OpenConnectError("Hoechstens 4 DNS-Server erlaubt")
    return servers


# ---------------------------------------------------------------------------
# global settings
# ---------------------------------------------------------------------------
def default_settings() -> dict:
    return {
        "enabled": False,
        "bind_ip": "",
        "port": 443,
        "network": "10.30.0.0/24",
        "ipv6_network": "",
        "dns": list(DEFAULT_DNS),
        "full_tunnel": True,
        "max_clients": 16,
        "max_same_clients": 2,
        "group_select": False,
        "lockout_enabled": True,
        "lockout_attempts": 5,
        "lockout_minutes": 15,
    }


def normalize_settings(raw: object) -> dict:
    defaults = default_settings()
    if not isinstance(raw, dict):
        raise OpenConnectError("OpenConnect-Zustand ist korrupt")
    port = _as_int(raw.get("port"), defaults["port"], "Port", 1, 65535)
    network = _private_v4_network(
        raw.get("network", defaults["network"]) or defaults["network"], "VPN-Netz"
    )
    ipv6_raw = str(raw.get("ipv6_network", defaults["ipv6_network"]) or "").strip()
    ipv6_network = ""
    if ipv6_raw:
        ipv6_network = str(
            _private_v6_network(
                ipv6_raw,
                "Globales IPv6-VPN-Netz",
                IPV6_GLOBAL_MIN_PREFIX,
                IPV6_GLOBAL_MAX_PREFIX,
            )
        )
    bind_ip_raw = str(raw.get("bind_ip", defaults["bind_ip"]) or "").strip()
    bind_ip = ""
    if bind_ip_raw:
        try:
            bind_ip = str(ipaddress.ip_address(bind_ip_raw))
        except ValueError as exc:
            raise OpenConnectError(f"Ungueltige OpenConnect-Bind-IP: {bind_ip_raw!r}") from exc
    return {
        "enabled": _as_bool(raw.get("enabled"), defaults["enabled"], "enabled"),
        "bind_ip": bind_ip,
        "port": port,
        "network": str(network),
        "ipv6_network": ipv6_network,
        "dns": _normalize_dns(raw.get("dns", defaults["dns"]), required=True),
        "full_tunnel": _as_bool(raw.get("full_tunnel"), defaults["full_tunnel"], "full_tunnel"),
        "max_clients": _as_int(
            raw.get("max_clients"), defaults["max_clients"], "Max. Clients", 1, 1024
        ),
        "max_same_clients": _as_int(
            raw.get("max_same_clients"),
            defaults["max_same_clients"],
            "Max. Clients pro Benutzer",
            1,
            64,
        ),
        "group_select": _as_bool(
            raw.get("group_select"), defaults["group_select"], "group_select"
        ),
        "lockout_enabled": _as_bool(
            raw.get("lockout_enabled"),
            defaults["lockout_enabled"],
            "lockout_enabled",
        ),
        "lockout_attempts": _as_int(
            raw.get("lockout_attempts"),
            defaults["lockout_attempts"],
            "Fehlversuche bis IP-Sperre",
            1,
            20,
        ),
        "lockout_minutes": _as_int(
            raw.get("lockout_minutes"),
            defaults["lockout_minutes"],
            "Dauer der IP-Sperre (Minuten)",
            1,
            1440,
        ),
    }


# ---------------------------------------------------------------------------
# VPN groups
# ---------------------------------------------------------------------------
def group_unix_name(group_id: str) -> str:
    return f"vpn-{group_id}"


def suggest_group_network(
    global_network: object,
    existing: list[str] | tuple[str, ...] | None = None,
    prefixlen: int = 28,
) -> str:
    try:
        base = ipaddress.ip_network(str(global_network), strict=False)
    except ValueError:
        return ""
    if base.version != 4:
        return ""
    used: list[ipaddress.IPv4Network] = []
    for item in existing or []:
        try:
            net = ipaddress.ip_network(str(item), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            used.append(net)
    if base.prefixlen <= prefixlen:
        candidates = base.subnets(new_prefix=prefixlen)
    else:
        candidates = iter([base])
    for net in candidates:
        if not any(net.overlaps(other) for other in used):
            return str(net)
    return ""


def suggest_group_ipv6_network(
    global_network: object,
    existing: list[str] | tuple[str, ...] | None = None,
    prefixlen: int = 64,
) -> str:
    try:
        base = ipaddress.ip_network(str(global_network), strict=False)
    except ValueError:
        return ""
    if base.version != 6 or base.prefixlen > prefixlen:
        return ""
    used: list[ipaddress.IPv6Network] = []
    for item in existing or []:
        try:
            net = ipaddress.ip_network(str(item), strict=False)
        except ValueError:
            continue
        if net.version == 6:
            used.append(net)
    if base.prefixlen < prefixlen:
        candidates = base.subnets(new_prefix=prefixlen)
    else:
        candidates = iter([base])
    for net in candidates:
        if not any(net.overlaps(other) for other in used):
            return str(net)
    return ""


def default_group(
    full_tunnel: bool = True,
    global_network: str = "10.30.0.0/24",
    global_ipv6_network: str = "",
) -> dict:
    network = suggest_group_network(global_network, [], 28) or str(
        ipaddress.ip_network(global_network, strict=False)
    )
    ipv6_network = ""
    if str(global_ipv6_network or "").strip():
        ipv6_network = suggest_group_ipv6_network(global_ipv6_network, [], 64)
    return {
        "id": "default",
        "label": "Standard",
        "description": "Standard-VPN-Gruppe",
        "network": network,
        "ipv6_network": ipv6_network,
        "full_tunnel": full_tunnel,
        "routes": [],
        "no_routes": [],
        "dns": [],
        "filter_default": "allow",
        "filter_rules": [],
        "ldap_groups": [],
        "radius_groups": [],
        "totp_required": False,
        "fixed": True,
    }


def default_groups_state(
    global_network: str = "10.30.0.0/24",
    full_tunnel: bool = True,
    global_ipv6_network: str = "",
) -> dict:
    return {"groups": [default_group(full_tunnel, global_network, global_ipv6_network)]}


def normalize_group_id(value: object) -> str:
    gid = str(value or "").strip().lower()
    if not GROUP_ID_RE.fullmatch(gid):
        raise OpenConnectError(
            "Ungueltige Gruppen-ID (2-22 Zeichen: Kleinbuchstaben, Ziffern, _ -)"
        )
    return gid


def normalize_route_list(value: object, what: str) -> list[str]:
    routes: list[str] = []
    for token in _split_tokens(value):
        if token.lower() == "default":
            raise OpenConnectError(f"{what}: 'default' wird ueber den Full-Tunnel-Schalter gesteuert")
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise OpenConnectError(f"Ungueltige Route in {what}: {token!r}") from exc
        text = str(network)
        if text not in routes:
            routes.append(text)
    if len(routes) > 128:
        raise OpenConnectError(f"{what}: hoechstens 128 Eintraege")
    return routes


def _normalize_radius_groups(value: object) -> list[str]:
    tokens: list[str] = []
    seen: set[str] = set()
    for item in _split_lines(value):
        if len(item) > 128 or any(ord(ch) < 32 or ord(ch) > 126 for ch in item):
            raise OpenConnectError(
                "Ungueltiger RADIUS-Gruppenwert (1-128 druckbare ASCII-Zeichen pro Zeile)"
            )
        key = item.casefold()
        if key not in seen:
            seen.add(key)
            tokens.append(item)
    if len(tokens) > 32:
        raise OpenConnectError("Gruppe: hoechstens 32 RADIUS-Filter-Id/Class-Werte")
    return tokens


def normalize_group_filter_rule(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise OpenConnectError("Gruppen-Filterregel ist korrupt")
    action = str(raw.get("action", "accept")).strip().lower()
    if action not in ("accept", "drop", "reject"):
        raise OpenConnectError("Gruppen-Regel: Aktion muss accept, drop oder reject sein")
    proto = str(raw.get("proto", "any")).strip().lower()
    if proto not in ("any", "tcp", "udp", "icmp", "icmpv6"):
        raise OpenConnectError(
            "Gruppen-Regel: Protokoll muss any, tcp, udp, icmp oder icmpv6 sein"
        )
    dest = str(raw.get("dest", "") or "").strip()
    if dest:
        try:
            network = ipaddress.ip_network(dest, strict=False)
        except ValueError as exc:
            raise OpenConnectError(f"Gruppen-Regel: ungueltiges Ziel {dest!r}") from exc
        dest = str(network)
        if proto == "icmp" and network.version == 6:
            raise OpenConnectError(
                "Gruppen-Regel: icmp ist IPv4, fuer IPv6 bitte icmpv6 verwenden"
            )
        if proto == "icmpv6" and network.version == 4:
            raise OpenConnectError(
                "Gruppen-Regel: icmpv6 ist IPv6, fuer IPv4 bitte icmp verwenden"
            )
    dport = str(raw.get("dport", "") or "").strip()
    if dport:
        if proto not in ("tcp", "udp"):
            raise OpenConnectError("Gruppen-Regel: Ports sind nur bei TCP/UDP erlaubt")
        dport = _valid_port(dport)
    return {
        "id": str(raw.get("id", ""))[:64],
        "action": action,
        "proto": proto,
        "dest": dest,
        "dport": dport,
        "desc": _clean_desc(raw.get("desc"), ""),
        "enabled": _as_bool(raw.get("enabled", True), True, "enabled"),
    }


def normalize_group(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise OpenConnectError("Gruppe ist korrupt")
    gid = normalize_group_id(raw.get("id"))
    network = _private_v4_network(raw.get("network"), f"IP-Pool der Gruppe {gid}")
    ipv6_raw = str(raw.get("ipv6_network", "") or "").strip()
    ipv6_network = ""
    if ipv6_raw:
        ipv6_network = str(
            _private_v6_network(
                ipv6_raw,
                f"IPv6-Pool der Gruppe {gid}",
                IPV6_GLOBAL_MIN_PREFIX,
                IPV6_POOL_MAX_PREFIX,
            )
        )
    full_tunnel = _as_bool(raw.get("full_tunnel"), True, "full_tunnel")
    filter_default = str(raw.get("filter_default", "allow")).strip().lower()
    if filter_default in ("accept", "allow", "permit"):
        filter_default = "allow"
    elif filter_default in ("deny", "drop", "reject"):
        filter_default = "deny"
    else:
        raise OpenConnectError("Gruppen-Filter: Standardaktion muss allow oder deny sein")
    rules_raw = raw.get("filter_rules") or []
    if not isinstance(rules_raw, list):
        raise OpenConnectError("Gruppen-Filterregeln sind korrupt")
    if len(rules_raw) > 256:
        raise OpenConnectError("Gruppe: hoechstens 256 Filterregeln")
    rules = [normalize_group_filter_rule(item) for item in rules_raw]
    ldap_groups: list[str] = []
    seen_ldap: set[str] = set()
    for item in _split_lines(raw.get("ldap_groups")):
        if any(ord(ch) < 32 for ch in item) or len(item) > 256:
            raise OpenConnectError("Ungueltiger LDAP-Gruppenname (max. 256 Zeichen)")
        key = item.casefold()
        if key not in seen_ldap:
            seen_ldap.add(key)
            ldap_groups.append(item)
    if len(ldap_groups) > 32:
        raise OpenConnectError("Gruppe: hoechstens 32 LDAP-Gruppen")
    return {
        "id": gid,
        "label": _clean_text(raw.get("label") or gid, 64) or gid,
        "description": _clean_text(raw.get("description"), 160),
        "network": str(network),
        "ipv6_network": ipv6_network,
        "full_tunnel": full_tunnel,
        "routes": normalize_route_list(raw.get("routes"), "Split-Tunnel-Routen"),
        "no_routes": normalize_route_list(raw.get("no_routes"), "Ausgeschlossene Routen"),
        "dns": _normalize_dns(raw.get("dns"), required=False),
        "filter_default": filter_default,
        "filter_rules": rules,
        "ldap_groups": ldap_groups,
        "radius_groups": _normalize_radius_groups(raw.get("radius_groups")),
        "totp_required": _as_bool(raw.get("totp_required"), False, "totp_required"),
        "fixed": gid == "default",
    }


def normalize_groups_state(raw: object, ipv6_global: str = "") -> dict:
    if not isinstance(raw, dict) or not isinstance(raw.get("groups"), list):
        raise OpenConnectError("OpenConnect-Gruppen-Zustand ist korrupt")
    groups = [normalize_group(item) for item in raw["groups"]]
    if not groups:
        raise OpenConnectError("Mindestens die Gruppe 'default' ist erforderlich")
    ids: set[str] = set()
    for group in groups:
        if group["id"] in ids:
            raise OpenConnectError(f"Doppelte Gruppe {group['id']}")
        ids.add(group["id"])
    if "default" not in ids:
        raise OpenConnectError("Die Standard-Gruppe 'default' fehlt")
    ipv6_global_text = str(ipv6_global or "").strip()
    global6 = (
        _private_v6_network(
            ipv6_global_text,
            "Globales IPv6-VPN-Netz",
            IPV6_GLOBAL_MIN_PREFIX,
            IPV6_GLOBAL_MAX_PREFIX,
        )
        if ipv6_global_text
        else None
    )
    if global6 is not None:
        used_v6 = [g["ipv6_network"] for g in groups if g["ipv6_network"]]
        for group in groups:
            if group["ipv6_network"]:
                net6 = ipaddress.ip_network(group["ipv6_network"], strict=False)
                if not net6.subnet_of(global6):
                    raise OpenConnectError(
                        f"IPv6-Pool der Gruppe {group['id']} ({net6}) muss innerhalb des globalen IPv6-Netzes ({global6}) liegen"
                    )
            else:
                suggested = suggest_group_ipv6_network(str(global6), used_v6, 64)
                if not suggested:
                    raise OpenConnectError(
                        f"Kein freier IPv6-Pool (/{64}) mehr im globalen IPv6-Netz {global6}"
                    )
                group["ipv6_network"] = suggested
                used_v6.append(suggested)
    for group in groups:
        has_v6 = bool(group["ipv6_network"])
        for rule in group["filter_rules"]:
            dest = str(rule.get("dest") or "")
            dest6 = bool(dest) and ipaddress.ip_network(dest, strict=False).version == 6
            if (rule.get("proto") == "icmpv6" or dest6) and not has_v6:
                raise OpenConnectError(
                    f"Gruppe {group['id']}: IPv6-Filterregel erfordert ein globales IPv6-Netz oder einen IPv6-Pool"
                )
    seen: list[tuple[str, ipaddress.IPv4Network]] = []
    for group in groups:
        net = ipaddress.ip_network(group["network"], strict=False)
        for other_id, other_net in seen:
            if net.overlaps(other_net):
                raise OpenConnectError(
                    f"IP-Pool der Gruppe {group['id']} ({net}) ueberlappt mit Gruppe {other_id} ({other_net})"
                )
        seen.append((group["id"], net))
    seen6: list[tuple[str, ipaddress.IPv6Network]] = []
    for group in groups:
        if not group["ipv6_network"]:
            continue
        net6 = ipaddress.ip_network(group["ipv6_network"], strict=False)
        for other_id, other_net in seen6:
            if net6.overlaps(other_net):
                raise OpenConnectError(
                    f"IPv6-Pool der Gruppe {group['id']} ({net6}) ueberlappt mit Gruppe {other_id} ({other_net})"
                )
        seen6.append((group["id"], net6))
    return {"groups": groups}


# ---------------------------------------------------------------------------
# LDAP / AD settings
# ---------------------------------------------------------------------------
def default_ldap_settings() -> dict:
    return {
        "enabled": False,
        "server": "",
        "port": 389,
        "encryption": "starttls",
        "verify_tls": True,
        "ca_cert": "",
        "bind_dn": "",
        "bind_password": "",
        "base_dn": "",
        "user_filter": "(&(objectClass=inetOrgPerson)(uid={username}))",
        "group_filter": "(|(member={dn})(uniqueMember={dn})(memberUid={username}))",
        "group_base_dn": "",
        "default_group": "",
        "user_groups": {},
    }


def normalize_ldap_username(value: object) -> str:
    name = str(value or "").strip()
    if not LDAP_USERNAME_RE.fullmatch(name):
        raise OpenConnectError(
            "Ungueltiger LDAP-/AD-Benutzername (1-64 Zeichen: Buchstaben, Ziffern, . _ @ -)"
        )
    return name


def normalize_ldap_settings(raw: object, groups_state: dict | None = None) -> dict:
    defaults = default_ldap_settings()
    if not isinstance(raw, dict):
        raise OpenConnectError("LDAP-Zustand ist korrupt")
    valid_ids: set[str] | None = None
    if isinstance(groups_state, dict):
        valid_ids = {g["id"] for g in groups_state.get("groups", []) if isinstance(g, dict) and g.get("id")}
    enabled = _as_bool(raw.get("enabled"), defaults["enabled"], "LDAP aktiv")
    server = str(raw.get("server", defaults["server"]) or "").strip()
    port = _as_int(raw.get("port"), defaults["port"], "LDAP-Port", 1, 65535)
    encryption = str(raw.get("encryption", defaults["encryption"]) or "none").strip().lower()
    if encryption not in ("none", "starttls", "ldaps"):
        raise OpenConnectError("LDAP-Verschluesselung muss none, starttls oder ldaps sein")
    verify_tls = _as_bool(raw.get("verify_tls"), True, "TLS pruefen")
    ca_cert = str(raw.get("ca_cert", "") or "").strip()
    if ca_cert:
        if not PATH_RE.fullmatch(ca_cert) or ".." in ca_cert:
            raise OpenConnectError("Ungueltiger Pfad fuer CA-Zertifikat")
    bind_dn = str(raw.get("bind_dn", "") or "").strip()
    bind_password = str(raw.get("bind_password", "") or "")
    base_dn = str(raw.get("base_dn", "") or "").strip()
    user_filter = str(raw.get("user_filter", defaults["user_filter"]) or "").strip()
    group_filter = str(raw.get("group_filter", defaults["group_filter"]) or "").strip()
    group_base_dn = str(raw.get("group_base_dn", "") or "").strip()
    for label, value, max_len in (
        ("Bind-DN", bind_dn, 512),
        ("Basis-DN", base_dn, 512),
        ("Gruppen-Basis-DN", group_base_dn, 512),
        ("Benutzerfilter", user_filter, 512),
        ("Gruppenfilter", group_filter, 512),
    ):
        if len(value) > max_len:
            raise OpenConnectError(f"{label} ist zu lang (max. {max_len} Zeichen)")
        if any(ord(ch) < 32 for ch in value):
            raise OpenConnectError(f"{label} enthaelt ungueltige Steuerzeichen")
    if len(bind_password) > 256 or any(ch in bind_password for ch in "\r\n\x00"):
        raise OpenConnectError("Bind-Passwort ungueltig")
    if "{username}" not in user_filter:
        raise OpenConnectError("Benutzerfilter muss den Platzhalter {username} enthalten")
    if "{dn}" not in group_filter and "{username}" not in group_filter:
        raise OpenConnectError("Gruppenfilter muss {dn} oder {username} enthalten")
    if enabled:
        if not server or not HOST_RE.fullmatch(server):
            raise OpenConnectError("LDAP-Server (Hostname oder IP) fehlt oder ist ungueltig")
        if not base_dn:
            raise OpenConnectError("Basis-DN ist fuer LDAP/AD erforderlich")
        if bind_dn and not bind_password:
            raise OpenConnectError("Bind-Passwort fehlt (oder Bind-DN leer lassen fuer anonym)")
    default_group = str(raw.get("default_group", "") or "").strip().lower()
    if default_group and valid_ids is not None and default_group not in valid_ids:
        raise OpenConnectError(f"Standard-Gruppe {default_group!r} existiert nicht")
    raw_user_groups = raw.get("user_groups") or {}
    if not isinstance(raw_user_groups, dict):
        raise OpenConnectError("LDAP-Benutzergruppen sind korrupt")
    if len(raw_user_groups) > 2000:
        raise OpenConnectError("Zu viele LDAP-Benutzerzuordnungen")
    user_groups: dict[str, str] = {}
    seen_lower: set[str] = set()
    for username, group_id in raw_user_groups.items():
        name = normalize_ldap_username(username)
        key = name.casefold()
        if key in seen_lower:
            raise OpenConnectError(f"Doppelter LDAP-Benutzer (Gross/Kleinschreibung): {name}")
        seen_lower.add(key)
        gid = str(group_id or "").strip().lower()
        if valid_ids is not None and gid not in valid_ids:
            raise OpenConnectError(f"Gruppe {gid!r} fuer LDAP-Benutzer {name} existiert nicht")
        user_groups[name] = gid
    return {
        "enabled": enabled,
        "server": server,
        "port": port,
        "encryption": encryption,
        "verify_tls": verify_tls,
        "ca_cert": ca_cert,
        "bind_dn": bind_dn,
        "bind_password": bind_password,
        "base_dn": base_dn,
        "user_filter": user_filter,
        "group_filter": group_filter,
        "group_base_dn": group_base_dn,
        "default_group": default_group,
        "user_groups": user_groups,
    }


# ---------------------------------------------------------------------------
# RADIUS client settings
# ---------------------------------------------------------------------------
def _default_radius_nas_id(cfg: dict | None = None) -> str:
    nas_id = appconfig.effective_fqdn(cfg)
    if len(nas_id) > 64:
        nas_id = nas_id[:64].rstrip(".-_") or "fw01"
    return nas_id


def default_radius_settings(cfg: dict | None = None) -> dict:
    return {
        "enabled": False,
        "server": "",
        "port": 1812,
        "secret": "",
        "timeout": 5,
        "retries": 2,
        "nas_id": _default_radius_nas_id(cfg),
        "default_group": "",
        "user_groups": {},
    }


def normalize_radius_username(value: object) -> str:
    name = str(value or "").strip()
    if not LDAP_USERNAME_RE.fullmatch(name):
        raise OpenConnectError(
            "Ungueltiger RADIUS-Benutzername (1-64 Zeichen: Buchstaben, Ziffern, . _ @ -)"
        )
    return name


def _valid_radius_host(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise OpenConnectError("RADIUS-Server (Hostname oder IP) fehlt")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not RADIUS_HOST_RE.fullmatch(text):
        raise OpenConnectError("RADIUS-Server (Hostname oder IP) ist ungueltig")
    return text


def normalize_radius_settings(
    raw: object, groups_state: dict | None = None, cfg: dict | None = None
) -> dict:
    defaults = default_radius_settings(cfg)
    if not isinstance(raw, dict):
        raise OpenConnectError("RADIUS-Zustand ist korrupt")
    valid_ids: set[str] | None = None
    if isinstance(groups_state, dict):
        valid_ids = {
            g["id"]
            for g in groups_state.get("groups", [])
            if isinstance(g, dict) and g.get("id")
        }
    enabled = _as_bool(raw.get("enabled"), defaults["enabled"], "RADIUS aktiv")
    server_raw = str(raw.get("server", defaults["server"]) or "").strip()
    server = _valid_radius_host(server_raw) if server_raw else ""
    port = _as_int(raw.get("port"), defaults["port"], "RADIUS-Port", 1, 65535)
    secret = str(raw.get("secret", defaults["secret"]) or "")
    if len(secret) > 128:
        raise OpenConnectError("RADIUS-Secret ist zu lang (max. 128 Zeichen)")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in secret):
        raise OpenConnectError("RADIUS-Secret darf nur druckbare ASCII-Zeichen enthalten")
    timeout = _as_int(raw.get("timeout"), defaults["timeout"], "RADIUS-Timeout", 1, 15)
    retries = _as_int(raw.get("retries"), defaults["retries"], "RADIUS-Versuche", 1, 5)
    nas_id = str(raw.get("nas_id", defaults["nas_id"]) or "").strip() or defaults["nas_id"]
    if not RADIUS_NAS_RE.fullmatch(nas_id):
        raise OpenConnectError(
            "RADIUS-NAS-Identifier ungueltig (1-64 Zeichen: Buchstaben, Ziffern, . _ -)"
        )
    if enabled:
        if not server:
            raise OpenConnectError("RADIUS-Server ist fuer Aktivierung erforderlich")
        if not secret:
            raise OpenConnectError("RADIUS-Secret ist fuer Aktivierung erforderlich")
    default_group = str(raw.get("default_group", "") or "").strip().lower()
    if default_group and valid_ids is not None and default_group not in valid_ids:
        raise OpenConnectError(f"RADIUS-Standardgruppe {default_group!r} existiert nicht")
    raw_user_groups = raw.get("user_groups") or {}
    if not isinstance(raw_user_groups, dict):
        raise OpenConnectError("RADIUS-Benutzergruppen sind korrupt")
    if len(raw_user_groups) > 2000:
        raise OpenConnectError("Zu viele RADIUS-Benutzerzuordnungen")
    user_groups: dict[str, str] = {}
    seen_lower: set[str] = set()
    for username, group_id in raw_user_groups.items():
        name = normalize_radius_username(username)
        key = name.casefold()
        if key in seen_lower:
            raise OpenConnectError(
                f"Doppelter RADIUS-Benutzer (Gross/Kleinschreibung): {name}"
            )
        seen_lower.add(key)
        gid = str(group_id or "").strip().lower()
        if valid_ids is not None and gid not in valid_ids:
            raise OpenConnectError(f"Gruppe {gid!r} fuer RADIUS-Benutzer {name} existiert nicht")
        user_groups[name] = gid
    return {
        "enabled": enabled,
        "server": server,
        "port": port,
        "secret": secret,
        "timeout": timeout,
        "retries": retries,
        "nas_id": nas_id,
        "default_group": default_group,
        "user_groups": user_groups,
    }


# ---------------------------------------------------------------------------
# TOTP second factor (RFC 6238, SHA1, 6 digits, 30 s)
# ---------------------------------------------------------------------------
def default_totp_state() -> dict:
    return {"entries": []}


def normalize_totp_username(value: object) -> str:
    name = str(value or "").strip()
    if not LDAP_USERNAME_RE.fullmatch(name):
        raise OpenConnectError(
            "Ungueltiger TOTP-Benutzername (1-64 Zeichen: Buchstaben, Ziffern, . _ @ -)"
        )
    return name


def normalize_totp_secret(value: object) -> str:
    text = re.sub(r"[\s-]+", "", str(value or "")).upper().rstrip("=")
    if not text:
        raise OpenConnectError("TOTP-Secret fehlt")
    if len(text) > 128 or not re.fullmatch(r"[A-Z2-7]+", text):
        raise OpenConnectError("TOTP-Secret muss Base32 (A-Z, 2-7) sein, max. 128 Zeichen")
    padded = text + "=" * ((8 - len(text) % 8) % 8)
    try:
        raw = base64.b32decode(padded, casefold=False)
    except Exception as exc:  # noqa: BLE001
        raise OpenConnectError("TOTP-Secret ist kein gueltiger Base32-Wert") from exc
    if len(raw) < 10:
        raise OpenConnectError("TOTP-Secret ist zu kurz (mindestens 10 Byte)")
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def normalize_totp_state(raw: object) -> dict:
    if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
        raise OpenConnectError("TOTP-Zustand ist korrupt")
    raw_entries = raw["entries"]
    if len(raw_entries) > 2000:
        raise OpenConnectError("Zu viele TOTP-Eintraege")
    entries: list[dict] = []
    seen: set[str] = set()
    for item in raw_entries:
        if not isinstance(item, dict):
            raise OpenConnectError("TOTP-Eintrag ist korrupt")
        username = normalize_totp_username(item.get("username"))
        key = username.casefold()
        if key in seen:
            raise OpenConnectError(f"Doppelter TOTP-Benutzer (Gross/Kleinschreibung): {username}")
        seen.add(key)
        secret = normalize_totp_secret(item.get("secret"))
        created_at = _as_int(
            item.get("created_at"), 0, "TOTP-Erstellungszeit", 0, 4294967295
        )
        entries.append(
            {
                "username": username,
                "secret": secret,
                "desc": _clean_text(item.get("desc"), 64),
                "created_at": created_at,
            }
        )
    return {"entries": entries}


def _totp_raw_secret(secret: str) -> bytes:
    canonical = normalize_totp_secret(secret)
    padded = canonical + "=" * ((8 - len(canonical) % 8) % 8)
    return base64.b32decode(padded, casefold=False)


def totp_at(
    secret: str,
    timestamp: float | None = None,
    step: int = TOTP_STEP,
    digits: int = TOTP_DIGITS,
) -> str:
    now = time.time() if timestamp is None else float(timestamp)
    counter = int(now // step)
    digest = hmac.new(
        _totp_raw_secret(secret), struct.pack(">Q", counter), hashlib.sha1
    ).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: object,
    timestamp: float | None = None,
    window: int = 1,
    step: int = TOTP_STEP,
    digits: int = TOTP_DIGITS,
) -> bool:
    text = str(code or "").strip()
    if not re.fullmatch(rf"\d{{{digits}}}", text):
        return False
    try:
        raw = _totp_raw_secret(secret)
    except OpenConnectError:
        return False
    now = time.time() if timestamp is None else float(timestamp)
    counter = int(now // step)
    for delta in range(-int(window), int(window) + 1):
        digest = hmac.new(
            raw, struct.pack(">Q", max(0, counter + delta)), hashlib.sha1
        ).digest()
        offset = digest[-1] & 0x0F
        value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
        candidate = str(value % (10**digits)).zfill(digits)
        if hmac.compare_digest(candidate, text):
            return True
    return False


def default_totp_issuer(cfg: dict | None = None) -> str:
    return f"{appconfig.effective_fqdn(cfg)}{TOTP_ISSUER_SUFFIX}"


def build_otpauth_uri(
    username: str, secret: str, issuer: str | None = None
) -> str:
    issuer_text = str(issuer or "").strip() or default_totp_issuer()
    label = urllib.parse.quote(f"{issuer_text}:{username}", safe=":")
    params = urllib.parse.urlencode(
        {
            "secret": normalize_totp_secret(secret),
            "issuer": issuer_text,
            "algorithm": "SHA1",
            "digits": TOTP_DIGITS,
            "period": TOTP_STEP,
        }
    )
    return f"otpauth://totp/{label}?{params}"


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------
def normalize_routes(routes: object) -> list[str]:
    if not isinstance(routes, (list, tuple)):
        raise OpenConnectError("Routenliste ungueltig")
    result: list[str] = []
    for item in routes:
        text = str(item).strip()
        if not text:
            continue
        if text == "default":
            route = "default"
        else:
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError as exc:
                raise OpenConnectError(f"Ungueltige Route: {text!r}") from exc
            route = str(network)
        if route not in result:
            result.append(route)
    return result


def render_config(
    settings: dict, routes: list[str], groups: list[dict] | None = None
) -> str:
    net = ipaddress.ip_network(settings["network"], strict=False)
    netmask = str(net.netmask)
    ipv6_raw = str(settings.get("ipv6_network") or "").strip()
    route_list = normalize_routes(routes)
    if not ipv6_raw:
        route_list = [route for route in route_list if ":" not in route]
    route_lines = "\n".join(f"route = {route}" for route in route_list)
    dns_lines = "\n".join(f"dns = {server}" for server in settings["dns"])
    bind_ip = str(settings.get("bind_ip") or "").strip()
    bind_line = f"listen-host = {bind_ip}\n" if bind_ip else ""
    select_lines = ""
    if settings.get("group_select") and groups:
        entries: list[str] = []
        for group in groups:
            if not isinstance(group, dict) or not group.get("id"):
                continue
            unix = group_unix_name(str(group["id"]))
            label = _clean_text(group.get("label"), 64)
            if label and label != unix:
                entries.append(f"select-group = {unix}[{label}]")
            else:
                entries.append(f"select-group = {unix}")
        if entries:
            select_lines = "\n".join(entries) + "\n"
    ipv6_lines = ""
    if ipv6_raw:
        net6 = ipaddress.ip_network(ipv6_raw, strict=False)
        ipv6_lines = (
            f"ipv6-network = {net6}\n"
            f"ipv6-subnet-prefix = {IPV6_CLIENT_SUBNET_PREFIX}\n"
        )
    return f"""# ============================================================================
# fw01 OpenConnect (ocserv) configuration - GENERATED by scutarius.
# Source: /etc/scutarius/openconnect*.json - manual edits are overwritten.
# ============================================================================
# All user authentication (local ocpasswd users and LDAP/AD) is handled by
# the scutarius PAM helper /usr/local/sbin/scutarius-vpn-auth.
auth = "pam"

tcp-port = {int(settings["port"])}
udp-port = {int(settings["port"])}
{bind_line}run-as-user = ocserv
run-as-group = ocserv
socket-file = {OCSERV_SOCKET}
occtl-socket-file = {OCSERV_OCCTL_SOCKET}
pid-file = {OCSERV_PID}

server-cert = {OCSERV_CERT}
server-key = {OCSERV_KEY}

isolate-workers = true
max-clients = {int(settings["max_clients"])}
max-same-clients = {int(settings["max_same_clients"])}
try-mtu-discovery = true
cert-user-oid = 0.9.2342.19200300.100.1.1
auth-timeout = 240

use-occtl = true
log-level = 2

device = vpns
predictable-ips = true
ipv4-network = {net.network_address}
ipv4-netmask = {netmask}
{ipv6_lines}tunnel-all-dns = true
{dns_lines}

config-per-group = {OCSERV_GROUPS_DIR}
default-group-config = {OCSERV_GROUPS_DIR}vpn-default
{select_lines}
{route_lines}
"""


def render_group_config(
    group: dict, routes: list[str], ipv6_enabled: bool = True
) -> str:
    net = ipaddress.ip_network(group["network"], strict=False)
    lines = [
        "# ============================================================================",
        f"# fw01 OpenConnect group {group['id']} ({group['label']}) - GENERATED by scutarius",
        "# ============================================================================",
        f"ipv4-network = {net.network_address}",
        f"ipv4-netmask = {net.netmask}",
    ]
    ipv6_raw = str(group.get("ipv6_network") or "").strip()
    active_v6 = bool(ipv6_enabled and ipv6_raw)
    if active_v6:
        net6 = ipaddress.ip_network(ipv6_raw, strict=False)
        lines += [
            f"ipv6-network = {net6}",
            f"ipv6-subnet-prefix = {IPV6_CLIENT_SUBNET_PREFIX}",
        ]
    route_list = normalize_routes(routes)
    no_routes = list(group.get("no_routes") or [])
    dns_list = list(group.get("dns") or [])
    if not active_v6:
        route_list = [route for route in route_list if ":" not in route]
        no_routes = [route for route in no_routes if ":" not in str(route)]
        dns_list = [server for server in dns_list if ":" not in str(server)]
    for route in route_list:
        lines.append(f"route = {route}")
    for route in no_routes:
        lines.append(f"no-route = {route}")
    for server in dns_list:
        lines.append(f"dns = {server}")
    return "\n".join(lines) + "\n"


def render_auth_config(
    groups_state: dict,
    ldap_state: dict,
    radius_state: dict | None = None,
    totp_state: dict | None = None,
    settings: dict | None = None,
) -> str:
    groups_map: dict[str, dict] = {}
    order: list[str] = []
    for idx, group in enumerate(groups_state["groups"]):
        unix = group_unix_name(group["id"])
        order.append(unix)
        groups_map[unix] = {
            "gid": 40000 + idx,
            "id": group["id"],
            "label": group["label"],
            "ldap_groups": list(group.get("ldap_groups") or []),
            "radius_groups": list(group.get("radius_groups") or []),
            "totp_required": bool(group.get("totp_required", False)),
        }
    ldap = dict(ldap_state)
    user_groups = {
        str(name).casefold(): group_unix_name(str(group_id))
        for name, group_id in (ldap.pop("user_groups", {}) or {}).items()
    }
    ldap["user_groups"] = user_groups
    default_group = str(ldap.get("default_group") or "")
    ldap["default_group"] = group_unix_name(default_group) if default_group else ""

    radius = dict(radius_state or default_radius_settings())
    radius["user_groups"] = {
        str(name).casefold(): group_unix_name(str(group_id))
        for name, group_id in (radius.get("user_groups") or {}).items()
    }
    radius_default = str(radius.get("default_group") or "")
    radius["default_group"] = group_unix_name(radius_default) if radius_default else ""

    totp_entries = (totp_state or default_totp_state()).get("entries") or []
    totp_payload = {
        "secrets": {
            str(entry["username"]).casefold(): entry["secret"]
            for entry in totp_entries
        }
    }
    payload = {
        "local_passwd_file": OCSERV_PASSWD,
        "default_unix_group": group_unix_name("default"),
        "groups": groups_map,
        "group_order": order,
        "group_select": bool((settings or {}).get("group_select", False)),
        "lockout": {
            "enabled": bool((settings or {}).get("lockout_enabled", True)),
            "attempts": int((settings or {}).get("lockout_attempts", 5)),
            "seconds": int((settings or {}).get("lockout_minutes", 15)) * 60,
        },
        "ldap": ldap,
        "radius": radius,
        "totp": totp_payload,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def pam_ocserv_config() -> str:
    return (
        "# /etc/pam.d/ocserv - GENERATED by scutarius (OpenConnect)\n"
        "# Local ocpasswd users and LDAP/AD are verified by scutarius-vpn-auth.\n"
        "auth required pam_exec.so expose_authtok seteuid quiet /usr/local/sbin/scutarius-vpn-auth\n"
        "account required pam_permit.so\n"
    )


def normalize_username(value: object) -> str:
    name = str(value or "").strip()
    if not USERNAME_RE.fullmatch(name):
        raise OpenConnectError(
            "Ungueltiger Benutzername (2-32 Zeichen: Buchstaben, Ziffern, . _ -)"
        )
    return name


def validate_password(value: object) -> str:
    if not isinstance(value, str):
        raise OpenConnectError("Passwort ungueltig")
    if len(value) < 8:
        raise OpenConnectError("Passwort muss mindestens 8 Zeichen haben")
    if len(value) > 128:
        raise OpenConnectError("Passwort darf hoechstens 128 Zeichen haben")
    if any(ch in value for ch in "\r\n\x00"):
        raise OpenConnectError("Passwort darf keine Steuerzeichen enthalten")
    return value
