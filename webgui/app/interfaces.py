"""Interface/zone/VXLAN/bond/bridge/VRRP state, validation and renderers.

Phase 2 (Interfaces/L2):
  * Ethernet (speed/duplex/autoneg, flow-control/pause, loop-protect mapping)
  * MTU, MAC override and ARP modes on all interface kinds
  * VLANs (id, MTU, ARP, parent)
  * Bridges (STP none/stp/rstp + priority, PVID/ethertype, ports, VLAN filtering)
  * Bonds (slaves, mode, link monitoring, hash policy, min-links, LACP)
  * VXLAN (VTEP v4/v6, VNI, port, DF, MTU/ARP, bridge port/PVID)
  * VRRP instances rendered to keepalived

This module is used by the web app (validation/previews) and - authoritatively -
by the root helper. It never writes system files.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

import yaml

STATE_DIR = Path(os.environ.get("SCUTARIUS_STATE_DIR", "/etc/scutarius"))
INTERFACES_FILE = STATE_DIR / "interfaces.json"
NETPLAN_DIR = Path("/etc/netplan")
UNMANAGED_NETWORK_FILE = "99-scutarius-unmanaged.network"
UNMANAGED_NETWORK_TEXT = """# ============================================================================
# Scutarius: interfaces not managed by Scutarius stay unmanaged.
# Sorted after netplan's 10-netplan-*.network (managed interfaces) and before
# dracut's zzzz-dracut-default.network (DHCP=yes), so hot-added or otherwise
# unconfigured NICs never obtain DHCP addresses or default routes.
# ============================================================================
[Match]
Kind=!*
Type=!loopback

[Link]
Unmanaged=yes
"""

STATE_VERSION = 5
IF_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ZONE_RE = re.compile(r"^[a-z][a-z0-9_-]{1,15}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
LEASE_RE = re.compile(r"^\d{1,4}[smhd]$")
VRRP_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")

FIXED_ZONES = {
    "wan": {
        "label": "WAN",
        "color": "#f87171",
        "outbound": False,
        "management": False,
    },
    "lan": {
        "label": "LAN",
        "color": "#34d399",
        "outbound": True,
        "management": True,
    },
    "dmz": {
        "label": "DMZ",
        "color": "#fbbf24",
        "outbound": True,
        "management": False,
    },
    "mgmt": {
        "label": "MGMT",
        "color": "#60a5fa",
        "outbound": False,
        "management": True,
    },
}

DEFAULT_UPSTREAM = ["1.1.1.1", "9.9.9.9"]
DEFAULT_LEASE = "12h"
DEFAULT_MTU = 1500

IF_KINDS = ("physical", "vlan", "bridge", "bond", "vxlan")
ARP_MODES = ("enabled", "disabled", "proxy-arp", "reply-only", "local-proxy-arp")
STP_MODES = ("none", "stp", "rstp")
ETHERTYPES = {"8100": "802.1Q", "88a8": "802.1ad"}
BOND_MODES = (
    "802.3ad",
    "active-backup",
    "balance-rr",
    "balance-xor",
    "broadcast",
    "balance-tlb",
    "balance-alb",
)
BOND_HASH_POLICIES = ("layer2", "layer3+4", "layer2+3", "encap2+3", "encap3+4")
BOND_ARP_VALIDATE = ("none", "active", "backup", "all")
BOND_MONITORS = ("mii", "arp")
BOND_LACP_RATES = ("slow", "fast")
BOND_AD_SELECT = ("stable", "bandwidth", "count")
ETHTOOL_SPEEDS = (10, 100, 1000, 2500, 5000, 10000, 25000, 40000, 100000)
VRRP_AUTH_TYPES = ("none", "simple", "ah")


class InterfaceError(ValueError):
    pass


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------
def default_zones() -> dict:
    zones = {}
    for zid, cfg in FIXED_ZONES.items():
        zones[zid] = {**cfg, "fixed": True}
    return zones


def default_state() -> dict:
    return {
        "version": STATE_VERSION,
        "adopted": False,
        "zones": default_zones(),
        "interfaces": [],
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": list(DEFAULT_UPSTREAM)},
        "management": None,
    }


def load_state() -> dict:
    try:
        with open(INTERFACES_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else default_state()
    except (OSError, ValueError):
        return default_state()


def save_state(state: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = INTERFACES_FILE.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, INTERFACES_FILE)


# --------------------------------------------------------------------------
# validation helpers
# --------------------------------------------------------------------------
def _bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).lower() in ("1", "true", "yes", "on")


def _int(
    value: Any,
    what: str,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise InterfaceError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise InterfaceError(f"{what} ist ungueltig")
        try:
            if isinstance(value, int):
                number = value
            else:
                text = str(value).strip()
                if not re.fullmatch(r"-?\d+", text):
                    raise ValueError(text)
                number = int(text)
        except (TypeError, ValueError) as exc:
            raise InterfaceError(f"{what} ist ungueltig: {value!r}") from exc
    if minimum is not None and number < minimum:
        raise InterfaceError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise InterfaceError(f"{what} darf hoechstens {maximum} sein")
    return number


def _valid_name(value: Any) -> str:
    name = str(value or "").strip().lower()
    if not IF_RE.fullmatch(name):
        raise InterfaceError(
            f"Ungueltiger Interface-Name {value!r} (max. 15 Zeichen, a-z 0-9 _ . -)"
        )
    if name == "lo":
        raise InterfaceError("Das Loopback-Interface kann nicht verwaltet werden")
    return name


def _valid_zone_id(value: Any) -> str:
    zid = str(value or "").strip().lower()
    if not ZONE_RE.fullmatch(zid):
        raise InterfaceError(f"Ungueltige Zonen-ID {value!r}")
    return zid


def _valid_iface_label(value: Any) -> str:
    """Optional display alias for an interface (e.g. wan0/lan0)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 32:
        raise InterfaceError("Anzeigename darf hoechstens 32 Zeichen lang sein")
    if any(ord(char) < 32 or ord(char) == 127 for char in text):
        raise InterfaceError("Anzeigename darf keine Steuerzeichen enthalten")
    return text


def _valid_label(value: Any, fallback: str) -> str:
    text = str(value or fallback).strip()[:24]
    if not text:
        raise InterfaceError("Zonen-Label darf nicht leer sein")
    return text


def _valid_color(value: Any, fallback: str) -> str:
    text = str(value or fallback).strip()
    if not COLOR_RE.fullmatch(text):
        raise InterfaceError(f"Ungueltige Farbe {value!r} (Format #rrggbb)")
    return text.lower()


def _valid_ip(value: Any, what: str, version: int | None = None) -> str:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise InterfaceError(f"Ungueltige {what}: {value!r}") from exc
    if version is not None and addr.version != version:
        raise InterfaceError(f"{what} muss IPv{version} sein")
    return str(addr)


def _valid_iface_addr(value: Any) -> str:
    try:
        iface = ipaddress.ip_interface(str(value).strip())
    except ValueError as exc:
        raise InterfaceError(f"Ungueltige Adresse {value!r} (CIDR erwartet)") from exc
    return str(iface)


def _valid_mac(value: Any, what: str, allow_empty: bool = False) -> str:
    mac = str(value or "").strip().lower()
    if not mac:
        if allow_empty:
            return ""
        raise InterfaceError(f"{what} fehlt")
    if not MAC_RE.fullmatch(mac):
        raise InterfaceError(f"Ungueltige {what}: {value!r}")
    first = int(mac.split(":", 1)[0], 16)
    if first & 1:
        raise InterfaceError(f"{what} darf keine Multicast-MAC sein")
    if mac == "00:00:00:00:00:00":
        raise InterfaceError(f"{what} darf nicht die Null-MAC sein")
    return mac


def _valid_lease(value: Any) -> str:
    text = str(value or DEFAULT_LEASE).strip().lower()
    if not LEASE_RE.fullmatch(text):
        raise InterfaceError("Lease muss z. B. 12h, 1d, 30m sein")
    return text


def _valid_ip_list(
    value: Any, what: str, version: int = 4, max_items: int = 8
) -> list[str]:
    if value is None:
        items: list[str] = []
    elif isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    elif isinstance(value, str):
        items = re.split(r"[\s,;]+", value.strip())
    else:
        raise InterfaceError(f"{what} muss eine Liste sein")
    result: list[str] = []
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        address = _valid_ip(text, what, version)
        if address not in result:
            result.append(address)
    if len(result) > max_items:
        raise InterfaceError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    return result


def _valid_hostname(value: Any, what: str, allow_empty: bool = False) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        if allow_empty:
            return ""
        raise InterfaceError(f"{what} fehlt")
    if len(text) > 253:
        raise InterfaceError(f"{what} ist zu lang (max. 253 Zeichen)")
    labels = text.split(".")
    for label in labels:
        if not HOST_LABEL_RE.fullmatch(label):
            raise InterfaceError(
                f"Ungueltiger {what}: {value!r} (Labels a-z, 0-9, '-', nicht am Rand)"
            )
    return text


def _valid_vlan_id(value: Any, what: str = "VLAN-ID") -> int:
    vlan_id = _int(value, what, minimum=1, maximum=4094)
    return vlan_id


def _int_list(value: Any, what: str, minimum: int = 1, maximum: int = 4094) -> list[int]:
    if value is None:
        return []
    if isinstance(value, str):
        tokens = [part for part in re.split(r"[,\s;]+", value.strip()) if part]
    elif isinstance(value, (list, tuple, set)):
        tokens = list(value)
    else:
        tokens = [value]
    result: list[int] = []
    for token in tokens:
        if isinstance(token, str) and not token.strip():
            continue
        number = _int(token, what, minimum=minimum, maximum=maximum)
        if number not in result:
            result.append(number)
    return sorted(result)


def _valid_ethertype(value: Any) -> str:
    text = str(value or "8100").strip().lower().replace("0x", "")
    if text in ("802.1q", "8100"):
        return "8100"
    if text in ("802.1ad", "88a8"):
        return "88a8"
    raise InterfaceError("Ethertype muss 8100 (802.1Q) oder 88a8 (802.1ad) sein")


def _valid_arp_mode(value: Any) -> str:
    text = str(value or "enabled").strip().lower().replace("_", "-")
    aliases = {"on": "enabled", "off": "disabled", "proxy": "proxy-arp"}
    text = aliases.get(text, text)
    if text not in ARP_MODES:
        raise InterfaceError(
            "ARP-Modus muss enabled, disabled, proxy-arp, reply-only oder local-proxy-arp sein"
        )
    return text


def normalize_zones(raw: Any) -> dict:
    zones = default_zones()
    provided = raw if isinstance(raw, dict) else {}
    for zid, zone in provided.items():
        zid = _valid_zone_id(zid)
        if not isinstance(zone, dict):
            raise InterfaceError(f"Zone {zid} ist ungueltig")
        base = zones.get(zid, {"outbound": True, "management": False, "fixed": False})
        base["label"] = _valid_label(zone.get("label"), FIXED_ZONES.get(zid, {}).get("label", zid))
        base["color"] = _valid_color(zone.get("color"), FIXED_ZONES.get(zid, {}).get("color", "#94a3b8"))
        base["outbound"] = _bool(zone.get("outbound"), base.get("outbound", False))
        base["management"] = _bool(zone.get("management"), base.get("management", False))
        base["fixed"] = zid in FIXED_ZONES
        if zid == "wan":
            base["outbound"] = False
            base["management"] = False
        zones[zid] = base
    return zones


def _subnet(iface: dict, version: int = 4):
    for address in iface.get("addresses") or []:
        try:
            parsed = ipaddress.ip_interface(address)
        except ValueError:
            continue
        if parsed.version == version:
            return parsed.network
    return None


def _addresses_by_version(iface: dict) -> tuple[list[str], list[str]]:
    v4, v6 = [], []
    for address in iface.get("addresses") or []:
        parsed = ipaddress.ip_interface(address)
        (v4 if parsed.version == 4 else v6).append(address)
    return v4, v6


def _has_l3_config(item: dict) -> bool:
    if item.get("addresses") or item.get("dhcp4") or item.get("dhcp6") or item.get("accept_ra"):
        return True
    if item.get("gateway") or item.get("gateway6") or item.get("dns_servers"):
        return True
    if (item.get("dhcp_server") or {}).get("enabled"):
        return True
    if (item.get("dns") or {}).get("enabled"):
        return True
    if (item.get("ipv6_server") or {}).get("enabled"):
        return True
    return False


def _name_list(value: Any, what: str) -> list[str]:
    if value is None:
        raw: list[Any] = []
    elif isinstance(value, str):
        raw = [value]
    elif isinstance(value, (list, tuple, set)):
        raw = list(value)
    else:
        raw = [value]
    names: list[str] = []
    for entry in raw:
        name = _valid_name(entry)
        if name in names:
            raise InterfaceError(f"{what} sind doppelt")
        names.append(name)
    return names


IPV6_SERVER_MODES = ("slaac", "dhcpv6-stateless", "dhcpv6-stateful", "slaac-dhcpv6")


def default_ipv6_server() -> dict:
    return {
        "enabled": False,
        "mode": "slaac",
        "dns_servers": [],
        "lease_time_s": 3600,
        "ra_interval_s": 30,
        "router_lifetime_s": 1800,
        "pool_start": "",
        "pool_end": "",
        "ndp_proxy": False,
        "ndp_upstream": "",
    }


def _normalize_ipv6_server(raw: object, v6_addresses: list[str], zone: str) -> dict:
    server = default_ipv6_server()
    if raw is None:
        return server
    if not isinstance(raw, dict):
        raise InterfaceError("IPv6-Server-Konfiguration ist ungueltig")
    enabled = _bool(raw.get("enabled"), False)
    mode = str(raw.get("mode") or "slaac").strip().lower()
    if mode not in IPV6_SERVER_MODES:
        raise InterfaceError(
            "IPv6-Server-Modus muss slaac, dhcpv6-stateless, dhcpv6-stateful oder slaac-dhcpv6 sein"
        )
    dns_servers: list[str] = []
    raw_dns = raw.get("dns_servers") or []
    if isinstance(raw_dns, str):
        raw_dns = [part for part in re.split(r"[\s,;]+", raw_dns) if part]
    if not isinstance(raw_dns, list):
        raise InterfaceError("IPv6-DNS-Server muessen eine Liste sein")
    if len(raw_dns) > 4:
        raise InterfaceError("Hoechstens 4 IPv6-DNS-Server erlaubt")
    for entry in raw_dns:
        value = _valid_ip(entry, "IPv6-DNS-Server")
        if value not in dns_servers:
            dns_servers.append(value)
    lease_time_s = _int(raw.get("lease_time_s", 3600), "DHCPv6-Leasezeit (s)", 3600, 60, 604800)
    ra_interval_s = _int(raw.get("ra_interval_s", 30), "RA-Intervall (s)", 30, 4, 1800)
    router_lifetime_s = _int(
        raw.get("router_lifetime_s", 1800), "Router-Lebenszeit (s)", 1800, 0, 86400
    )
    pool_start = str(raw.get("pool_start") or "").strip()
    pool_end = str(raw.get("pool_end") or "").strip()
    ndp_proxy = _bool(raw.get("ndp_proxy"), False)
    ndp_upstream = str(raw.get("ndp_upstream") or "").strip().lower()
    if ndp_upstream:
        ndp_upstream = _valid_name(ndp_upstream)
    if ndp_proxy and not enabled:
        raise InterfaceError("NDP-Proxy benoetigt einen aktiven IPv6-Server")
    if enabled:
        if zone == "wan":
            raise InterfaceError("IPv6-Server ist nur in LAN/DMZ/MGMT-Zonen erlaubt")
        if not v6_addresses:
            raise InterfaceError(
                "IPv6-Server benoetigt eine statische IPv6-Adresse auf dem Interface"
            )
        network = ipaddress.ip_interface(v6_addresses[0]).network
        router_ip = ipaddress.ip_interface(v6_addresses[0]).ip
        if ndp_proxy and network.prefixlen != 64:
            raise InterfaceError(
                f"NDP-Proxy benoetigt ein /64-Interface-Netz (aktuell {network})"
            )
        if bool(pool_start) != bool(pool_end):
            raise InterfaceError("DHCPv6-Pool braucht Start- und Endadresse")
        if pool_start and pool_end:
            try:
                start_ip = ipaddress.ip_address(pool_start)
                end_ip = ipaddress.ip_address(pool_end)
            except ValueError as exc:
                raise InterfaceError("DHCPv6-Pooladresse ist ungueltig") from exc
            if start_ip.version != 6 or end_ip.version != 6:
                raise InterfaceError("DHCPv6-Pooladressen muessen IPv6 sein")
            if start_ip > end_ip:
                raise InterfaceError("DHCPv6-Pool startet nach seinem Ende")
            if start_ip not in network or end_ip not in network:
                raise InterfaceError("DHCPv6-Pool liegt nicht im Interface-Subnetz")
            if start_ip <= router_ip <= end_ip:
                raise InterfaceError("DHCPv6-Pool darf die Router-Adresse nicht enthalten")
            pool_start, pool_end = str(start_ip), str(end_ip)
        elif mode in ("dhcpv6-stateful", "slaac-dhcpv6"):
            base = int(network.network_address)
            if network.prefixlen <= 120:
                start_ip = ipaddress.ip_address(base + 100)
                end_ip = ipaddress.ip_address(base + 200)
                if start_ip in network and end_ip in network and not (start_ip <= router_ip <= end_ip):
                    pool_start, pool_end = str(start_ip), str(end_ip)
            if not pool_start:
                raise InterfaceError(
                    "DHCPv6-Stateful benoetigt Pool-Start/-Endadresse (Präfix zu klein für Auto-Pool)"
                )
    return {
        "enabled": enabled,
        "mode": mode,
        "dns_servers": dns_servers,
        "lease_time_s": lease_time_s,
        "ra_interval_s": ra_interval_s,
        "router_lifetime_s": router_lifetime_s,
        "pool_start": pool_start,
        "pool_end": pool_end,
        "ndp_proxy": ndp_proxy,
        "ndp_upstream": ndp_upstream,
    }


def address_entries(state: dict) -> list[dict]:
    """Return every configured interface IP with a speaking selection label."""
    entries: list[dict] = []
    for item in (state.get("interfaces") or []):
        if not isinstance(item, dict) or not item.get("name"):
            continue
        label = str(item.get("label") or item["name"])
        for address in item.get("addresses") or []:
            try:
                parsed = ipaddress.ip_interface(str(address))
            except ValueError:
                continue
            entries.append(
                {
                    "interface": str(item["name"]),
                    "name": str(item["name"]),
                    "label": label,
                    "zone": str(item.get("zone") or ""),
                    "ip": str(parsed.ip),
                    "cidr": str(parsed),
                    "version": parsed.version,
                    "display": f"{label}: {parsed.ip}",
                    "display_long": f"{label} ({item['name']}): {parsed.ip}",
                }
            )
    return entries


def wan_address_entries(state: dict) -> list[dict]:
    return [entry for entry in address_entries(state) if entry["zone"] == "wan"]


def effective_ipv6_dns_servers(iface: dict) -> list[str]:
    server = iface.get("ipv6_server") or {}
    configured = [str(item) for item in (server.get("dns_servers") or [])]
    if configured:
        return configured
    if (iface.get("dns") or {}).get("enabled"):
        for address in iface.get("addresses") or []:
            parsed = ipaddress.ip_interface(address)
            if parsed.version == 6:
                return [str(parsed.ip)]
    return []


def normalize_interface(raw: dict, zones: dict, inventory: list[dict] | None) -> dict:
    if not isinstance(raw, dict):
        raise InterfaceError("Interface-Eintrag ist ungueltig")
    name = _valid_name(raw.get("name"))
    kind = str(raw.get("kind", "physical")).lower()
    if kind not in IF_KINDS:
        raise InterfaceError(f"Unbekannter Interface-Typ {kind!r}")

    zone = str(raw.get("zone", "lan")).lower()
    if zone not in zones:
        raise InterfaceError(f"Zone {zone!r} existiert nicht")

    addresses: list[str] = []
    v4: list[str] = []
    v6: list[str] = []
    for address in raw.get("addresses") or []:
        canonical = _valid_iface_addr(address)
        parsed = ipaddress.ip_interface(canonical)
        if canonical in addresses:
            continue
        if parsed.version == 4:
            v4.append(canonical)
        else:
            v6.append(canonical)
        addresses.append(canonical)

    dhcp4 = _bool(raw.get("dhcp4"), False)
    dhcp6 = _bool(raw.get("dhcp6"), False)
    accept_ra = _bool(raw.get("accept-ra", raw.get("accept_ra")), False)
    dhcp_use_routes = _bool(
        raw.get("dhcp_use_routes", raw.get("dhcp_default_route")), True
    )
    # DHCP and additional static addresses may coexist (e.g. a DHCP WAN with
    # extra routed WAN IPs); gateways are still not allowed with DHCP below.

    gateway = raw.get("gateway") or ""
    if gateway:
        gateway = _valid_ip(gateway, "IPv4-Gateway", 4)
        if zone != "wan":
            raise InterfaceError("Ein Gateway ist nur im WAN erlaubt")
        if dhcp4:
            raise InterfaceError("Gateway kann nicht mit DHCPv4 kombiniert werden")
        if not v4:
            raise InterfaceError("IPv4-Gateway benoetigt eine statische IPv4-Adresse")
        gateway_addr = ipaddress.ip_address(gateway)
        if not any(
            gateway_addr in ipaddress.ip_interface(item).network for item in v4
        ):
            raise InterfaceError("Gateway liegt nicht im Interface-Subnetz")
    else:
        gateway = None

    gateway6 = raw.get("gateway6") or ""
    if gateway6:
        gateway6 = _valid_ip(gateway6, "IPv6-Gateway", 6)
        if zone != "wan":
            raise InterfaceError("Ein IPv6-Gateway ist nur im WAN erlaubt")
        if dhcp6:
            raise InterfaceError("IPv6-Gateway kann nicht mit DHCPv6 kombiniert werden")
        if not v6:
            raise InterfaceError("IPv6-Gateway benoetigt eine statische IPv6-Adresse")
        gateway6_addr = ipaddress.ip_address(gateway6)
        if not any(
            gateway6_addr in ipaddress.ip_interface(item).network for item in v6
        ):
            raise InterfaceError("IPv6-Gateway liegt nicht im Interface-Subnetz")
    else:
        gateway6 = None

    dns_servers = []
    for server in raw.get("dns_servers") or []:
        dns_servers.append(_valid_ip(server, "DNS-Server"))
    if dns_servers:
        if zone != "wan":
            raise InterfaceError("Host-DNS-Server sind nur im WAN erlaubt")
        if not addresses:
            raise InterfaceError("Host-DNS-Server benoetigen eine statische WAN-Adresse")

    default_mtu = 1450 if kind == "vxlan" else DEFAULT_MTU
    mtu = _int(raw.get("mtu", default_mtu), "MTU", default_mtu, 68, 65535)
    if (v6 or dhcp6 or accept_ra) and mtu < 1280:
        raise InterfaceError("MTU muss bei IPv6 mindestens 1280 sein")
    arp_mode = _valid_arp_mode(raw.get("arp_mode"))

    item: dict[str, Any] = {
        "name": name,
        "label": _valid_iface_label(raw.get("label")),
        "kind": kind,
        "zone": zone,
        "addresses": addresses,
        "dhcp4": dhcp4,
        "dhcp6": dhcp6,
        "accept_ra": accept_ra,
        "dhcp_use_routes": dhcp_use_routes,
        "gateway": gateway,
        "gateway6": gateway6,
        "dns_servers": dns_servers,
        "mtu": mtu,
        "arp_mode": arp_mode,
        "mac": "",
        "managed": True,
        "dhcp_server": {"enabled": False, "start": "", "end": "", "lease": DEFAULT_LEASE},
        "dns": {"enabled": False},
        "ipv6_server": _normalize_ipv6_server(raw.get("ipv6_server"), v6, zone),
    }

    if kind == "physical":
        mac = str(raw.get("mac") or "").strip().lower()
        if not mac and inventory:
            for link in inventory:
                if link.get("name") == name or link.get("mac") == name:
                    mac = str(link.get("mac") or "").lower()
                    break
        if not MAC_RE.fullmatch(mac):
            raise InterfaceError(f"Physisches Interface {name} benoetigt eine gueltige MAC")
        if inventory is not None:
            found = next(
                (
                    link
                    for link in inventory
                    if link.get("mac") == mac and link.get("kind") == "physical"
                ),
                None,
            )
            if found is None:
                raise InterfaceError(f"MAC {mac} wurde nicht gefunden")
        item["mac"] = mac
        item["mac_override"] = _valid_mac(
            raw.get("mac_override"), "MAC-Override", allow_empty=True
        )
        autoneg = _bool(raw.get("autoneg"), True)
        speed = _int(raw.get("speed", 0), "Geschwindigkeit", 0, 0, 1000000)
        duplex = str(raw.get("duplex") or "").strip().lower()
        if autoneg:
            speed = 0
            duplex = ""
        else:
            if speed not in ETHTOOL_SPEEDS:
                raise InterfaceError(
                    "Bei deaktivierter Autonegotiation muss eine unterstuetzte Geschwindigkeit gewaehlt werden"
                )
            if duplex not in ("full", "half"):
                raise InterfaceError("Bei deaktivierter Autonegotiation muss Duplex full/half sein")
        item["autoneg"] = autoneg
        item["speed"] = speed
        item["duplex"] = duplex
        pause_mode = str(raw.get("pause_mode") or "auto").strip().lower()
        if pause_mode not in ("auto", "manual"):
            raise InterfaceError("Flow-Control-Modus muss auto oder manual sein")
        item["pause_mode"] = pause_mode
        item["pause_rx"] = _bool(raw.get("pause_rx"), False)
        item["pause_tx"] = _bool(raw.get("pause_tx"), False)
        item["loop_protect"] = _bool(raw.get("loop_protect"), False)

    elif kind == "vlan":
        link = _valid_name(raw.get("link"))
        vlan_id = _valid_vlan_id(raw.get("id"), "VLAN-ID")
        expected = f"{link}.{vlan_id}"
        if len(expected) > 15:
            raise InterfaceError("VLAN-Name ist zu lang (Parent zu lang)")
        if name != expected:
            raise InterfaceError(f"VLAN-Name muss {expected} sein")
        item["link"] = link
        item["id"] = vlan_id
        item["mac"] = _valid_mac(raw.get("mac"), "MAC-Override", allow_empty=True)

    elif kind == "bridge":
        members = _name_list(raw.get("members"), "Bridge-Mitglieder")
        if not members:
            raise InterfaceError("Eine Bridge benoetigt mindestens ein Mitglied")
        stp_raw = raw.get("stp_mode")
        if stp_raw is None:
            stp_mode = "stp" if _bool(raw.get("stp"), False) else "none"
        else:
            stp_mode = str(stp_raw).strip().lower()
        if stp_mode not in STP_MODES:
            raise InterfaceError("STP-Modus muss none, stp oder rstp sein")
        stp_priority = _int(raw.get("stp_priority", 32768), "STP-Prioritaet", 32768, 0, 61440)
        if stp_priority % 4096 != 0:
            raise InterfaceError("STP-Prioritaet muss ein Vielfaches von 4096 sein")
        vlan_filtering = _bool(raw.get("vlan_filtering"), False)
        pvid = _valid_vlan_id(raw.get("pvid", 1), "Bridge-PVID")
        ethertype = _valid_ethertype(raw.get("ethertype", "8100"))
        port_raw = raw.get("port_vlans") if isinstance(raw.get("port_vlans"), dict) else {}
        port_vlans: dict[str, dict] = {}
        for member in members:
            entry = port_raw.get(member) if isinstance(port_raw.get(member), dict) else {}
            port_pvid = _valid_vlan_id(entry.get("pvid", pvid), f"Port-PVID {member}")
            tagged = _int_list(entry.get("tagged"), f"Tagged-VLANs {member}")
            untagged = _int_list(entry.get("untagged"), f"Untagged-VLANs {member}")
            if port_pvid in tagged:
                raise InterfaceError(f"Port {member}: PVID {port_pvid} darf nicht tagged sein")
            if port_pvid in untagged:
                raise InterfaceError(f"Port {member}: PVID {port_pvid} nicht zusaetzlich als untagged eintragen")
            if set(tagged) & set(untagged):
                raise InterfaceError(f"Port {member}: VLANs sind gleichzeitig tagged und untagged")
            port_vlans[member] = {
                "pvid": port_pvid,
                "tagged": tagged,
                "untagged": untagged,
            }
        item["members"] = members
        item["member_macs"] = {}
        item["stp"] = stp_mode != "none"
        item["stp_mode"] = stp_mode
        item["stp_priority"] = stp_priority
        item["vlan_filtering"] = vlan_filtering
        item["pvid"] = pvid
        item["ethertype"] = ethertype
        item["port_vlans"] = port_vlans
        item["mac"] = _valid_mac(raw.get("mac"), "MAC-Override", allow_empty=True)

    elif kind == "bond":
        slaves = _name_list(raw.get("slaves"), "Bond-Slaves")
        if not slaves:
            raise InterfaceError("Ein Bond benoetigt mindestens einen Slave")
        mode = str(raw.get("mode") or "active-backup").strip().lower()
        if mode not in BOND_MODES:
            raise InterfaceError(f"Unbekannter Bond-Modus {mode!r}")
        monitor = str(raw.get("monitor") or "mii").strip().lower()
        if monitor not in BOND_MONITORS:
            raise InterfaceError("Link-Monitoring muss mii oder arp sein")
        mii_interval = _int(
            raw.get("mii_interval", raw.get("mii-monitor-interval", 100)),
            "MII-Intervall",
            100,
            0,
            60000,
        )
        arp_interval = _int(
            raw.get("arp_interval", raw.get("arp-interval", 0)),
            "ARP-Intervall",
            0,
            0,
            60000,
        )
        if monitor == "mii" and mii_interval < 1:
            raise InterfaceError("MII-Intervall muss mindestens 1 ms sein")
        if monitor == "arp" and arp_interval < 1:
            raise InterfaceError("ARP-Intervall muss mindestens 1 ms sein")
        arp_targets: list[str] = []
        raw_targets = raw.get("arp_targets")
        if raw_targets is None:
            raw_targets = raw.get("arp-ip-targets")
        if isinstance(raw_targets, str):
            raw_targets = [part for part in re.split(r"[,\s;]+", raw_targets.strip()) if part]
        for entry in raw_targets or []:
            address = _valid_ip(entry, "ARP-Ziel", 4)
            if address not in arp_targets:
                arp_targets.append(address)
        if len(arp_targets) > 16:
            raise InterfaceError("Bond unterstuetzt hoechstens 16 ARP-Ziele")
        if monitor == "arp" and not arp_targets:
            raise InterfaceError("ARP-Monitoring benoetigt mindestens ein IPv4-Ziel")
        arp_validate = str(raw.get("arp_validate") or "none").strip().lower()
        if arp_validate not in BOND_ARP_VALIDATE:
            raise InterfaceError("ARP-Validierung muss none, active, backup oder all sein")
        hash_policy = str(
            raw.get("transmit_hash_policy") or raw.get("transmit-hash-policy") or "layer2"
        ).strip().lower()
        if hash_policy not in BOND_HASH_POLICIES:
            raise InterfaceError(
                "Transmit-Hash-Policy muss layer2, layer2+3, layer3+4, encap2+3 oder encap3+4 sein"
            )
        min_links = _int(raw.get("min_links", raw.get("min-links", 0)), "Min-Links", 0, 0, 255)
        lacp_rate = str(raw.get("lacp_rate") or raw.get("lacp-rate") or "slow").strip().lower()
        if lacp_rate not in BOND_LACP_RATES:
            raise InterfaceError("LACP-Rate muss slow oder fast sein")
        lacp_active = _bool(raw.get("lacp_active", raw.get("lacp-active")), True)
        lacp_user_key = _int(
            raw.get("lacp_user_key", raw.get("lacp-user-key", 0)),
            "LACP-User-Key",
            0,
            0,
            1023,
        )
        ad_select = str(raw.get("ad_select") or raw.get("ad-select") or "stable").strip().lower()
        if ad_select not in BOND_AD_SELECT:
            raise InterfaceError("LACP Ad-Select muss stable, bandwidth oder count sein")
        item["slaves"] = slaves
        item["mode"] = mode
        item["monitor"] = monitor
        item["mii_interval"] = mii_interval
        item["arp_interval"] = arp_interval
        item["arp_targets"] = arp_targets
        item["arp_validate"] = arp_validate
        item["transmit_hash_policy"] = hash_policy
        item["min_links"] = min_links
        item["lacp_rate"] = lacp_rate
        item["lacp_active"] = lacp_active
        item["lacp_user_key"] = lacp_user_key
        item["ad_select"] = ad_select
        item["mac"] = _valid_mac(raw.get("mac"), "MAC-Override", allow_empty=True)

    elif kind == "vxlan":
        link = _valid_name(raw.get("link"))
        vni = _int(raw.get("id"), "VXLAN-ID (VNI)", minimum=1, maximum=16777215)
        family_raw = str(raw.get("family") or "").strip().lower()
        if family_raw in ("", "ipv4", "4", "v4"):
            family = "ipv4" if family_raw else ""
        elif family_raw in ("ipv6", "6", "v6"):
            family = "ipv6"
        else:
            raise InterfaceError("VXLAN-IP-Version muss ipv4 oder ipv6 sein")
        if not family:
            try:
                family = "ipv4" if ipaddress.ip_address(str(raw.get("local", "")).strip()).version == 4 else "ipv6"
            except ValueError as exc:
                raise InterfaceError("VXLAN Local-IP ist ungueltig") from exc
        version = 4 if family == "ipv4" else 6
        local = _valid_ip(raw.get("local"), "VXLAN Local-IP", version)
        remote = _valid_ip(raw.get("remote"), "VXLAN Remote-IP", version)
        port = _int(raw.get("port", 4789), "VXLAN-Port", 4789, 1, 65535)
        item["link"] = link
        item["id"] = vni
        item["family"] = family
        item["local"] = local
        item["remote"] = remote
        item["port"] = port
        item["df"] = _bool(raw.get("df"), True)
        item["mac"] = _valid_mac(raw.get("mac"), "MAC-Override", allow_empty=True)

    # DHCP server
    dhcp_raw = raw.get("dhcp_server") if isinstance(raw.get("dhcp_server"), dict) else {}
    dhcp_enabled = _bool(dhcp_raw.get("enabled"), False)
    dhcp_dns = _valid_ip_list(dhcp_raw.get("dns_servers"), "DHCP-DNS-Server", 4)
    dhcp_ntp = _valid_ip_list(dhcp_raw.get("ntp_servers"), "DHCP-NTP-Server", 4)
    dhcp_domain = _valid_hostname(dhcp_raw.get("domain"), "DHCP-Domain", allow_empty=True)
    dhcp_gateway_raw = str(dhcp_raw.get("gateway") or "").strip()
    dhcp_gateway = (
        _valid_ip(dhcp_gateway_raw, "DHCP-Gateway", 4) if dhcp_gateway_raw else ""
    )
    dhcp_mtu = _int(dhcp_raw.get("mtu") or 0, "DHCP-MTU", 0, 0, 9000)
    if dhcp_mtu and dhcp_mtu < 576:
        raise InterfaceError("DHCP-MTU muss leer/0 (aus) oder 576-9000 sein")
    dhcp_extra = {
        "dns_servers": dhcp_dns,
        "ntp_servers": dhcp_ntp,
        "domain": dhcp_domain,
        "gateway": dhcp_gateway,
        "mtu": dhcp_mtu,
    }
    if dhcp_enabled:
        if zone == "wan":
            raise InterfaceError("DHCP-Server ist im WAN nicht erlaubt")
        if not v4:
            raise InterfaceError("DHCP-Server benoetigt eine statische IPv4-Adresse")
        network = ipaddress.ip_interface(v4[0]).network
        router_ip = ipaddress.ip_interface(v4[0]).ip
        start = _valid_ip(dhcp_raw.get("start"), "DHCP-Start", 4)
        end = _valid_ip(dhcp_raw.get("end"), "DHCP-Ende", 4)
        start_ip = ipaddress.ip_address(start)
        end_ip = ipaddress.ip_address(end)
        if start_ip not in network or end_ip not in network:
            raise InterfaceError("DHCP-Range liegt nicht im Interface-Subnetz")
        if start_ip >= end_ip:
            raise InterfaceError("DHCP-Start muss vor DHCP-Ende liegen")
        if start_ip == router_ip or end_ip == router_ip:
            raise InterfaceError("DHCP-Range darf die Router-IP nicht enthalten")
        if int(end_ip) - int(start_ip) < 1:
            raise InterfaceError("DHCP-Range ist zu klein")
        if dhcp_gateway:
            gateway_ip = ipaddress.ip_address(dhcp_gateway)
            if gateway_ip not in network:
                raise InterfaceError("DHCP-Gateway liegt nicht im Interface-Subnetz")
            if start_ip <= gateway_ip <= end_ip:
                raise InterfaceError("DHCP-Gateway darf nicht in der DHCP-Range liegen")
        item["dhcp_server"] = {
            "enabled": True,
            "start": start,
            "end": end,
            "lease": _valid_lease(dhcp_raw.get("lease")),
            **dhcp_extra,
        }
    else:
        item["dhcp_server"] = {
            "enabled": False,
            "start": str(dhcp_raw.get("start") or ""),
            "end": str(dhcp_raw.get("end") or ""),
            "lease": _valid_lease(dhcp_raw.get("lease")),
            **dhcp_extra,
        }

    # DNS server
    dns_raw = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}
    dns_enabled = _bool(dns_raw.get("enabled"), False)
    if dns_enabled:
        if zone == "wan":
            raise InterfaceError("DNS-Server ist im WAN nicht erlaubt")
        if not addresses:
            raise InterfaceError("DNS-Server benoetigt eine statische Interface-Adresse")
    item["dns"] = {"enabled": dns_enabled}

    return item


def membership_maps(interfaces: list[dict]) -> dict:
    """Return bridge-of/bond-of port maps for a normalized interface list."""
    bridge_of: dict[str, str] = {}
    bond_of: dict[str, str] = {}
    for item in interfaces:
        if item.get("kind") == "bridge":
            for member in item.get("members") or []:
                bridge_of[member] = item["name"]
        elif item.get("kind") == "bond":
            for slave in item.get("slaves") or []:
                bond_of[slave] = item["name"]
    return {"bridge_of": bridge_of, "bond_of": bond_of}


def enslaved_names(interfaces: list[dict]) -> set[str]:
    maps = membership_maps(interfaces)
    return set(maps["bridge_of"]) | set(maps["bond_of"])


def _vrrp_text_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in re.split(r"[,\s;]+", value.strip()) if part]
    if isinstance(value, list):
        return [str(item or "").strip() for item in value if str(item or "").strip()]
    raise InterfaceError("VRRP-Liste ist ungueltig")


def _vrrp_host(value: Any, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > 253:
        raise InterfaceError(f"{what} ist zu lang")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", text):
        raise InterfaceError(f"{what} ist ungueltig: {value!r}")
    return text


def _normalize_vrrp_health(raw: Any) -> dict:
    defaults = {
        "enabled": False,
        "kind": "ping",
        "target": "",
        "port": 0,
        "interval": 5,
        "timeout": 2,
        "failures": 3,
        "weight": 20,
    }
    if raw is None:
        return defaults
    if not isinstance(raw, dict):
        raise InterfaceError("VRRP-Health-Check ist ungueltig")
    enabled = _bool(raw.get("enabled"), False)
    kind = str(raw.get("kind") or "ping").strip().lower()
    if kind not in ("ping", "tcp"):
        raise InterfaceError("VRRP-Health-Check-Typ muss ping oder tcp sein")
    target = _vrrp_host(raw.get("target"), "VRRP-Health-Check-Ziel")
    port = _int(raw.get("port"), "VRRP-Health-Check-Port", 0, 0, 65535)
    interval = _int(raw.get("interval"), "VRRP-Health-Check-Intervall", 5, 1, 60)
    timeout = _int(raw.get("timeout"), "VRRP-Health-Check-Timeout", 2, 1, 10)
    failures = _int(raw.get("failures"), "VRRP-Health-Check-Fehlversuche", 3, 1, 10)
    weight = _int(raw.get("weight"), "VRRP-Health-Check-Gewicht", 20, 1, 100)
    if enabled:
        if not target:
            raise InterfaceError("VRRP-Health-Check aktiv: Ziel angeben")
        if kind == "tcp" and not (1 <= port <= 65535):
            raise InterfaceError("VRRP-Health-Check TCP: Port 1-65535 angeben")
        if timeout > interval:
            raise InterfaceError("VRRP-Health-Check-Timeout darf nicht groesser als das Intervall sein")
    if kind == "ping":
        port = 0
    return {
        "enabled": enabled,
        "kind": kind,
        "target": target,
        "port": port,
        "interval": interval,
        "timeout": timeout,
        "failures": failures,
        "weight": weight,
    }


def _normalize_vrrp(
    raw_vrrp: Any,
    interfaces_by_name: dict[str, dict],
    enslaved: set[str],
) -> list[dict]:
    if raw_vrrp is None:
        return []
    if not isinstance(raw_vrrp, list):
        raise InterfaceError("vrrp muss eine Liste sein")
    result: list[dict] = []
    names: set[str] = set()
    seen_ids: set[tuple[str, int]] = set()
    for raw in raw_vrrp:
        if not isinstance(raw, dict):
            raise InterfaceError("VRRP-Eintrag ist ungueltig")
        name = str(raw.get("name") or "").strip()
        if not VRRP_NAME_RE.fullmatch(name):
            raise InterfaceError(
                f"Ungueltiger VRRP-Name {raw.get('name')!r} (Buchstabe am Anfang, a-z A-Z 0-9 _ -, max. 32)"
            )
        if name in names:
            raise InterfaceError(f"Doppelter VRRP-Name {name}")
        interface = _valid_name(raw.get("interface"))
        if interface not in interfaces_by_name:
            raise InterfaceError(f"VRRP-Interface {interface} ist nicht konfiguriert")
        if interface in enslaved:
            raise InterfaceError(
                f"VRRP-Interface {interface} ist Bridge-Port oder Bond-Slave - bitte die Bridge/den Bond verwenden"
            )
        vrid = _int(raw.get("vrid"), "VRRP-ID", minimum=1, maximum=255)
        priority = _int(raw.get("priority", 100), "VRRP-Prioritaet", 100, 1, 254)
        advert_int = _int(raw.get("advert_int", 1), "VRRP-Intervall", 1, 1, 255)
        version = _int(raw.get("version", 2), "VRRP-Version", 2, 2, 3)
        if version not in (2, 3):
            raise InterfaceError("VRRP-Version muss 2 oder 3 sein")
        family = str(raw.get("family") or "ipv4").strip().lower()
        if family not in ("ipv4", "ipv6"):
            raise InterfaceError("VRRP-Protokoll muss ipv4 oder ipv6 sein")
        if version == 2 and family != "ipv4":
            raise InterfaceError("VRRPv2 unterstuetzt nur IPv4")
        auth_type = str(raw.get("auth_type") or "none").strip().lower()
        auth_type = {"pass": "simple", "password": "simple"}.get(auth_type, auth_type)
        if auth_type not in VRRP_AUTH_TYPES:
            raise InterfaceError("VRRP-Authentifizierung muss none, simple oder ah sein")
        auth_pass = str(raw.get("auth_pass") or "")
        if version == 3 and auth_type != "none":
            raise InterfaceError("VRRPv3 (RFC 5798) unterstuetzt keine Authentifizierung")
        if auth_type == "none":
            auth_pass = ""
        else:
            if not (1 <= len(auth_pass) <= 8) or any(not (33 <= ord(ch) <= 126) for ch in auth_pass):
                raise InterfaceError("VRRP-Auth-Passwort muss 1-8 druckbare ASCII-Zeichen ohne Leerzeichen haben")
        raw_vips = raw.get("vips")
        if isinstance(raw_vips, str):
            vips_raw = [part for part in re.split(r"[,\s;]+", raw_vips.strip()) if part]
        elif isinstance(raw_vips, list):
            vips_raw = list(raw_vips)
        else:
            vips_raw = []
        if not vips_raw:
            raise InterfaceError(f"VRRP {name} benoetigt mindestens eine virtuelle IP")
        if len(vips_raw) > 16:
            raise InterfaceError(f"VRRP {name} unterstuetzt hoechstens 16 virtuelle IPs")
        vips: list[str] = []
        expected_version = 4 if family == "ipv4" else 6
        for vip in vips_raw:
            try:
                parsed = ipaddress.ip_interface(str(vip).strip())
            except ValueError as exc:
                raise InterfaceError(f"Ungueltige virtuelle IP {vip!r}") from exc
            if parsed.version != expected_version:
                raise InterfaceError(
                    f"Virtuelle IP {vip!r} passt nicht zu VRRP-Protokoll {family}"
                )
            canonical = str(parsed)
            if canonical not in vips:
                vips.append(canonical)
        if (interface, vrid) in seen_ids:
            raise InterfaceError(
                f"VRRP-ID {vrid} ist auf Interface {interface} doppelt vergeben"
            )
        seen_ids.add((interface, vrid))
        names.add(name)
        unicast = _bool(raw.get("unicast"), False)
        unicast_src = str(raw.get("unicast_src") or "").strip()
        if unicast_src:
            try:
                parsed_src = ipaddress.ip_address(unicast_src)
            except ValueError as exc:
                raise InterfaceError(f"Ungueltige Unicast-Quell-IP {unicast_src!r}") from exc
            if parsed_src.version != expected_version:
                raise InterfaceError("Unicast-Quell-IP passt nicht zur VRRP-Protokollfamilie")
            unicast_src = str(parsed_src)
        raw_peers = _vrrp_text_list(raw.get("unicast_peer") or raw.get("unicast_peers"))
        if len(raw_peers) > 16:
            raise InterfaceError(f"VRRP {name} unterstuetzt hoechstens 16 Unicast-Peers")
        unicast_peer: list[str] = []
        for peer in raw_peers:
            try:
                parsed_peer = ipaddress.ip_address(peer)
            except ValueError as exc:
                raise InterfaceError(f"Ungueltige Unicast-Peer-IP {peer!r}") from exc
            if parsed_peer.version != expected_version:
                raise InterfaceError("Unicast-Peer-IP passt nicht zur VRRP-Protokollfamilie")
            canonical_peer = str(parsed_peer)
            if canonical_peer not in unicast_peer:
                unicast_peer.append(canonical_peer)
        if unicast and not unicast_peer:
            raise InterfaceError(f"VRRP {name}: Unicast benoetigt mindestens einen Peer")
        track_interfaces: list[str] = []
        for tracked in _vrrp_text_list(raw.get("track_interfaces")):
            tracked = tracked.strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", tracked):
                raise InterfaceError(f"Ungueltiges Track-Interface {tracked!r}")
            if tracked not in interfaces_by_name:
                raise InterfaceError(f"Track-Interface {tracked} ist nicht konfiguriert")
            if tracked not in track_interfaces:
                track_interfaces.append(tracked)
        if len(track_interfaces) > 16:
            raise InterfaceError(f"VRRP {name} unterstuetzt hoechstens 16 Track-Interfaces")
        health_check = _normalize_vrrp_health(raw.get("health_check"))
        result.append(
            {
                "name": name,
                "interface": interface,
                "vrid": vrid,
                "priority": priority,
                "advert_int": advert_int,
                "preempt": _bool(raw.get("preempt"), True),
                "version": version,
                "family": family,
                "auth_type": auth_type,
                "auth_pass": auth_pass,
                "vips": vips,
                "unicast": unicast,
                "unicast_src": unicast_src,
                "unicast_peer": unicast_peer,
                "track_interfaces": track_interfaces,
                "health_check": health_check,
            }
        )
    result.sort(key=lambda entry: entry["name"])
    return result


def _normalize_dhcp_static(
    raw_static: Any,
    interfaces_by_name: dict[str, dict],
    enslaved: set[str],
) -> list[dict]:
    if raw_static is None:
        return []
    if not isinstance(raw_static, list):
        raise InterfaceError("dhcp_static muss eine Liste sein")
    result: list[dict] = []
    ids: set[str] = set()
    seen_mac: set[tuple[str, str]] = set()
    seen_ip: set[tuple[str, str]] = set()
    for raw in raw_static:
        if not isinstance(raw, dict):
            raise InterfaceError("Statischer DHCP-Eintrag ist ungueltig")
        ident = str(raw.get("id") or "").strip()[:32] or uuid.uuid4().hex[:12]
        if ident in ids:
            raise InterfaceError(f"Doppelte ID im statischen DHCP-Eintrag: {ident}")
        ids.add(ident)
        interface = _valid_name(raw.get("interface"))
        iface = interfaces_by_name.get(interface)
        if iface is None:
            raise InterfaceError(f"Statische DHCP-Lease: Interface {interface} ist nicht konfiguriert")
        if interface in enslaved:
            raise InterfaceError(
                f"Statische DHCP-Lease: Interface {interface} ist Bridge-Port oder Bond-Slave"
            )
        if not (iface.get("dhcp_server") or {}).get("enabled"):
            raise InterfaceError(
                f"Statische DHCP-Lease: DHCP-Server auf {interface} ist nicht aktiv"
            )
        v4 = next((value for value in iface.get("addresses") or [] if ":" not in value), None)
        if not v4:
            raise InterfaceError(
                f"Statische DHCP-Lease: Interface {interface} hat keine statische IPv4-Adresse"
            )
        mac = _valid_mac(raw.get("mac"), "MAC-Adresse")
        ip = _valid_ip(raw.get("ip"), "Lease-IP", 4)
        ip_obj = ipaddress.ip_address(ip)
        addr = ipaddress.ip_interface(v4)
        network = addr.network
        if ip_obj not in network:
            raise InterfaceError(
                f"Statische DHCP-Lease: IP {ip} liegt nicht im Subnetz {network} von {interface}"
            )
        if ip_obj == addr.ip:
            raise InterfaceError(
                f"Statische DHCP-Lease: IP {ip} ist die Router-Adresse von {interface}"
            )
        if network.prefixlen <= 30 and ip_obj in (network.network_address, network.broadcast_address):
            raise InterfaceError(
                f"Statische DHCP-Lease: IP {ip} ist Netz- oder Broadcast-Adresse von {network}"
            )
        hostname = _valid_hostname(raw.get("hostname"), "Hostname", allow_empty=True)
        if (interface, mac) in seen_mac:
            raise InterfaceError(
                f"Statische DHCP-Lease: MAC {mac} ist auf {interface} bereits vergeben"
            )
        if (interface, ip) in seen_ip:
            raise InterfaceError(
                f"Statische DHCP-Lease: IP {ip} ist auf {interface} bereits vergeben"
            )
        seen_mac.add((interface, mac))
        seen_ip.add((interface, ip))
        result.append(
            {
                "id": ident,
                "interface": interface,
                "mac": mac,
                "ip": ip,
                "hostname": hostname,
            }
        )
    result.sort(key=lambda entry: (entry["interface"], entry["ip"], entry["mac"]))
    return result


def _normalize_dns_static(raw_static: Any) -> list[dict]:
    if raw_static is None:
        return []
    if not isinstance(raw_static, list):
        raise InterfaceError("dns_static muss eine Liste sein")
    result: list[dict] = []
    ids: set[str] = set()
    names: dict[str, set[str]] = {}
    for raw in raw_static:
        if not isinstance(raw, dict):
            raise InterfaceError("Statischer DNS-Eintrag ist ungueltig")
        ident = str(raw.get("id") or "").strip()[:32] or uuid.uuid4().hex[:12]
        if ident in ids:
            raise InterfaceError(f"Doppelte ID im statischen DNS-Eintrag: {ident}")
        ids.add(ident)
        name = _valid_hostname(raw.get("name"), "DNS-Name")
        record_type = str(raw.get("type") or "").strip().upper()
        if record_type not in ("A", "AAAA", "CNAME"):
            raise InterfaceError("DNS-Typ muss A, AAAA oder CNAME sein")
        value_raw = str(raw.get("value") or "").strip()
        if record_type == "A":
            value = _valid_ip(value_raw, "A-Adresse", 4)
        elif record_type == "AAAA":
            value = _valid_ip(value_raw, "AAAA-Adresse", 6)
        else:
            value = _valid_hostname(value_raw, "CNAME-Ziel")
            if value == name:
                raise InterfaceError(f"CNAME {name} darf nicht auf sich selbst zeigen")
        existing_types = names.get(name, set())
        if record_type == "CNAME":
            if existing_types:
                raise InterfaceError(
                    f"DNS-Name {name}: CNAME kann nicht mit anderen Eintraegen kombiniert werden"
                )
        else:
            if "CNAME" in existing_types or record_type in existing_types:
                raise InterfaceError(
                    f"DNS-Name {name}: CNAME oder {record_type}-Eintrag bereits vorhanden"
                )
        names.setdefault(name, set()).add(record_type)
        result.append(
            {
                "id": ident,
                "name": name,
                "type": record_type,
                "value": value,
            }
        )
    result.sort(key=lambda entry: (entry["name"], entry["type"], entry["value"]))
    return result


def _check_cycles(graph: dict[str, list[str]]) -> None:
    state: dict[str, int] = {}
    stack: list[str] = []

    def visit(node: str) -> None:
        mark = state.get(node, 0)
        if mark == 2:
            return
        if mark == 1:
            try:
                start = stack.index(node)
                cycle = " -> ".join(stack[start:] + [node])
            except ValueError:
                cycle = node
            raise InterfaceError(f"Zirkulaere Interface-Abhaengigkeit: {cycle}")
        state[node] = 1
        stack.append(node)
        for dep in graph.get(node, []):
            visit(dep)
        stack.pop()
        state[node] = 2

    for node in graph:
        visit(node)


def normalize_state(
    data: dict,
    inventory: list[dict] | None = None,
    strict: bool = True,
) -> dict:
    """Validate/normalize a state.

    strict=True is used by the root helper (plan/apply/adoption). The web app
    saves drafts with strict=False so multi-step edits are possible; plan/apply
    then reports what is still missing.
    """
    if not isinstance(data, dict):
        raise InterfaceError("Zustand ist ungueltig")

    zones = normalize_zones(data.get("zones"))
    raw_interfaces = data.get("interfaces") or []
    if not isinstance(raw_interfaces, list):
        raise InterfaceError("interfaces muss eine Liste sein")
    raw_list = []
    for raw in raw_interfaces:
        if not isinstance(raw, dict):
            raise InterfaceError("Interface-Eintrag ist ungueltig")
        raw_list.append(copy.deepcopy(raw))
    existing_names = {str(raw.get("name") or "").strip().lower() for raw in raw_list}

    # Backward compatibility: older states only listed physical bridge member
    # NICs inside bridge.members (and bridges no longer dropped them). Synthesize
    # those physical interface entries from member_macs or the live inventory.
    extra_raw: list[dict] = []
    for raw in list(raw_list):
        kind = str(raw.get("kind") or "").lower()
        if kind == "bridge":
            members_raw = raw.get("members") or []
            if isinstance(members_raw, str):
                members_raw = [members_raw]
            macs = raw.get("member_macs") if isinstance(raw.get("member_macs"), dict) else {}
            for member_raw in members_raw:
                member = str(member_raw or "").strip().lower()
                if not member or member in existing_names:
                    continue
                mac = str(macs.get(member) or "").strip().lower()
                if inventory is not None:
                    link = next(
                        (
                            entry
                            for entry in inventory
                            if entry.get("name") == member and entry.get("kind") == "physical"
                        ),
                        None,
                    )
                    if not mac and link:
                        mac = str(link.get("mac") or "").lower()
                if not MAC_RE.fullmatch(mac):
                    raise InterfaceError(
                        f"Bridge-Mitglied {member} ist nicht als physisches Interface konfiguriert"
                    )
                extra_raw.append(
                    {
                        "name": member,
                        "label": "",
                        "kind": "physical",
                        "mac": mac,
                        "zone": raw.get("zone", "lan"),
                        "addresses": [],
                        "dhcp4": False,
                        "dhcp6": False,
                        "accept_ra": False,
                        "gateway": "",
                        "gateway6": "",
                        "dns_servers": [],
                        "dhcp_server": {"enabled": False},
                        "dns": {"enabled": False},
                        "managed": True,
                    }
                )
                existing_names.add(member)
        elif kind == "bond":
            slaves_raw = raw.get("slaves") or []
            if isinstance(slaves_raw, str):
                slaves_raw = [slaves_raw]
            for slave_raw in slaves_raw:
                slave = str(slave_raw or "").strip().lower()
                if not slave or slave in existing_names:
                    continue
                link = None
                if inventory is not None:
                    link = next(
                        (
                            entry
                            for entry in inventory
                            if entry.get("name") == slave and entry.get("kind") == "physical"
                        ),
                        None,
                    )
                mac = str((link or {}).get("mac") or "").lower()
                if not MAC_RE.fullmatch(mac):
                    raise InterfaceError(
                        f"Bond-Slave {slave} ist nicht als physisches Interface konfiguriert"
                    )
                extra_raw.append(
                    {
                        "name": slave,
                        "label": "",
                        "kind": "physical",
                        "mac": mac,
                        "zone": raw.get("zone", "lan"),
                        "addresses": [],
                        "dhcp4": False,
                        "dhcp6": False,
                        "accept_ra": False,
                        "gateway": "",
                        "gateway6": "",
                        "dns_servers": [],
                        "dhcp_server": {"enabled": False},
                        "dns": {"enabled": False},
                        "managed": True,
                    }
                )
                existing_names.add(slave)
    raw_list.extend(extra_raw)

    interfaces: list[dict] = []
    names: set[str] = set()
    for raw in raw_list:
        item = normalize_interface(raw, zones, inventory)
        if item["name"] in names:
            raise InterfaceError(f"Doppelter Interface-Name {item['name']}")
        names.add(item["name"])
        interfaces.append(item)
    interfaces.sort(key=lambda item: item["name"])
    by_name = {item["name"]: item for item in interfaces}

    # Bridge and bond membership
    bridge_of: dict[str, str] = {}
    bond_of: dict[str, str] = {}
    for item in interfaces:
        if item["kind"] == "bridge":
            for member in item["members"]:
                if member not in by_name:
                    raise InterfaceError(f"Bridge-Mitglied {member} ist nicht konfiguriert")
                if member in bridge_of:
                    raise InterfaceError(
                        f"Interface {member} ist Mitglied mehrerer Bridges ({bridge_of[member]}, {item['name']})"
                    )
                if by_name[member]["kind"] not in ("physical", "vlan", "bond", "vxlan"):
                    raise InterfaceError(
                        f"Bridge-Mitglied {member} muss physisch, VLAN, Bond oder VXLAN sein"
                    )
                bridge_of[member] = item["name"]
        elif item["kind"] == "bond":
            for slave in item["slaves"]:
                if slave not in by_name:
                    raise InterfaceError(f"Bond-Slave {slave} ist nicht konfiguriert")
                if by_name[slave]["kind"] != "physical":
                    raise InterfaceError(f"Bond-Slave {slave} muss ein physisches Interface sein")
                if slave in bond_of:
                    raise InterfaceError(
                        f"Interface {slave} ist Slave mehrerer Bonds ({bond_of[slave]}, {item['name']})"
                    )
                bond_of[slave] = item["name"]

    overlap = set(bridge_of) & set(bond_of)
    if overlap:
        name = sorted(overlap)[0]
        raise InterfaceError(
            f"Interface {name} kann nicht gleichzeitig Bridge-Port und Bond-Slave sein"
        )
    enslaved = set(bridge_of) | set(bond_of)

    # Resolve Shared-/64 NDP-Proxy interfaces early (also validates WAN upstream).
    ndp_rules = ndp_proxy_rules({"interfaces": interfaces})
    shared_prefix_pairs = {
        (rule["lan"]["name"], rule["upstream"]["name"], str(rule["prefix"]))
        for rule in ndp_rules
    }

    for name in sorted(enslaved):
        if _has_l3_config(by_name[name]):
            raise InterfaceError(
                f"Interface {name} ist Bridge-Port/Bond-Slave und darf keine IP-/DHCP-/DNS-Konfiguration haben"
            )

    for item in interfaces:
        if item["kind"] == "physical" and item.get("loop_protect"):
            bridge_name = bridge_of.get(item["name"])
            if not bridge_name:
                raise InterfaceError(
                    f"Loop-Protect fuer {item['name']} benoetigt eine Bridge-Mitgliedschaft"
                )
            bridge = by_name[bridge_name]
            if bridge.get("stp_mode") == "none":
                raise InterfaceError(
                    f"Loop-Protect fuer {item['name']} benoetigt STP oder RSTP auf Bridge {bridge_name}"
                )

    # Parents, MTUs and dependency cycles
    for item in interfaces:
        if item["kind"] == "vlan":
            parent = by_name.get(item["link"])
            if parent is None:
                raise InterfaceError(f"VLAN-Parent {item['link']} ist nicht konfiguriert")
            if parent["kind"] == "vlan":
                raise InterfaceError("VLANs auf VLANs werden nicht unterstuetzt")
            if parent["name"] in enslaved:
                raise InterfaceError(
                    f"VLAN-Parent {item['link']} ist Bridge-Port oder Bond-Slave"
                )
            if item["mtu"] > parent["mtu"]:
                raise InterfaceError(
                    f"VLAN {item['name']} MTU {item['mtu']} ist groesser als Parent-MTU {parent['mtu']}"
                )
        elif item["kind"] == "vxlan":
            parent = by_name.get(item["link"])
            if parent is None:
                raise InterfaceError(f"VXLAN-Parent {item['link']} ist nicht konfiguriert")
            if parent["kind"] == "vxlan":
                raise InterfaceError("VXLANs auf VXLANs werden nicht unterstuetzt")
            if parent["name"] in enslaved:
                raise InterfaceError(
                    f"VXLAN-Parent {item['link']} ist Bridge-Port oder Bond-Slave"
                )
            max_mtu = parent["mtu"] - 50
            if item["mtu"] > max_mtu:
                raise InterfaceError(
                    f"VXLAN {item['name']} MTU {item['mtu']} ist zu gross fuer Parent {parent['name']} "
                    f"(maximal {max_mtu} = Parent-MTU - 50)"
                )
        elif item["kind"] == "bond":
            min_slave_mtu = min(by_name[slave]["mtu"] for slave in item["slaves"])
            if item["mtu"] > min_slave_mtu:
                raise InterfaceError(
                    f"Bond {item['name']} MTU {item['mtu']} ist groesser als Slave-MTU {min_slave_mtu}"
                )
        elif item["kind"] == "bridge":
            min_member_mtu = min(by_name[member]["mtu"] for member in item["members"])
            if item["mtu"] > min_member_mtu:
                raise InterfaceError(
                    f"Bridge {item['name']} MTU {item['mtu']} ist groesser als Port-MTU {min_member_mtu}"
                )

    dependency_graph: dict[str, list[str]] = {}
    for item in interfaces:
        if item["kind"] in ("vlan", "vxlan"):
            dependency_graph[item["name"]] = [item["link"]]
        elif item["kind"] == "bond":
            dependency_graph[item["name"]] = list(item["slaves"])
        elif item["kind"] == "bridge":
            dependency_graph[item["name"]] = list(item["members"])
        else:
            dependency_graph[item["name"]] = []
    _check_cycles(dependency_graph)

    # Refresh bridge member MACs for compatibility and keep port_vlans clean
    for item in interfaces:
        if item["kind"] == "bridge":
            item["member_macs"] = {
                member: by_name[member]["mac"]
                for member in item["members"]
                if by_name[member]["kind"] == "physical"
            }

    vrrp = _normalize_vrrp(data.get("vrrp"), by_name, enslaved)
    dhcp_static = _normalize_dhcp_static(data.get("dhcp_static"), by_name, enslaved)
    dns_static = _normalize_dns_static(data.get("dns_static"))

    wans = [item for item in interfaces if item["zone"] == "wan"]

    if strict:
        if not wans:
            raise InterfaceError("Es muss mindestens ein Interface in der Zone WAN geben")
        for wan in wans:
            if wan["name"] in enslaved:
                raise InterfaceError("Ein WAN-Interface darf kein Bridge-Port oder Bond-Slave sein")
            if not wan.get("dhcp4") and not _subnet(wan, 4):
                raise InterfaceError("Jedes WAN-Interface benoetigt DHCPv4 oder eine statische IPv4-Adresse")

        for version in (4, 6):
            nets = []
            for item in interfaces:
                if item["name"] in enslaved:
                    continue
                net = _subnet(item, version)
                if net is None:
                    continue
                for other, onet in nets:
                    if net.overlaps(onet):
                        shared_pair = (
                            (item["name"], other, str(net)) in shared_prefix_pairs
                            and net == onet
                        ) or (
                            (other, item["name"], str(net)) in shared_prefix_pairs
                            and net == onet
                        )
                        if shared_pair:
                            continue
                        raise InterfaceError(
                            f"Subnetz {net} von {item['name']} ueberlappt mit {other} ({onet})"
                        )
                nets.append((item["name"], net))

    # management: first static IPv4 address in a management zone (GUI bind)
    management_candidates = []
    for item in interfaces:
        if item["name"] in enslaved:
            continue
        if not zones[item["zone"]]["management"]:
            continue
        for address in item.get("addresses") or []:
            parsed = ipaddress.ip_interface(address)
            if parsed.version == 4:
                management_candidates.append((item, parsed.ip))
                break
    preferred = next((c for c in management_candidates if c[0]["zone"] == "mgmt"), None)
    if preferred is None:
        preferred = next((c for c in management_candidates if c[0]["zone"] == "lan"), None)
    if preferred is None and management_candidates:
        preferred = management_candidates[0]
    if preferred is None:
        if strict:
            raise InterfaceError(
                "Mindestens ein Management-Interface mit statischer IPv4-Adresse ist erforderlich"
            )
        management = None
    else:
        management = {
            "interface": preferred[0]["name"],
            "ip": str(preferred[1]),
        }

    upstream = []
    dns_raw = data.get("dns") if isinstance(data.get("dns"), dict) else {}
    for server in dns_raw.get("upstream") or DEFAULT_UPSTREAM:
        upstream.append(_valid_ip(server, "DNS-Upstream"))
    if not upstream:
        upstream = list(DEFAULT_UPSTREAM)

    return {
        "version": STATE_VERSION,
        "adopted": bool(data.get("adopted")),
        "zones": zones,
        "interfaces": interfaces,
        "vrrp": vrrp,
        "dhcp_static": dhcp_static,
        "dns_static": dns_static,
        "dns": {"upstream": upstream[:4]},
        "management": management,
    }


def management_of(state: dict) -> dict | None:
    return state.get("management")


# --------------------------------------------------------------------------
# inventory
# --------------------------------------------------------------------------
def _ip_json(args: list[str]) -> Any:
    proc = subprocess.run(["ip", "-j"] + args, capture_output=True, text=True, timeout=15, check=False)
    if proc.returncode != 0:
        raise InterfaceError(proc.stderr.strip() or "ip -j fehlgeschlagen")
    try:
        return json.loads(proc.stdout or "[]")
    except ValueError as exc:
        raise InterfaceError("ip -j lieferte ungueltiges JSON") from exc


def link_state(name: str, operstate: object = "unknown") -> str:
    """Return a usable up/down/unknown state for Linux link quirks.

    TUN/TAP, WireGuard and VXLAN links often report ``UNKNOWN`` as operstate
    even while IFF_UP + carrier/LOWER_UP is present. Treat those as up.
    """
    oper = str(operstate or "unknown").strip().lower() or "unknown"
    if oper in ("up", "down"):
        return oper
    ifname = str(name or "").strip()
    if not ifname:
        return oper
    sysdir = Path("/sys/class/net") / ifname
    flags = 0
    try:
        flags = int((sysdir / "flags").read_text(encoding="utf-8").strip(), 16)
    except (OSError, ValueError):
        flags = 0
    carrier: int | None = None
    try:
        carrier = int((sysdir / "carrier").read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        carrier = None
    if flags & 0x1 or carrier == 1:  # IFF_UP
        if carrier == 1 or flags & 0x10000 or flags & 0x40:  # LOWER_UP / IFF_RUNNING
            return "up"
    if oper == "lowerlayerdown" or oper == "notpresent":
        return "down"
    return oper


def inventory() -> list[dict]:
    links = _ip_json(["link", "show"])
    addrs = _ip_json(["addr", "show"])
    addr_map: dict[str, list[str]] = {}
    for link in addrs:
        ifname = link.get("ifname", "")
        values = []
        for info in link.get("addr_info", []):
            if info.get("family") in ("inet", "inet6") and info.get("local"):
                default_prefix = 24 if info.get("family") == "inet" else 64
                values.append(f"{info['local']}/{info.get('prefixlen', default_prefix)}")
        addr_map[ifname] = values

    result = []
    for link in links:
        name = link.get("ifname", "")
        if not name:
            continue
        info_kind = ((link.get("linkinfo") or {}).get("info_kind") or "").lower()
        info_data = (link.get("linkinfo") or {}).get("info_data") or {}
        sysdir = Path("/sys/class/net") / name
        if name == "lo":
            kind = "loopback"
        elif info_kind == "vlan":
            kind = "vlan"
        elif info_kind == "vxlan":
            kind = "vxlan"
        elif info_kind == "bridge":
            kind = "bridge"
        elif info_kind == "bond":
            kind = "bond"
        elif (sysdir / "device").exists():
            kind = "physical"
        else:
            kind = "virtual"
        mac = (link.get("address") or "").lower()
        item = {
            "name": name,
            "kind": kind,
            "mac": mac if MAC_RE.fullmatch(mac) else "",
            "state": link_state(name, link.get("operstate", "unknown")),
            "master": link.get("master", "") or "",
            "mtu": int(link.get("mtu") or 0),
            "addresses": addr_map.get(name, []),
        }
        if kind in ("vlan", "vxlan"):
            item["id"] = info_data.get("id") or None
            item["link"] = name.split(".")[0] if "." in name else ""
        if kind in ("bridge", "bond"):
            item["members"] = []
        result.append(item)

    by_master: dict[str, list[str]] = {}
    for item in result:
        if item["master"]:
            by_master.setdefault(item["master"], []).append(item["name"])
    for item in result:
        if item["kind"] in ("bridge", "bond"):
            item["members"] = sorted(by_master.get(item["name"], []))
    return sorted(result, key=lambda item: item["name"])


def unused_physical(state: dict, inv: list[dict]) -> list[dict]:
    used = set()
    used_macs = set()
    for item in state.get("interfaces", []):
        used.add(item["name"])
        if item["kind"] == "physical" and item.get("mac"):
            used_macs.add(item["mac"])
        if item["kind"] == "bridge":
            used.update(item.get("members", []))
        if item["kind"] == "bond":
            used.update(item.get("slaves", []))
        if item["kind"] in ("vlan", "vxlan"):
            used.add(item.get("link", ""))
    result = []
    for link in inv:
        if link["kind"] != "physical":
            continue
        if link["name"] in used or link.get("mac") in used_macs:
            continue
        # Do not hide an unconfigured NIC just because the kernel/networkd
        # assigned an address (e.g. a hot-added NIC or link-local IPv6); it
        # must still be selectable in "Add interface".
        if link.get("master"):
            continue
        result.append(link)
    return result


# --------------------------------------------------------------------------
# netplan
# --------------------------------------------------------------------------
def _routes(item: dict) -> list[dict] | None:
    routes = []
    if item.get("gateway"):
        routes.append({"to": "default", "via": item["gateway"]})
    if item.get("gateway6"):
        routes.append({"to": "default", "via": item["gateway6"]})
    return routes or None


def _nameservers(item: dict) -> dict | None:
    if not item.get("dns_servers"):
        return None
    return {"addresses": list(item["dns_servers"])}


def _apply_l3(
    cfg: dict,
    item: dict,
    shared_lan: list[ipaddress.IPv6Network] | None = None,
    shared_wan: list[ipaddress.IPv6Network] | None = None,
) -> None:
    if item.get("dhcp6"):
        cfg["dhcp6"] = True
    if item.get("accept_ra"):
        cfg["accept-ra"] = True
    if not bool(item.get("dhcp_use_routes", True)):
        if item.get("dhcp4"):
            cfg["dhcp4-overrides"] = {"use-routes": False}
        if item.get("dhcp6"):
            cfg["dhcp6-overrides"] = {"use-routes": False}
    shared = set(shared_lan or []) | set(shared_wan or [])
    if item.get("addresses"):
        addresses: list[str] = []
        for raw_address in item["addresses"]:
            try:
                parsed = ipaddress.ip_interface(str(raw_address))
            except ValueError:
                addresses.append(str(raw_address))
                continue
            if parsed.version == 6 and parsed.network in shared:
                addresses.append(f"{parsed.ip}/128")
            else:
                addresses.append(str(raw_address))
        cfg["addresses"] = addresses
    routes = list(_routes(item) or [])
    for prefix in sorted(set(shared_lan or []), key=str):
        routes.append({"to": str(prefix), "scope": "link", "metric": 100})
    if shared_wan and item.get("gateway6"):
        gateway = ipaddress.ip_address(str(item["gateway6"]))
        routes.append({"to": f"{gateway}/128", "scope": "link", "metric": 50})
    if routes:
        cfg["routes"] = routes
    nameservers = _nameservers(item)
    if nameservers:
        cfg["nameservers"] = nameservers


def _bond_parameters(item: dict) -> dict:
    params: dict[str, Any] = {"mode": item["mode"]}
    if item.get("monitor") == "arp":
        params["arp-interval"] = int(item.get("arp_interval", 0))
        params["arp-ip-targets"] = list(item.get("arp_targets") or [])
        if item.get("arp_validate", "none") != "none":
            params["arp-validate"] = item["arp_validate"]
    else:
        params["mii-monitor-interval"] = int(item.get("mii_interval", 100))
    params["transmit-hash-policy"] = item.get("transmit_hash_policy", "layer2")
    if int(item.get("min_links", 0)) > 0:
        params["min-links"] = int(item["min_links"])
    if item["mode"] == "802.3ad":
        params["lacp-rate"] = item.get("lacp_rate", "slow")
        params["ad-select"] = item.get("ad_select", "stable")
    return params


def render_unmanaged_network() -> str:
    """systemd-networkd catch-all keeping unconfigured NICs unmanaged."""
    return UNMANAGED_NETWORK_TEXT


def render_netplan(state: dict) -> str:
    ethernets: dict[str, dict] = {}
    vlans: dict[str, dict] = {}
    bridges: dict[str, dict] = {}
    bonds: dict[str, dict] = {}
    tunnels: dict[str, dict] = {}
    lan_shared: dict[str, list[ipaddress.IPv6Network]] = {}
    wan_shared: dict[str, list[ipaddress.IPv6Network]] = {}
    for rule in ndp_proxy_rules(state):
        lan_name = rule["lan"]["name"]
        wan_name = rule["upstream"]["name"]
        prefix = rule["prefix"]
        lan_shared.setdefault(lan_name, [])
        wan_shared.setdefault(wan_name, [])
        if prefix not in lan_shared[lan_name]:
            lan_shared[lan_name].append(prefix)
        if prefix not in wan_shared[wan_name]:
            wan_shared[wan_name].append(prefix)

    for item in state["interfaces"]:
        kind = item["kind"]
        shared_lan = lan_shared.get(item["name"])
        shared_wan = wan_shared.get(item["name"])
        if kind == "physical":
            cfg: dict[str, Any] = {
                "match": {"macaddress": item["mac"]},
                "set-name": item["name"],
                "optional": True,
                "dhcp4": bool(item.get("dhcp4")),
                "mtu": int(item.get("mtu", DEFAULT_MTU)),
            }
            if item.get("mac_override"):
                cfg["macaddress"] = item["mac_override"]
            _apply_l3(cfg, item, shared_lan, shared_wan)
            ethernets[item["name"]] = cfg

        elif kind == "vlan":
            cfg = {
                "id": item["id"],
                "link": item["link"],
                "optional": True,
                "dhcp4": bool(item.get("dhcp4")),
                "mtu": int(item.get("mtu", DEFAULT_MTU)),
            }
            if item.get("mac"):
                cfg["macaddress"] = item["mac"]
            _apply_l3(cfg, item, shared_lan, shared_wan)
            vlans[item["name"]] = cfg

        elif kind == "bridge":
            cfg = {
                "interfaces": list(item["members"]),
                "optional": True,
                "parameters": {
                    "stp": item.get("stp_mode", "none") != "none",
                    "priority": int(item.get("stp_priority", 32768)),
                },
                "dhcp4": bool(item.get("dhcp4")),
                "mtu": int(item.get("mtu", DEFAULT_MTU)),
            }
            if item.get("mac"):
                cfg["macaddress"] = item["mac"]
            _apply_l3(cfg, item, shared_lan, shared_wan)
            bridges[item["name"]] = cfg

        elif kind == "bond":
            cfg = {
                "interfaces": list(item["slaves"]),
                "optional": True,
                "parameters": _bond_parameters(item),
                "dhcp4": bool(item.get("dhcp4")),
                "mtu": int(item.get("mtu", DEFAULT_MTU)),
            }
            if item.get("mac"):
                cfg["macaddress"] = item["mac"]
            _apply_l3(cfg, item, shared_lan, shared_wan)
            bonds[item["name"]] = cfg

        elif kind == "vxlan":
            cfg = {
                "mode": "vxlan",
                "id": item["id"],
                "link": item["link"],
                "local": item["local"],
                "remote": item["remote"],
                "port": int(item.get("port", 4789)),
                "optional": True,
                "dhcp4": bool(item.get("dhcp4")),
                "mtu": int(item.get("mtu", DEFAULT_MTU)),
            }
            if item.get("mac"):
                cfg["macaddress"] = item["mac"]
            _apply_l3(cfg, item, shared_lan, shared_wan)
            tunnels[item["name"]] = cfg

    network: dict[str, Any] = {"version": 2, "renderer": "networkd"}
    if ethernets:
        network["ethernets"] = ethernets
    if vlans:
        network["vlans"] = vlans
    if bonds:
        network["bonds"] = bonds
    if bridges:
        network["bridges"] = bridges
    if tunnels:
        network["tunnels"] = tunnels

    body = yaml.safe_dump({"network": network}, sort_keys=False, default_flow_style=False)
    return (
        "# ============================================================================\n"
        "# fw01 netplan - GENERATED by scutarius (interfaces.py)\n"
        "# Manual edits are overwritten on the next Interfaces apply.\n"
        "# ============================================================================\n"
        + body
    )


# --------------------------------------------------------------------------
# L2 helper (ethtool, ARP sysctls, bridge VLAN filtering, RSTP/mstpd, VXLAN DF)
# --------------------------------------------------------------------------
def render_bridge_stp_conf(state: dict) -> str:
    rscp = sorted(
        item["name"]
        for item in state.get("interfaces", [])
        if item.get("kind") == "bridge" and item.get("stp_mode") == "rstp"
    )
    listed = " ".join(rscp) if rscp else "__scutarius_no_rstp_bridge__"
    return (
        "# Generated by scutarius (interfaces.py) - RSTP bridges use mstpd via bridge-stp helper.\n"
        "MANAGE_MSTPD='y'\n"
        f"MSTP_BRIDGES='{listed}'\n"
        "MSTPD_ARGS=''\n"
    )


def render_l2_script(state: dict) -> str:
    interfaces = sorted(state.get("interfaces", []), key=lambda entry: entry["name"])
    by_name = {item["name"]: item for item in interfaces}
    lines: list[str] = [
        "#!/bin/bash",
        "# ============================================================================",
        "# fw01 L2 runtime settings - GENERATED by scutarius (interfaces.py)",
        "# Applied by roothelper after netplan apply and at boot via scutarius-l2.service.",
        "# ============================================================================",
        "set -u",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "export PATH",
        "",
        'fail() { echo "scutarius-l2: $*" >&2; exit 1; }',
        "",
        "ethtool_autoneg_supported() {",
        '    local dev="$1" out',
        '    out="$(LC_ALL=C ethtool "$dev" 2>/dev/null)" || return 1',
        "    printf '%s\\n' \"$out\" | grep -qiE 'Supports auto-negotiation:[[:space:]]*Yes'",
        "}",
        "",
        "wait_link() {",
        '    local dev="$1" i',
        "    for i in $(seq 1 80); do",
        '        [ -e "/sys/class/net/$dev" ] && return 0',
        "        sleep 0.25",
        "    done",
        "    return 1",
        "}",
        "",
        "set_arp() {",
        '    local dev="$1" mode="$2" base="/proc/sys/net/ipv4/conf/$1"',
        '    [ -d "$base" ] || fail "ARP-Sysctl fehlt fuer $dev"',
        "    local arpstate=on proxy=0 pvlan=0 ignore=0 announce=0 filt=0",
        '    case "$mode" in',
        "        disabled) arpstate=off ;;",
        "        enabled) ;;",
        "        proxy-arp) proxy=1 ;;",
        "        reply-only) ignore=1; announce=2 ;;",
        "        local-proxy-arp) proxy=1; pvlan=1; ignore=1; announce=2 ;;",
        '        *) fail "Unbekannter ARP-Modus $mode fuer $dev" ;;',
        "    esac",
        '    ip link set dev "$dev" arp "$arpstate" || fail "ARP $arpstate fuer $dev fehlgeschlagen"',
        '    printf \'%s\\n\' "$proxy" > "$base/proxy_arp" || fail "proxy_arp fuer $dev"',
        '    printf \'%s\\n\' "$pvlan" > "$base/proxy_arp_pvlan" || fail "proxy_arp_pvlan fuer $dev"',
        '    printf \'%s\\n\' "$ignore" > "$base/arp_ignore" || fail "arp_ignore fuer $dev"',
        '    printf \'%s\\n\' "$announce" > "$base/arp_announce" || fail "arp_announce fuer $dev"',
        '    printf \'%s\\n\' "$filt" > "$base/arp_filter" || fail "arp_filter fuer $dev"',
        "}",
        "",
        "clear_vlans() {",
        '    local dev="$1" is_self="$2" vid',
        "    for vid in $(bridge -j vlan show 2>/dev/null | jq -r --arg d \"$dev\" '.[] | select(.ifname == $d) | .vlans[]?.vlan'); do",
        '        if [ "$is_self" = "self" ]; then',
        '            bridge vlan del dev "$dev" vid "$vid" self >/dev/null 2>&1 || true',
        "        else",
        '            bridge vlan del dev "$dev" vid "$vid" >/dev/null 2>&1 || true',
        "        fi",
        "    done",
        "}",
        "",
    ]

    # Wait until netplan/networkd created every configured interface
    for item in interfaces:
        name = item["name"]
        lines.append(f'wait_link "{name}" || fail "Interface {name} nicht gefunden"')

    # Ethernet speed/duplex/autonegotiation + flow control
    physicals = [item for item in interfaces if item["kind"] == "physical"]
    if physicals:
        lines.append("")
        lines.append("# Ethernet settings")
        for item in physicals:
            name = item["name"]
            if item.get("autoneg", True):
                # virtio_net and other virtual NICs do not support
                # autonegotiation; default "autoneg on" must not break the
                # initial network adoption there.
                lines.append(f'if ethtool_autoneg_supported "{name}"; then')
                lines.append(
                    f'    ethtool -s "{name}" autoneg on >/dev/null 2>&1 || fail "ethtool autoneg on fuer {name} fehlgeschlagen"'
                )
                lines.append("else")
                lines.append(
                    f'    echo "scutarius-l2: Hinweis: autoneg on fuer {name} nicht unterstuetzt - uebersprungen" >&2'
                )
                lines.append("fi")
            else:
                lines.append(f'if ethtool_autoneg_supported "{name}"; then')
                lines.append(
                    f'    ethtool -s "{name}" speed {int(item.get("speed", 0))} duplex {item.get("duplex", "full")} autoneg off >/dev/null 2>&1 || fail "ethtool speed/duplex fuer {name} fehlgeschlagen"'
                )
                lines.append("else")
                lines.append(
                    f'    fail "ethtool speed/duplex fuer {name} wird von dieser NIC nicht unterstuetzt"'
                )
                lines.append("fi")
            if item.get("pause_mode") == "manual":
                rx = "on" if item.get("pause_rx") else "off"
                tx = "on" if item.get("pause_tx") else "off"
                lines.append(
                    f'ethtool -A "{name}" autoneg off rx {rx} tx {tx} >/dev/null 2>&1 || fail "ethtool pause fuer {name} fehlgeschlagen"'
                )

    # ARP modes (IPv4 ARP sysctls + IFF_NOARP for disabled)
    lines.append("")
    lines.append("# ARP modes")
    for item in interfaces:
        lines.append(f'set_arp "{item["name"]}" "{item.get("arp_mode", "enabled")}"')

    # VXLAN DF
    vxlan_items = [item for item in interfaces if item["kind"] == "vxlan"]
    if vxlan_items:
        lines.append("")
        lines.append("# VXLAN DF")
        for item in vxlan_items:
            df = "set" if item.get("df", True) else "unset"
            lines.append(
                f'ip link set dev "{item["name"]}" type vxlan df {df} || fail "VXLAN DF fuer {item["name"]} fehlgeschlagen"'
            )

    # Bond runtime settings not represented in netplan
    bond_items = [item for item in interfaces if item["kind"] == "bond"]
    if bond_items:
        lines.append("")
        lines.append("# Bond LACP runtime settings")
        for item in bond_items:
            if item.get("mode") != "802.3ad":
                continue
            active = "on" if item.get("lacp_active", True) else "off"
            key = int(item.get("lacp_user_key", 0))
            lines.append(
                f'ip link set dev "{item["name"]}" type bond lacp_active {active} ad_user_port_key {key} || fail "Bond LACP fuer {item["name"]} fehlgeschlagen"'
            )

    # Bridge loop-protect mapping (BPDU guard) + STP/RSTP + VLAN filtering
    bridge_items = [item for item in interfaces if item["kind"] == "bridge"]
    if bridge_items:
        lines.append("")
        lines.append("# Bridge loop-protect (BPDU guard) and spanning tree")
        for bridge in bridge_items:
            bname = bridge["name"]
            stp_mode = bridge.get("stp_mode", "none")
            priority = int(bridge.get("stp_priority", 32768))
            for member in bridge["members"]:
                member_item = by_name.get(member, {})
                if member_item.get("kind") == "physical":
                    guard = "on" if member_item.get("loop_protect") else "off"
                    lines.append(
                        f'bridge link set dev "{member}" guard {guard} || fail "BPDU-Guard {guard} fuer {member} fehlgeschlagen"'
                    )
            if stp_mode == "rstp":
                lines += [
                    f'stp_state=$(cat /sys/class/net/{bname}/bridge/stp_state 2>/dev/null || echo 0)',
                    f'if [ "$stp_state" != "2" ]; then',
                    f'    ip link set dev "{bname}" type bridge stp_state 0 || fail "STP aus fuer {bname} fehlgeschlagen"',
                    f'    ip link set dev "{bname}" type bridge stp_state 1 || fail "STP an fuer {bname} fehlgeschlagen"',
                    "fi",
                    "i=0",
                    'while [ "$i" -lt 80 ]; do',
                    f'    if [ "$(cat /sys/class/net/{bname}/bridge/stp_state 2>/dev/null || echo 0)" = "2" ] && mstpctl addbridge "{bname}" >/dev/null 2>&1; then',
                    "        break",
                    "    fi",
                    "    sleep 0.25",
                    "    i=$((i + 1))",
                    "done",
                    f'[ "$(cat /sys/class/net/{bname}/bridge/stp_state 2>/dev/null || echo 0)" = "2" ] || fail "RSTP/user_stp fuer {bname} nicht aktiv (mstpd/bridge-stp pruefen)"',
                    f'mstpctl setforcevers "{bname}" rstp >/dev/null 2>&1 || fail "mstpctl setforcevers rstp fuer {bname}"',
                    f'mstpctl settreeprio "{bname}" 0 {priority // 4096} >/dev/null 2>&1 || fail "mstpctl settreeprio fuer {bname}"',
                ]
                for member in bridge["members"]:
                    member_item = by_name.get(member, {})
                    if member_item.get("kind") != "physical":
                        continue
                    guard = "yes" if member_item.get("loop_protect") else "no"
                    lines.append(
                        f'mstpctl setbpduguard "{bname}" "{member}" {guard} >/dev/null 2>&1 || fail "mstpctl setbpduguard fuer {member}"'
                    )
            elif stp_mode == "stp":
                lines += [
                    f'stp_state=$(cat /sys/class/net/{bname}/bridge/stp_state 2>/dev/null || echo 0)',
                    'if [ "$stp_state" = "2" ]; then',
                    f'    ip link set dev "{bname}" type bridge stp_state 0 || fail "STP aus fuer {bname} fehlgeschlagen"',
                    f'    ip link set dev "{bname}" type bridge stp_state 1 || fail "STP an fuer {bname} fehlgeschlagen"',
                    "fi",
                ]
            else:
                lines += [
                    f'stp_state=$(cat /sys/class/net/{bname}/bridge/stp_state 2>/dev/null || echo 0)',
                    'if [ "$stp_state" != "0" ]; then',
                    f'    ip link set dev "{bname}" type bridge stp_state 0 || fail "STP aus fuer {bname} fehlgeschlagen"',
                    "fi",
                ]

        lines.append("")
        lines.append("# Bridge VLAN filtering")
        for bridge in bridge_items:
            bname = bridge["name"]
            proto = ETHERTYPES[bridge.get("ethertype", "8100")]
            if not bridge.get("vlan_filtering"):
                lines.append(
                    f'ip link set dev "{bname}" type bridge vlan_filtering 0 vlan_protocol 802.1Q || fail "VLAN-Filtering aus fuer {bname} fehlgeschlagen"'
                )
                lines.append(f'clear_vlans "{bname}" "self"')
                for member in bridge["members"]:
                    lines.append(f'clear_vlans "{member}" "master"')
                lines.append(
                    f'bridge vlan add dev "{bname}" vid 1 self pvid untagged || fail "Bridge-VLAN Default fuer {bname}"'
                )
                for member in bridge["members"]:
                    lines.append(
                        f'bridge vlan add dev "{member}" vid 1 pvid untagged || fail "Bridge-VLAN Default auf {member}"'
                    )
                continue
            lines.append(
                f'ip link set dev "{bname}" type bridge vlan_filtering 1 vlan_protocol {proto} || fail "VLAN-Filtering fuer {bname} fehlgeschlagen"'
            )
            for dev in [bname] + list(bridge["members"]):
                is_self = "self" if dev == bname else "master"
                lines.append(f'clear_vlans "{dev}" "{is_self}"')
            for member in bridge["members"]:
                cfg = (bridge.get("port_vlans") or {}).get(member) or {}
                pvid = int(cfg.get("pvid", bridge.get("pvid", 1)))
                lines.append(
                    f'bridge vlan add dev "{member}" vid {pvid} pvid untagged || fail "Bridge-VLAN PVID {pvid} auf {member}"'
                )
                for vid in cfg.get("untagged") or []:
                    if int(vid) == pvid:
                        continue
                    lines.append(
                        f'bridge vlan add dev "{member}" vid {int(vid)} untagged || fail "Bridge-VLAN untagged {vid} auf {member}"'
                    )
                for vid in cfg.get("tagged") or []:
                    lines.append(
                        f'bridge vlan add dev "{member}" vid {int(vid)} || fail "Bridge-VLAN tagged {vid} auf {member}"'
                    )
            self_pvid = int(bridge.get("pvid", 1))
            used_vids: set[int] = {self_pvid}
            for member in bridge["members"]:
                cfg = (bridge.get("port_vlans") or {}).get(member) or {}
                used_vids.add(int(cfg.get("pvid", self_pvid)))
                used_vids.update(int(v) for v in cfg.get("tagged") or [])
                used_vids.update(int(v) for v in cfg.get("untagged") or [])
            for item in interfaces:
                if item.get("kind") == "vlan" and item.get("link") == bname:
                    used_vids.add(int(item["id"]))
            lines.append(
                f'bridge vlan add dev "{bname}" vid {self_pvid} self pvid untagged || fail "Bridge-VLAN self PVID {bname}"'
            )
            for vid in sorted(used_vids):
                if vid == self_pvid:
                    continue
                lines.append(
                    f'bridge vlan add dev "{bname}" vid {vid} self || fail "Bridge-VLAN self {vid} auf {bname}"'
                )

    lines.append("")
    lines.append("exit 0")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# keepalived / VRRP
# --------------------------------------------------------------------------
def _vrrp_script_name(prefix: str, name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_]", "_", str(name or "instance"))
    return f"{prefix}{safe}"


def _vrrp_unicast_src(state: dict, entry: dict) -> str:
    explicit = str(entry.get("unicast_src") or "").strip()
    if explicit:
        return explicit
    family = 4 if str(entry.get("family") or "ipv4") != "ipv6" else 6
    for item in state.get("interfaces") or []:
        if not isinstance(item, dict) or item.get("name") != entry.get("interface"):
            continue
        for address in item.get("addresses") or []:
            try:
                parsed = ipaddress.ip_interface(str(address))
            except ValueError:
                continue
            if parsed.version == family:
                return str(parsed.ip)
    return ""


def render_keepalived(state: dict, router_id: str = "fw01") -> str:
    rid = re.sub(r"[^A-Za-z0-9_.-]", "", str(router_id or "fw01"))[:64] or "fw01"
    lines = [
        "# ============================================================================",
        "# fw01 keepalived - GENERATED by scutarius (interfaces.py)",
        "# Manual edits are overwritten on the next Interfaces apply.",
        "# ============================================================================",
        "global_defs {",
        f"    router_id {rid}",
        "    enable_script_security",
        "    script_user root",
        "}",
    ]
    vrrp_entries = [entry for entry in (state.get("vrrp") or []) if isinstance(entry, dict)]
    for entry in vrrp_entries:
        name = str(entry.get("name") or "")
        manual_name = _vrrp_script_name("scutarius_manual_", name)
        lines += [
            "",
            f"vrrp_script {manual_name} {{",
            f'    script "/usr/local/sbin/scutarius-vrrp-check manual {name} 0 1"',
            "    interval 1",
            "    fall 1",
            "    rise 1",
            "    weight -100",
            "}",
        ]
        health = entry.get("health_check") or {}
        if isinstance(health, dict) and health.get("enabled"):
            hc_name = _vrrp_script_name("scutarius_hc_", name)
            kind = str(health.get("kind") or "ping")
            target = str(health.get("target") or "")
            port = int(health.get("port") or 0)
            interval = int(health.get("interval") or 5)
            timeout = int(health.get("timeout") or 2)
            failures = int(health.get("failures") or 3)
            weight = int(health.get("weight") or 20)
            lines += [
                "",
                f"vrrp_script {hc_name} {{",
                f'    script "/usr/local/sbin/scutarius-vrrp-check {kind} {target} {port} {timeout}"',
                f"    interval {interval}",
                f"    timeout {timeout}",
                f"    fall {failures}",
                "    rise 1",
                f"    weight -{weight}",
                "}",
            ]
    for entry in vrrp_entries:
        name = str(entry.get("name") or "")
        lines += [
            "",
            f"vrrp_instance {name} {{",
            "    state BACKUP",
            f"    interface {entry['interface']}",
            f"    virtual_router_id {int(entry['vrid'])}",
            f"    priority {int(entry['priority'])}",
            f"    advert_int {int(entry['advert_int'])}",
            "    notify_master /usr/local/sbin/scutarius-vrrp-notify",
            "    notify_backup /usr/local/sbin/scutarius-vrrp-notify",
            "    notify_fault /usr/local/sbin/scutarius-vrrp-notify-stop",
            "    notify_stop /usr/local/sbin/scutarius-vrrp-notify-stop",
        ]
        if entry.get("preempt", True):
            lines.append("    preempt")
        else:
            lines.append("    nopreempt")
        lines.append(f"    version {int(entry['version'])}")
        if int(entry["version"]) == 3 and entry.get("family") == "ipv6":
            lines.append("    native_ipv6")
        if entry.get("unicast"):
            src = _vrrp_unicast_src(state, entry)
            if src:
                lines.append(f"    unicast_src_ip {src}")
            peers = entry.get("unicast_peer") or []
            if peers:
                lines.append("    unicast_peer {")
                for peer in peers:
                    lines.append(f"        {peer}")
                lines.append("    }")
        tracked = entry.get("track_interfaces") or []
        if tracked:
            lines.append("    track_interface {")
            for iface in tracked:
                lines.append(f"        {iface}")
            lines.append("    }")
        if entry.get("auth_type", "none") != "none":
            auth = "PASS" if entry["auth_type"] == "simple" else "AH"
            lines += [
                "    authentication {",
                f"        auth_type {auth}",
                f"        auth_pass {entry['auth_pass']}",
                "    }",
            ]
        lines.append("    virtual_ipaddress {")
        for vip in entry.get("vips") or []:
            lines.append(f"        {vip}")
        lines.append("    }")
        lines.append("    track_script {")
        lines.append(f"        {_vrrp_script_name('scutarius_manual_', name)}")
        health = entry.get("health_check") or {}
        if isinstance(health, dict) and health.get("enabled"):
            lines.append(f"        {_vrrp_script_name('scutarius_hc_', name)}")
        lines.append("    }")
        lines.append("}")
    if not vrrp_entries:
        lines.append("# no VRRP instances configured")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# dnsmasq
# --------------------------------------------------------------------------
def _dhcp_tag(name: str) -> str:
    return "if_" + re.sub(r"[^a-z0-9]", "_", name.lower())


def render_dnsmasq(state: dict, include_vpn: bool = False) -> tuple[str, int]:
    enslaved = enslaved_names(state.get("interfaces", []))
    dns_ifaces = [
        item for item in state["interfaces"]
        if item["name"] not in enslaved
        and item.get("dns", {}).get("enabled")
        and item.get("addresses")
    ]
    dhcp_ifaces = [
        item for item in state["interfaces"]
        if item["name"] not in enslaved
        and item.get("dhcp_server", {}).get("enabled")
        and item.get("addresses")
    ]
    active = {item["name"] for item in dns_ifaces + dhcp_ifaces}
    dhcp_static = state.get("dhcp_static") or []
    dns_static = state.get("dns_static") or []

    lines = [
        "# ============================================================================",
        "# fw01 dnsmasq - GENERATED by scutarius (interfaces.py)",
        "# Manual edits are overwritten on the next Interfaces apply.",
        "# ============================================================================",
    ]
    if not active and not dns_static and not include_vpn:
        lines.append("# no DHCP/DNS interfaces enabled")
        return "\n".join(lines) + "\n", 0

    lines += [
        "bind-dynamic",
        "no-resolv",
        "domain-needed",
        "bogus-priv",
        "dhcp-authoritative",
        "cache-size=1000",
    ]
    for server in state.get("dns", {}).get("upstream", []):
        lines.append(f"server={server}")

    for name in sorted(active):
        lines.append(f"interface={name}")
    if include_vpn:
        # OpenConnect tun devices are named vpns0, vpns1, ... (ocserv device=vpns).
        # Wildcard interfaces are supported by dnsmasq with bind-dynamic.
        lines.append("interface=vpns*")

    for item in dhcp_ifaces:
        address = next(
            ipaddress.ip_interface(value)
            for value in item["addresses"]
            if ipaddress.ip_interface(value).version == 4
        )
        network = address.network
        server = str(address.ip)
        tag = _dhcp_tag(item["name"])
        dhcp = item["dhcp_server"]
        lines.append(
            f"dhcp-range=set:{tag},{dhcp['start']},{dhcp['end']},{network.netmask},{dhcp['lease']}"
        )
        gateway = str(dhcp.get("gateway") or "").strip() or server
        lines.append(f"dhcp-option=tag:{tag},option:router,{gateway}")
        if dhcp.get("dns_servers"):
            dns_value = ",".join(str(entry) for entry in dhcp["dns_servers"])
        elif item.get("dns", {}).get("enabled"):
            dns_value = server
        else:
            dns_value = ",".join(state.get("dns", {}).get("upstream", []))
        lines.append(f"dhcp-option=tag:{tag},option:dns-server,{dns_value}")
        if dhcp.get("ntp_servers"):
            ntp_value = ",".join(str(entry) for entry in dhcp["ntp_servers"])
            lines.append(f"dhcp-option=tag:{tag},option:ntp-server,{ntp_value}")
        if dhcp.get("domain"):
            lines.append(f"dhcp-option=tag:{tag},option:domain-name,{dhcp['domain']}")
        if int(dhcp.get("mtu") or 0) > 0:
            lines.append(f"dhcp-option=tag:{tag},option:interface-mtu,{int(dhcp['mtu'])}")

    for lease in dhcp_static:
        host = str(lease.get("hostname") or "").strip()
        suffix = f",{host}" if host else ""
        lines.append(f"dhcp-host={lease['mac']},{lease['ip']}{suffix}")

    grouped: dict[str, dict[str, str]] = {}
    for entry in dns_static:
        grouped.setdefault(entry["name"], {})[entry["type"]] = entry["value"]
    for name in sorted(grouped):
        record = grouped[name]
        if record.get("CNAME"):
            lines.append(f"cname={name},{record['CNAME']}")
            continue
        parts = [name]
        if record.get("A"):
            parts.append(record["A"])
        if record.get("AAAA"):
            parts.append(record["AAAA"])
        lines.append("host-record=" + ",".join(parts))

    return (
        "\n".join(lines) + "\n",
        len(active) if active else (1 if (dns_static or include_vpn) else 0),
    )


# --------------------------------------------------------------------------
# IPv6 server (radvd RA + Kea DHCPv6)
# --------------------------------------------------------------------------
def ipv6_server_ifaces(state: dict) -> list[dict]:
    enslaved = enslaved_names(state.get("interfaces", []))
    result = []
    for item in state.get("interfaces") or []:
        if item.get("name") in enslaved:
            continue
        server = item.get("ipv6_server") or {}
        if server.get("enabled") and _subnet(item, 6) is not None:
            result.append(item)
    return result


def _iface_v6_networks(item: dict) -> list[ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv6Network] = []
    for address in item.get("addresses") or []:
        try:
            parsed = ipaddress.ip_interface(str(address))
        except ValueError:
            continue
        if parsed.version == 6 and parsed.network not in networks:
            networks.append(parsed.network)
    return networks


def ndp_proxy_rules(state: dict) -> list[dict]:
    """Resolve enabled Shared-/64 NDP-Proxy LAN interfaces to WAN upstreams.

    Returns deterministic entries {"lan": iface, "upstream": iface, "prefix": network}.
    """
    interfaces = state.get("interfaces") or []
    enslaved = enslaved_names(interfaces)
    by_name = {
        str(item.get("name")): item
        for item in interfaces
        if isinstance(item, dict) and item.get("name")
    }
    wan_candidates = [
        item
        for item in interfaces
        if isinstance(item, dict)
        and item.get("zone") == "wan"
        and item.get("name") not in enslaved
    ]
    rules: list[dict] = []
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        server = item.get("ipv6_server") or {}
        if (
            not name
            or name in enslaved
            or not server.get("enabled")
            or not server.get("ndp_proxy")
        ):
            continue
        prefix = _subnet(item, 6)
        if prefix is None:
            raise InterfaceError(f"NDP-Proxy auf {name} benoetigt eine statische IPv6-Adresse")
        if prefix.prefixlen != 64:
            raise InterfaceError(
                f"NDP-Proxy auf {name} benoetigt ein /64-Netz (aktuell {prefix})"
            )
        upstream_name = str(server.get("ndp_upstream") or "").strip().lower()
        if upstream_name:
            upstream = by_name.get(upstream_name)
            if upstream is None:
                raise InterfaceError(
                    f"NDP-Proxy: Upstream-Interface {upstream_name} ist nicht konfiguriert"
                )
            if upstream.get("zone") != "wan":
                raise InterfaceError(
                    f"NDP-Proxy: Upstream-Interface {upstream_name} muss in der Zone WAN sein"
                )
            if upstream_name == name:
                raise InterfaceError("NDP-Proxy: Upstream-Interface darf nicht das LAN-Interface sein")
            if upstream_name in enslaved:
                raise InterfaceError(
                    f"NDP-Proxy: Upstream-Interface {upstream_name} ist Bridge-Port/Bond-Slave"
                )
        else:
            matching: list[dict] = []
            dynamic: list[dict] = []
            for wan in wan_candidates:
                if wan["name"] == name:
                    continue
                wan_nets = _iface_v6_networks(wan)
                if prefix in wan_nets:
                    matching.append(wan)
                elif not wan_nets and (wan.get("dhcp6") or wan.get("accept_ra")):
                    dynamic.append(wan)
            if matching:
                upstream = matching[0]
            elif dynamic:
                upstream = dynamic[0]
            else:
                raise InterfaceError(
                    f"NDP-Proxy auf {name}: kein WAN-Interface mit passender "
                    f"IPv6-Konfiguration ({prefix}) gefunden"
                )
        wan_nets = _iface_v6_networks(upstream)
        if wan_nets:
            if prefix not in wan_nets:
                raise InterfaceError(
                    f"NDP-Proxy: WAN-Interface {upstream['name']} liegt nicht im "
                    f"LAN-Prefix {prefix}"
                )
        elif not (upstream.get("dhcp6") or upstream.get("accept_ra")):
            raise InterfaceError(
                f"NDP-Proxy: WAN-Interface {upstream['name']} hat keine IPv6-Konfiguration"
            )
        rules.append({"lan": item, "upstream": upstream, "prefix": prefix})
    return rules


def render_ndppd(state: dict) -> tuple[str, int]:
    rules = ndp_proxy_rules(state)
    lines = [
        "# ============================================================================",
        "# fw01 ndppd - GENERATED by scutarius (interfaces.py)",
        "# Manual edits are overwritten on the next Interfaces apply.",
        "# ============================================================================",
    ]
    if not rules:
        lines.append("# no NDP proxy interfaces enabled")
        return "\n".join(lines) + "\n", 0
    grouped: dict[str, list[dict]] = {}
    for rule in rules:
        grouped.setdefault(rule["upstream"]["name"], []).append(rule)
    lines.append("route-ttl 30000")
    for upstream_name in sorted(grouped):
        lines += [
            "",
            f"# Shared /64 NDP proxy on {upstream_name}",
            f"proxy {upstream_name} {{",
            "    router no",
            "    timeout 500",
            "    ttl 30000",
        ]
        for rule in sorted(grouped[upstream_name], key=lambda entry: entry["lan"]["name"]):
            lines += [
                f"    rule {rule['prefix']} {{",
                f"        iface {rule['lan']['name']}",
                "    }",
            ]
        lines.append("}")
    return "\n".join(lines) + "\n", len(rules)


def _ra_flags(mode: str) -> tuple[bool, bool, bool]:
    """Return (managed, other_config, autonomous)."""
    if mode == "slaac":
        return (False, False, True)
    if mode == "dhcpv6-stateless":
        return (False, True, False)
    if mode == "dhcpv6-stateful":
        return (True, True, False)
    return (True, True, True)  # slaac-dhcpv6


def render_radvd(state: dict) -> tuple[str, int]:
    servers = ipv6_server_ifaces(state)
    lines = [
        "# ============================================================================",
        "# fw01 radvd - GENERATED by scutarius (interfaces.py)",
        "# Manual edits are overwritten on the next Interfaces apply.",
        "# ============================================================================",
    ]
    if not servers:
        lines.append("# no IPv6 server interfaces enabled")
        return "\n".join(lines) + "\n", 0
    for item in servers:
        server = item.get("ipv6_server") or {}
        mode = str(server.get("mode") or "slaac")
        managed, other, autonomous = _ra_flags(mode)
        prefix = _subnet(item, 6)
        ra_interval = int(server.get("ra_interval_s") or 30)
        min_interval = min(ra_interval - 1 if ra_interval > 4 else 3, max(3, ra_interval // 3)) if ra_interval > 3 else 3
        lifetime = int(server.get("router_lifetime_s") or 0)
        lines += [
            "",
            f"# {item['name']}: {mode}",
            f"interface {item['name']}",
            "{",
            "    AdvSendAdvert on;",
            f"    MaxRtrAdvInterval {ra_interval};",
            f"    MinRtrAdvInterval {min_interval};",
            f"    AdvManagedFlag {'on' if managed else 'off'};",
            f"    AdvOtherConfigFlag {'on' if other else 'off'};",
            f"    AdvDefaultLifetime {lifetime};",
            f"    AdvLinkMTU {item.get('mtu') or DEFAULT_MTU};",
            f"    prefix {prefix}",
            "    {",
            "        AdvOnLink on;",
            f"        AdvAutonomous {'on' if autonomous else 'off'};",
            "        AdvValidLifetime 2592000;",
            "        AdvPreferredLifetime 604800;",
            "    };",
        ]
        dns_servers = effective_ipv6_dns_servers(item)
        if dns_servers:
            lines += [
                f"    RDNSS {' '.join(dns_servers)}",
                "    {",
                f"        AdvRDNSSLifetime {lifetime if lifetime else 1800};",
                "    };",
            ]
        lines.append("};")
    return "\n".join(lines) + "\n", len(servers)


def render_kea_dhcp6(state: dict) -> tuple[str, int]:
    servers = [
        item
        for item in ipv6_server_ifaces(state)
        if str((item.get("ipv6_server") or {}).get("mode") or "") in ("dhcpv6-stateful", "slaac-dhcpv6")
    ]
    if not servers:
        return "# no stateful DHCPv6 interfaces enabled\n", 0
    subnets = []
    for index, item in enumerate(servers, start=1):
        server = item.get("ipv6_server") or {}
        prefix = _subnet(item, 6)
        options = []
        dns_servers = effective_ipv6_dns_servers(item)
        if dns_servers:
            options.append({"name": "dns-servers", "data": ", ".join(dns_servers)})
        subnet: dict[str, Any] = {
            "id": index,
            "subnet": str(prefix),
            "interface": item["name"],
            "valid-lifetime": int(server.get("lease_time_s") or 3600),
            "pools": [
                {
                    "pool": f"{server.get('pool_start')} - {server.get('pool_end')}",
                }
            ],
        }
        if options:
            subnet["option-data"] = options
        subnets.append(subnet)
    config = {
        "Dhcp6": {
            "interfaces-config": {"interfaces": [item["name"] for item in servers]},
            "lease-database": {
                "type": "memfile",
                "persist": True,
                "name": "/var/lib/kea/kea-leases6.csv",
                "lfc-interval": 3600,
            },
            "valid-lifetime": 3600,
            "subnet6": subnets,
        }
    }
    return json.dumps(config, indent=2) + "\n", len(servers)


# --------------------------------------------------------------------------
# adoption
# --------------------------------------------------------------------------
def _merge_netplan() -> dict:
    network: dict[str, Any] = {
        "version": 2,
        "ethernets": {},
        "vlans": {},
        "bridges": {},
        "bonds": {},
        "tunnels": {},
    }
    files = sorted(NETPLAN_DIR.glob("*.yaml"))
    if not files:
        raise InterfaceError("Keine Netplan-Konfiguration gefunden")
    for path in files:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise InterfaceError(f"{path.name} ist nicht lesbar: {exc}") from exc
        net = data.get("network") or {}
        for key in ("ethernets", "vlans", "bridges", "bonds", "tunnels"):
            section = net.get(key) or {}
            if isinstance(section, dict):
                for name, cfg in section.items():
                    if isinstance(cfg, dict):
                        network[key][name] = {**(network[key].get(name) or {}), **cfg}
    return network


def _parse_ms(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().lower()
    match = re.fullmatch(r"(\d+)\s*(ms|s)?", text)
    if not match:
        return default
    number = int(match.group(1))
    if match.group(2) == "s":
        number *= 1000
    return number


def state_from_netplan(inv: list[dict] | None = None) -> dict:
    network = _merge_netplan()
    inv = inv if inv is not None else inventory()
    by_name = {link["name"]: link for link in inv}

    state = default_state()
    state["adopted"] = True
    interfaces: list[dict] = []

    cfg: dict = {}
    try:
        raw_cfg = json.loads((STATE_DIR / "config.json").read_text(encoding="utf-8"))
        if isinstance(raw_cfg, dict):
            cfg = raw_cfg
    except (OSError, ValueError):
        pass
    wan_if = str(cfg.get("wan_if") or "").strip().lower()
    lan_if = str(cfg.get("lan_if") or "").strip().lower()

    def zone_for(name: str) -> str:
        if name in ("wan0", "wan1") or (wan_if and name == wan_if):
            return "wan"
        if name in ("lan0", "lan1") or (lan_if and name == lan_if):
            return "lan"
        return "dmz"

    def gateways(cfg: dict) -> tuple[str, str]:
        g4 = str(cfg.get("gateway4") or "")
        g6 = ""
        for route in cfg.get("routes") or []:
            to = str(route.get("to", ""))
            via = str(route.get("via") or "")
            if not via:
                continue
            try:
                if to in ("default", "0.0.0.0/0") and ipaddress.ip_address(via).version == 4:
                    g4 = via
                if to in ("default", "::/0") and ipaddress.ip_address(via).version == 6:
                    g6 = via
            except ValueError:
                continue
        return g4, g6

    def base_item(name: str, kind: str, cfg: dict) -> dict:
        gateway, gateway6 = gateways(cfg)
        dhcp_use_routes = True
        for family in ("dhcp4", "dhcp6"):
            if cfg.get(family):
                overrides = cfg.get(f"{family}-overrides")
                if isinstance(overrides, dict):
                    value = overrides.get("use-routes")
                    if value is False or str(value).strip().lower() in (
                        "false",
                        "no",
                        "off",
                        "0",
                    ):
                        dhcp_use_routes = False
        return {
            "name": name,
            "label": "",
            "kind": kind,
            "zone": zone_for(name),
            "addresses": [str(a) for a in (cfg.get("addresses") or [])],
            "dhcp4": bool(cfg.get("dhcp4")),
            "dhcp6": bool(cfg.get("dhcp6")),
            "accept_ra": bool(cfg.get("accept-ra")),
            "dhcp_use_routes": dhcp_use_routes,
            "gateway": gateway,
            "gateway6": gateway6,
            "dns_servers": list((cfg.get("nameservers") or {}).get("addresses") or []),
            "mtu": int(cfg.get("mtu") or DEFAULT_MTU),
            "arp_mode": "enabled",
            "mac": "",
            "dhcp_server": {"enabled": False, "lease": DEFAULT_LEASE},
            "dns": {"enabled": False},
            "managed": True,
        }

    for name, cfg in (network.get("ethernets") or {}).items():
        real_name = cfg.get("set-name") or name
        match_mac = str((cfg.get("match") or {}).get("macaddress") or "").lower()
        link = by_name.get(real_name) or by_name.get(name)
        if not MAC_RE.fullmatch(match_mac):
            match_mac = str((link or {}).get("mac") or "").lower()
        item = base_item(real_name, "physical", cfg)
        item["mac"] = match_mac
        configured_mac = str(cfg.get("macaddress") or "").lower()
        item["mac_override"] = (
            configured_mac
            if MAC_RE.fullmatch(configured_mac) and configured_mac != match_mac
            else ""
        )
        interfaces.append(item)

    for name, cfg in (network.get("vlans") or {}).items():
        link = cfg.get("link") or (name.split(".")[0] if "." in name else "")
        item = base_item(name, "vlan", cfg)
        item["link"] = link
        try:
            item["id"] = int(cfg.get("id") or (name.split(".")[-1] if "." in name else 0))
        except (TypeError, ValueError):
            item["id"] = 0
        configured_mac = str(cfg.get("macaddress") or "").lower()
        item["mac"] = configured_mac if MAC_RE.fullmatch(configured_mac) else ""
        interfaces.append(item)

    for name, cfg in (network.get("bridges") or {}).items():
        params = cfg.get("parameters") or {}
        item = base_item(name, "bridge", cfg)
        item["members"] = [str(member) for member in (cfg.get("interfaces") or [])]
        stp = bool(params.get("stp", False))
        item["stp"] = stp
        item["stp_mode"] = "stp" if stp else "none"
        try:
            item["stp_priority"] = int(params.get("priority", 32768))
        except (TypeError, ValueError):
            item["stp_priority"] = 32768
        item["vlan_filtering"] = False
        item["pvid"] = 1
        item["ethertype"] = "8100"
        item["port_vlans"] = {
            member: {"pvid": 1, "tagged": [], "untagged": []} for member in item["members"]
        }
        configured_mac = str(cfg.get("macaddress") or "").lower()
        item["mac"] = configured_mac if MAC_RE.fullmatch(configured_mac) else ""
        interfaces.append(item)

    for name, cfg in (network.get("bonds") or {}).items():
        params = cfg.get("parameters") or {}
        item = base_item(name, "bond", cfg)
        item["slaves"] = [str(slave) for slave in (cfg.get("interfaces") or [])]
        item["mode"] = str(params.get("mode") or "active-backup").lower()
        arp_interval = _parse_ms(params.get("arp-interval"), 0)
        mii_interval = _parse_ms(params.get("mii-monitor-interval"), 100)
        item["monitor"] = "arp" if arp_interval > 0 else "mii"
        item["mii_interval"] = mii_interval or 100
        item["arp_interval"] = arp_interval
        item["arp_targets"] = [str(target) for target in (params.get("arp-ip-targets") or [])]
        item["arp_validate"] = str(params.get("arp-validate") or "none").lower()
        item["transmit_hash_policy"] = str(params.get("transmit-hash-policy") or "layer2").lower()
        try:
            item["min_links"] = int(params.get("min-links", 0))
        except (TypeError, ValueError):
            item["min_links"] = 0
        item["lacp_rate"] = str(params.get("lacp-rate") or "slow").lower()
        item["lacp_active"] = True
        item["lacp_user_key"] = 0
        item["ad_select"] = str(params.get("ad-select") or "stable").lower()
        configured_mac = str(cfg.get("macaddress") or "").lower()
        item["mac"] = configured_mac if MAC_RE.fullmatch(configured_mac) else ""
        interfaces.append(item)

    for name, cfg in (network.get("tunnels") or {}).items():
        if str(cfg.get("mode", "")).lower() != "vxlan":
            continue
        item = base_item(name, "vxlan", cfg)
        item["link"] = cfg.get("link") or by_name.get(name, {}).get("link", "")
        try:
            item["id"] = int(cfg.get("id") or 0)
        except (TypeError, ValueError):
            item["id"] = 0
        item["mtu"] = int(cfg.get("mtu") or 1450)
        item["local"] = str(cfg.get("local") or "")
        item["remote"] = str(cfg.get("remote") or "")
        item["port"] = int(cfg.get("port") or 4789)
        item["df"] = True
        try:
            item["family"] = "ipv4" if ipaddress.ip_address(item["local"]).version == 4 else "ipv6"
        except ValueError:
            item["family"] = "ipv4"
        configured_mac = str(cfg.get("macaddress") or "").lower()
        item["mac"] = configured_mac if MAC_RE.fullmatch(configured_mac) else ""
        interfaces.append(item)

    state["interfaces"] = interfaces
    return normalize_state(state, inv)


def validate(state: dict, inv: list[dict] | None = None) -> dict:
    return normalize_state(state, inv)


# --------------------------------------------------------------------------
# misc
# --------------------------------------------------------------------------
def state_summary(state: dict) -> dict:
    return {
        "adopted": bool(state.get("adopted")),
        "zones": state.get("zones", {}),
        "interfaces": state.get("interfaces", []),
        "vrrp": state.get("vrrp", []),
        "dhcp_static": state.get("dhcp_static", []),
        "dns_static": state.get("dns_static", []),
        "management": state.get("management"),
        "dns": state.get("dns", {}),
    }


def timestamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")
