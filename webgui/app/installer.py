"""First-run installer wizard: hostname/FQDN and topology/IP plan.

Pure validation and state building live here so the WebGUI and the root helper
validate the same payload. Network apply itself stays in interfaces/roothelper
(normalized state + pending confirmation + rollback).
"""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

import interfaces as ifaces

HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
STRING_KEYS = (
    "hostname",
    "fqdn",
    "wan_if",
    "wan_address4",
    "wan_address6",
    "wan_gateway",
    "wan_gateway6",
    "mgmt_if",
    "mgmt_ipv4",
    "mgmt_ipv6",
    "bridge_name",
    "lan_if",
    "lan_ipv4",
    "lan_ipv6",
    "dhcp_start",
    "dhcp_end",
    "dhcp_lease",
    "dns_upstream",
)
BOOL_KEYS = (
    "wan_dhcp4",
    "dedicated_mgmt",
    "create_bridge",
    "bridge_auto",
    "dhcp_enabled",
    "dns_enabled",
)
BASE_FORM = {
    "hostname": "",
    "fqdn": "",
    "wan_if": "",
    "wan_dhcp4": True,
    "wan_address4": "",
    "wan_address6": "",
    "wan_gateway": "",
    "wan_gateway6": "",
    "dedicated_mgmt": False,
    "mgmt_if": "",
    "mgmt_ipv4": "",
    "mgmt_ipv6": "",
    "create_bridge": False,
    "bridge_name": "br0",
    "bridge_auto": False,
    "bridge_members": [],
    "lan_if": "",
    "lan_ipv4": "",
    "lan_ipv6": "",
    "dhcp_enabled": True,
    "dhcp_start": "",
    "dhcp_end": "",
    "dhcp_lease": "12h",
    "dns_enabled": True,
    "dns_upstream": "1.1.1.1, 9.9.9.9",
}


class InstallerError(ValueError):
    pass


def _bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("on", "1", "true", "yes")


def _list(form: Any, key: str) -> list[str]:
    if hasattr(form, "getlist"):
        values = form.getlist(key)
    else:
        raw = form.get(key) if hasattr(form, "get") else None
        if raw is None:
            values = []
        elif isinstance(raw, (list, tuple, set)):
            values = list(raw)
        else:
            values = [raw]
    return [str(item).strip() for item in values if str(item).strip()]


def normalize_hostname(value: object) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        raise InstallerError("Hostname fehlt")
    if len(text) > 63 or not HOST_RE.fullmatch(text):
        raise InstallerError(
            "Ungueltiger Hostname (1-63 Zeichen, a-z, 0-9, '-', nicht am Rand)"
        )
    return text


def normalize_fqdn(value: object, hostname: str) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        raise InstallerError("FQDN fehlt")
    if len(text) > 253 or "." not in text:
        raise InstallerError("Ungueltige FQDN (z. B. fw01.example.lan)")
    labels = text.split(".")
    if any(len(label) > 63 or not HOST_RE.fullmatch(label) for label in labels):
        raise InstallerError(
            "Ungueltige FQDN (Labels a-z, 0-9, '-', nicht am Rand)"
        )
    if labels[0] != hostname:
        raise InstallerError("FQDN muss mit dem Hostnamen beginnen")
    return text


def validate_host_fqdn(hostname: object, fqdn: object) -> tuple[str, str]:
    host = normalize_hostname(hostname)
    return host, normalize_fqdn(fqdn, host)


def physical_links(inventory: list[dict] | None) -> list[dict]:
    return sorted(
        [
            link
            for link in (inventory or [])
            if link.get("kind") == "physical" and link.get("mac")
        ],
        key=lambda item: str(item.get("name") or ""),
    )


def _active_names(links: list[dict]) -> list[str]:
    return [
        str(link.get("name"))
        for link in links
        if str(link.get("state") or "").lower() == "up"
    ]


def _ifname(value: object, what: str) -> str:
    name = str(value or "").strip().lower()
    try:
        return ifaces._valid_name(name)
    except ifaces.InterfaceError as exc:
        raise InstallerError(f"{what}: {exc}") from exc


def _valid_ip(value: object, version: int, what: str, required: bool) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise InstallerError(f"{what} fehlt")
        return ""
    if "/" not in text:
        raise InstallerError(
            f"Ungueltige {what} {text!r} (CIDR mit Praefix erwartet, z. B. 192.168.1.1/24)"
        )
    try:
        parsed = ipaddress.ip_interface(text)
    except ValueError as exc:
        raise InstallerError(
            f"Ungueltige {what} {text!r} (CIDR erwartet, z. B. 192.168.1.1/24)"
        ) from exc
    if parsed.version != version:
        raise InstallerError(f"{what} muss IPv{version} sein")
    if parsed.network.prefixlen == 0:
        raise InstallerError(f"{what} darf kein /0-Netz sein")
    return str(parsed)


def _valid_gateway(value: object, version: int, what: str, required: bool = False) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise InstallerError(f"{what} fehlt")
        return ""
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError as exc:
        raise InstallerError(f"Ungueltige {what} {text!r} (IP-Adresse ohne Praefix erwartet)") from exc
    if parsed.version != version:
        raise InstallerError(f"{what} muss IPv{version} sein")
    return str(parsed)


def _parse_addresses(item: dict | None) -> tuple[str, str]:
    v4 = v6 = ""
    for address in (item or {}).get("addresses") or []:
        try:
            parsed = ipaddress.ip_interface(str(address))
        except ValueError:
            continue
        if parsed.version == 4 and not v4:
            v4 = str(parsed)
        elif parsed.version == 6 and not v6:
            v6 = str(parsed)
    return v4, v6


def _host(cidr: str) -> str:
    return str(ipaddress.ip_interface(cidr).ip)


def values_from_form(form: Any, defaults: dict | None = None) -> dict:
    values = copy.deepcopy(BASE_FORM)
    if isinstance(defaults, dict):
        values.update(copy.deepcopy(defaults))
    for key in STRING_KEYS:
        raw = form.get(key) if hasattr(form, "get") else None
        if raw is not None:
            values[key] = str(raw).strip()
    for key in BOOL_KEYS:
        if hasattr(form, "get"):
            values[key] = _bool(form.get(key, False))
    values["bridge_members"] = _list(form, "bridge_members")
    return values


def default_form(
    state: dict | None,
    inventory: list[dict] | None,
    cfg: dict | None,
) -> dict:
    cfg = cfg or {}
    state = state if isinstance(state, dict) else ifaces.default_state()
    links = physical_links(inventory)
    link_by_name = {str(link["name"]): link for link in links}
    interfaces = [
        item for item in (state.get("interfaces") or []) if isinstance(item, dict)
    ]
    by_name = {str(item.get("name")): item for item in interfaces if item.get("name")}

    hostname = str(cfg.get("hostname") or cfg.get("site_name") or "fw01").strip().lower()
    try:
        hostname = normalize_hostname(hostname)
    except InstallerError:
        hostname = "fw01"
    fqdn = str(cfg.get("fqdn") or f"{hostname}.lan").strip().lower()
    try:
        fqdn = normalize_fqdn(fqdn, hostname)
    except InstallerError:
        fqdn = f"{hostname}.lan"

    wan_if = str(cfg.get("wan_if") or "").strip().lower()
    if wan_if not in link_by_name:
        wan_item = next(
            (
                item
                for item in interfaces
                if item.get("zone") == "wan" and item.get("name") in link_by_name
            ),
            None,
        )
        if wan_item is not None:
            wan_if = str(wan_item["name"])
        elif links:
            wan_if = str(links[0]["name"])
        else:
            wan_if = ""
    wan_src = by_name.get(wan_if)
    if wan_src and wan_src.get("zone") == "wan":
        wan_dhcp4 = bool(wan_src.get("dhcp4"))
        wan_v4, wan_v6 = _parse_addresses(wan_src)
        wan_gateway = str(wan_src.get("gateway") or "")
        wan_gateway6 = str(wan_src.get("gateway6") or "")
    else:
        wan_dhcp4 = True
        wan_v4 = wan_v6 = ""
        wan_gateway = wan_gateway6 = ""

    lan_cfg = str(cfg.get("lan_if") or "").strip().lower()
    existing_lan_bridge = next(
        (
            item
            for item in interfaces
            if item.get("kind") == "bridge"
            and item.get("name") == lan_cfg
            and item.get("zone") in ("lan", "dmz")
        ),
        None,
    )
    if existing_lan_bridge is None:
        existing_lan_bridge = next(
            (
                item
                for item in interfaces
                if item.get("kind") == "bridge" and item.get("zone") == "lan"
            ),
            None,
        )

    dedicated = False
    mgmt_src = None
    mgmt_cfg = str(cfg.get("management_interface") or "").strip().lower()
    candidates = [
        by_name[mgmt_cfg] if mgmt_cfg in by_name else None,
        next((item for item in interfaces if item.get("zone") == "mgmt"), None),
    ]
    for candidate in candidates:
        if (
            candidate
            and candidate.get("kind") == "physical"
            and candidate.get("zone") == "mgmt"
            and _parse_addresses(candidate)[0]
        ):
            dedicated = True
            mgmt_src = candidate
            break
    mgmt_if = str(mgmt_src["name"]) if mgmt_src else ""
    if not mgmt_if:
        remaining = [
            link["name"]
            for link in links
            if link["name"] != wan_if and link["name"] != lan_cfg
        ]
        mgmt_if = remaining[0] if remaining else (links[0]["name"] if links else "")
    mgmt_v4, mgmt_v6 = _parse_addresses(mgmt_src) if dedicated else ("", "")

    create_bridge = existing_lan_bridge is not None
    bridge_name = "br0"
    used_names = set(link_by_name) | set(by_name)
    if existing_lan_bridge is not None:
        bridge_name = str(existing_lan_bridge["name"])
    elif bridge_name in used_names:
        number = 1
        while f"br{number}" in used_names:
            number += 1
        bridge_name = f"br{number}"
    bridge_members = (
        [str(member) for member in (existing_lan_bridge.get("members") or [])]
        if existing_lan_bridge is not None
        else []
    )

    if create_bridge:
        lan_if = bridge_name
        lan_src = existing_lan_bridge
    else:
        lan_src = by_name.get(lan_cfg) if lan_cfg in link_by_name else None
        if lan_src is None:
            lan_src = next(
                (
                    item
                    for item in interfaces
                    if item.get("kind") == "physical" and item.get("zone") == "lan"
                ),
                None,
            )
        if lan_src is not None and lan_src.get("name") in link_by_name:
            lan_if = str(lan_src["name"])
        else:
            remaining = [
                link["name"]
                for link in links
                if link["name"] != wan_if
                and (not dedicated or link["name"] != mgmt_if)
            ]
            lan_if = remaining[0] if remaining else "__auto__"
            lan_src = by_name.get(lan_if)
    lan_v4, lan_v6 = _parse_addresses(lan_src)
    if not lan_v4:
        try:
            old_ip = str(cfg.get("lan_ip") or "").strip()
            old_net = str(cfg.get("lan_net") or "").strip()
            if old_ip and old_net:
                network = ipaddress.ip_network(old_net, strict=False)
                address = ipaddress.ip_address(old_ip)
                if address.version == 4 and address in network:
                    lan_v4 = f"{address}/{network.prefixlen}"
        except ValueError:
            pass

    dhcp_src = (lan_src or {}).get("dhcp_server") or {}
    dns_src = (lan_src or {}).get("dns") or {}
    dhcp_enabled = bool(dhcp_src.get("enabled")) if lan_src is not None else True
    dns_enabled = bool(dns_src.get("enabled")) if lan_src is not None else True
    dhcp_start = str(dhcp_src.get("start") or "")
    dhcp_end = str(dhcp_src.get("end") or "")
    dhcp_lease = str(dhcp_src.get("lease") or "12h")
    if not dhcp_start or not dhcp_end:
        try:
            network4 = ipaddress.ip_interface(lan_v4).network
            if network4.prefixlen <= 24:
                dhcp_start = str(network4.network_address + 100)
                dhcp_end = str(network4.network_address + 200)
            else:
                hosts = list(network4.hosts())
                if len(hosts) >= 4:
                    dhcp_start = str(hosts[1])
                    dhcp_end = str(hosts[-2])
        except ValueError:
            pass
    upstream = state.get("dns", {}).get("upstream") or ["1.1.1.1", "9.9.9.9"]
    return {
        "hostname": hostname,
        "fqdn": fqdn,
        "wan_if": wan_if,
        "wan_dhcp4": wan_dhcp4,
        "wan_address4": wan_v4,
        "wan_address6": wan_v6,
        "wan_gateway": wan_gateway,
        "wan_gateway6": wan_gateway6,
        "dedicated_mgmt": dedicated,
        "mgmt_if": mgmt_if or "__auto__",
        "mgmt_ipv4": mgmt_v4,
        "mgmt_ipv6": mgmt_v6,
        "create_bridge": create_bridge,
        "bridge_name": bridge_name,
        "bridge_auto": False,
        "bridge_members": bridge_members,
        "lan_if": lan_if,
        "lan_ipv4": lan_v4,
        "lan_ipv6": lan_v6,
        "dhcp_enabled": dhcp_enabled,
        "dhcp_start": dhcp_start,
        "dhcp_end": dhcp_end,
        "dhcp_lease": dhcp_lease,
        "dns_enabled": dns_enabled,
        "dns_upstream": ", ".join(str(item) for item in upstream),
    }


# --------------------------------------------------------------------------
# state building
# --------------------------------------------------------------------------
def _ensure_physical(state: dict, link: dict) -> dict:
    name = str(link["name"]).strip().lower()
    existing = next(
        (
            item
            for item in state.get("interfaces", [])
            if isinstance(item, dict) and item.get("name") == name
        ),
        None,
    )
    if existing is not None and existing.get("kind") != "physical":
        raise InstallerError(f"Interface {name} ist bereits als {existing.get('kind')} konfiguriert")
    if existing is None:
        existing = {
            "name": name,
            "kind": "physical",
            "mac": str(link["mac"]).lower(),
            "zone": "dmz",
            "addresses": [],
            "dhcp4": False,
            "dhcp6": False,
            "accept_ra": False,
            "gateway": "",
            "gateway6": "",
            "dns_servers": [],
            "mtu": 1500,
            "arp_mode": "enabled",
            "managed": True,
            "dhcp_server": {"enabled": False, "start": "", "end": "", "lease": "12h"},
            "dns": {"enabled": False},
        }
        state.setdefault("interfaces", []).append(existing)
    existing["kind"] = "physical"
    existing["mac"] = str(link["mac"]).lower()
    return existing


def _clear_l3(item: dict, zone: str) -> None:
    item["zone"] = zone
    item["addresses"] = []
    item["dhcp4"] = False
    item["dhcp6"] = False
    item["accept_ra"] = False
    item["gateway"] = ""
    item["gateway6"] = ""
    item["dns_servers"] = []
    item["managed"] = True
    old = item.get("dhcp_server") if isinstance(item.get("dhcp_server"), dict) else {}
    item["dhcp_server"] = {
        "enabled": False,
        "start": "",
        "end": "",
        "lease": str(old.get("lease") or "12h"),
    }
    item["dns"] = {"enabled": False}
    server = item.get("ipv6_server") if isinstance(item.get("ipv6_server"), dict) else {}
    server = dict(server)
    server["enabled"] = False
    item["ipv6_server"] = server


def _set_l3(item: dict, zone: str, addresses: list[str]) -> None:
    _clear_l3(item, zone)
    item["addresses"] = list(addresses)


def _physical_exclude(links: list[dict], exclude: set[str]) -> list[str]:
    return [name for name in _active_names(links) if name not in exclude]


def _resolve_physical(
    value: object,
    links: list[dict],
    exclude: set[str],
    what: str,
) -> str:
    link_by_name = {str(link["name"]): link for link in links}
    key = str(value or "").strip().lower()
    if key in ("", "__auto__"):
        available = _physical_exclude(links, exclude)
        if not available:
            raise InstallerError(f"{what}: keine aktive Link-Schnittstelle erkannt")
        return available[0]
    if key not in link_by_name:
        raise InstallerError(f"{what}: Interface {key!r} nicht gefunden")
    if key in exclude:
        raise InstallerError(f"{what}: Interface {key} ist bereits anderweitig zugeordnet")
    return key


def build_state(
    form: Any,
    base_state: dict | None,
    inventory: list[dict] | None,
    cfg: dict | None = None,
) -> dict:
    cfg = cfg or {}
    links = physical_links(inventory)
    if not links:
        raise InstallerError("Keine physischen Netzwerk-Interfaces erkannt")
    link_by_name = {str(link["name"]): link for link in links}

    state = copy.deepcopy(base_state) if isinstance(base_state, dict) else ifaces.default_state()
    if not isinstance(state.get("interfaces"), list):
        state["interfaces"] = []
    state["adopted"] = True
    state["zones"] = ifaces.normalize_zones(state.get("zones"))

    hostname, fqdn = validate_host_fqdn(form.get("hostname"), form.get("fqdn"))

    # Existing bridge/bond memberships from the base state (for conflict checks).
    bridge_of: dict[str, str] = {}
    bond_of: dict[str, str] = {}
    existing_bridges: dict[str, dict] = {}
    for item in state["interfaces"]:
        if not isinstance(item, dict):
            continue
        kind = item.get("kind")
        name = str(item.get("name") or "")
        if kind == "bridge":
            existing_bridges[name] = item
            for member in item.get("members") or []:
                bridge_of[str(member)] = name
        elif kind == "bond":
            for slave in item.get("slaves") or []:
                bond_of[str(slave)] = name

    physical_items: dict[str, dict] = {}
    for link in links:
        item = _ensure_physical(state, link)
        physical_items[str(link["name"])] = item
        # Start every physical NIC as unconfigured DMZ; selected roles are set below.
        _clear_l3(item, "dmz")

    # ---------------------------------------------------------------- WAN
    wan_if = _resolve_physical(form.get("wan_if"), links, set(), "WAN-Interface")
    wan_item = physical_items[wan_if]
    wan_dhcp4 = _bool(form.get("wan_dhcp4"))
    _clear_l3(wan_item, "wan")
    wan_dhcp4_value = wan_dhcp4
    wan_v4 = wan_v6 = wan_gateway = wan_gateway6 = ""
    if wan_dhcp4:
        wan_v6 = _valid_ip(form.get("wan_address6"), 6, "WAN-IPv6-Adresse", False)
    else:
        wan_v4 = _valid_ip(form.get("wan_address4"), 4, "WAN-IPv4-Adresse", True)
        wan_v6 = _valid_ip(form.get("wan_address6"), 6, "WAN-IPv6-Adresse", False)
        wan_gateway = _valid_gateway(form.get("wan_gateway"), 4, "WAN-IPv4-Gateway")
        wan_gateway6 = _valid_gateway(form.get("wan_gateway6"), 6, "WAN-IPv6-Gateway")
    wan_item["dhcp4"] = wan_dhcp4_value
    wan_item["addresses"] = [value for value in (wan_v4, wan_v6) if value]
    wan_item["gateway"] = wan_gateway
    wan_item["gateway6"] = wan_gateway6

    dedicated = _bool(form.get("dedicated_mgmt"))
    create_bridge = _bool(form.get("create_bridge"))

    # ---------------------------------------------------------- Management/LAN addresses
    lan_v4 = _valid_ip(form.get("lan_ipv4"), 4, "LAN-IPv4-Adresse", True)
    lan_v6 = _valid_ip(form.get("lan_ipv6"), 6, "LAN-IPv6-Adresse", False)
    lan_ips = [lan_v4] + ([lan_v6] if lan_v6 else [])
    mgmt_v4 = mgmt_v6 = ""
    mgmt_ips: list[str] = []
    raw_mgmt = str(form.get("mgmt_if") or "").strip().lower()
    explicit_mgmt = ""
    if dedicated:
        mgmt_v4 = _valid_ip(form.get("mgmt_ipv4"), 4, "Management-IPv4-Adresse", True)
        mgmt_v6 = _valid_ip(form.get("mgmt_ipv6"), 6, "Management-IPv6-Adresse", False)
        mgmt_ips = [mgmt_v4] + ([mgmt_v6] if mgmt_v6 else [])
        if set(_host(value) for value in mgmt_ips) & set(_host(value) for value in lan_ips):
            raise InstallerError("Management- und LAN-Adressen duerfen nicht identisch sein")
        if raw_mgmt not in ("", "__auto__"):
            if raw_mgmt not in link_by_name:
                raise InstallerError(
                    f"Management-Interface: Interface {raw_mgmt!r} nicht gefunden"
                )
            if raw_mgmt == wan_if:
                raise InstallerError("Das WAN-Interface darf nicht Management-Interface sein")
            explicit_mgmt = raw_mgmt

    # ------------------------------------------------------------- topology
    mgmt_name = ""
    lan_name = ""
    lan_kind = ""
    members: list[str] = []
    bridge_name = ""

    if create_bridge:
        bridge_name = _ifname(form.get("bridge_name") or "br0", "Bridge-Name")
        if bridge_name in link_by_name:
            raise InstallerError(f"Bridge-Name {bridge_name} ist bereits ein physisches Interface")
        existing_bridge = existing_bridges.get(bridge_name)
        if bridge_name in {
            str(item.get("name"))
            for item in state["interfaces"]
            if isinstance(item, dict) and item.get("kind") not in ("bridge", "physical")
        }:
            raise InstallerError(f"Interface {bridge_name} existiert bereits und ist keine Bridge")
        bridge_auto = _bool(form.get("bridge_auto"))
        raw_members = [] if bridge_auto else _list(form, "bridge_members")
        members = []
        for raw in raw_members:
            member = str(raw).strip().lower()
            if not member:
                continue
            if member == "__auto__":
                continue
            if member not in link_by_name:
                raise InstallerError(f"Bridge-Mitglied {member!r} ist kein physisches Interface")
            if member == wan_if:
                raise InstallerError("Das WAN-Interface darf nicht Bridge-Mitglied sein")
            if member not in members:
                members.append(member)

        if dedicated and not explicit_mgmt:
            exclude = {wan_if}
            if not bridge_auto:
                exclude |= set(members)
            # Do not auto-select interfaces that are already enslaved elsewhere.
            for name in list(bridge_of) + list(bond_of):
                if bridge_of.get(name) == bridge_name:
                    continue
                exclude.add(name)
            mgmt_name = _resolve_physical("__auto__", links, exclude, "Management-Interface")
        elif dedicated:
            mgmt_name = explicit_mgmt

        if bridge_auto:
            excluded = {wan_if}
            if dedicated and mgmt_name:
                excluded.add(mgmt_name)
            members = [name for name in _active_names(links) if name not in excluded]
            if not members:
                raise InstallerError("Bridge: keine aktiven Link-Schnittstellen erkannt")
        elif not members:
            raise InstallerError("Bridge benoetigt mindestens ein Mitglied")

        if dedicated and mgmt_name in members:
            raise InstallerError("Das Management-Interface darf nicht Bridge-Mitglied sein")
        for member in members:
            owner = bridge_of.get(member)
            if owner and owner != bridge_name:
                raise InstallerError(
                    f"Bridge-Mitglied {member} ist bereits Mitglied von Bridge {owner}"
                )
            if member in bond_of:
                raise InstallerError(
                    f"Bridge-Mitglied {member} ist bereits Slave von Bond {bond_of[member]}"
                )
        if dedicated and mgmt_name:
            owner = bridge_of.get(mgmt_name)
            if owner and owner != bridge_name:
                raise InstallerError(
                    f"Management-Interface {mgmt_name} ist Mitglied von Bridge {owner}"
                )
            if mgmt_name in bond_of:
                raise InstallerError(
                    f"Management-Interface {mgmt_name} ist Slave von Bond {bond_of[mgmt_name]}"
                )
            if mgmt_name == wan_if:
                raise InstallerError("Das WAN-Interface darf nicht Management-Interface sein")

        bridge = existing_bridge
        if bridge is None:
            bridge = {
                "name": bridge_name,
                "kind": "bridge",
                "mac": "",
                "zone": "lan",
                "members": members,
                "stp_mode": "none",
                "stp_priority": 32768,
                "vlan_filtering": False,
                "pvid": 1,
                "ethertype": "8100",
                "port_vlans": {},
            }
            state["interfaces"].append(bridge)
        old_ports = bridge.get("port_vlans") if isinstance(bridge.get("port_vlans"), dict) else {}
        port_vlans = {}
        for member in members:
            old = old_ports.get(member) if isinstance(old_ports.get(member), dict) else {}
            port_vlans[member] = {
                "pvid": str(old.get("pvid", bridge.get("pvid", 1))),
                "tagged": list(old.get("tagged") or []),
                "untagged": list(old.get("untagged") or []),
            }
        bridge["members"] = members
        bridge["port_vlans"] = port_vlans
        _set_l3(bridge, "lan", lan_ips)
        for member in members:
            _clear_l3(physical_items[member], "lan")
        lan_name = bridge_name
        lan_kind = "bridge"
        lan_item = bridge
    else:
        raw_lan = str(form.get("lan_if") or "").strip().lower() or "__auto__"
        if raw_lan in ("", "__auto__"):
            exclude = {wan_if}
            if dedicated and explicit_mgmt:
                exclude.add(explicit_mgmt)
            # Avoid busy/enslaved and other-bridge ports when auto-detecting.
            for name in list(bridge_of) + list(bond_of):
                exclude.add(name)
            mgmt_ports = set(bridge_of) | set(bond_of)
            available = [name for name in _active_names(links) if name not in exclude and name not in mgmt_ports]
            if not available:
                raise InstallerError("LAN-Interface: keine aktive Link-Schnittstelle erkannt")
            lan_name = available[0]
            lan_kind = "physical"
        elif raw_lan in link_by_name:
            if raw_lan == wan_if:
                raise InstallerError("Das WAN-Interface darf nicht LAN-Interface sein")
            if raw_lan in bridge_of:
                raise InstallerError(
                    f"LAN-Interface {raw_lan} ist Mitglied von Bridge {bridge_of[raw_lan]} - "
                    "bitte die Bridge auswaehlen"
                )
            if raw_lan in bond_of:
                raise InstallerError(
                    f"LAN-Interface {raw_lan} ist Slave von Bond {bond_of[raw_lan]}"
                )
            lan_name = raw_lan
            lan_kind = "physical"
        elif raw_lan in existing_bridges:
            if raw_lan == wan_if:
                raise InstallerError("Das WAN-Interface darf nicht LAN-Interface sein")
            lan_name = raw_lan
            lan_kind = "bridge"
        else:
            raise InstallerError(f"LAN-Interface {raw_lan!r} nicht gefunden")

        if dedicated:
            exclude = {wan_if, lan_name}
            for name in list(bridge_of) + list(bond_of):
                if name != lan_name:
                    exclude.add(name)
            if raw_mgmt in ("", "__auto__"):
                mgmt_name = _resolve_physical("__auto__", links, exclude, "Management-Interface")
            else:
                if explicit_mgmt in exclude:
                    raise InstallerError(
                        "Management-Interface darf nicht mit WAN oder LAN identisch sein"
                    )
                mgmt_name = explicit_mgmt
            if mgmt_name in bridge_of:
                raise InstallerError(
                    f"Management-Interface {mgmt_name} ist Mitglied von Bridge {bridge_of[mgmt_name]}"
                )
            if mgmt_name in bond_of:
                raise InstallerError(
                    f"Management-Interface {mgmt_name} ist Slave von Bond {bond_of[mgmt_name]}"
                )

        if lan_kind == "physical":
            lan_item = physical_items[lan_name]
        else:
            lan_item = existing_bridges[lan_name]
            for member in lan_item.get("members") or []:
                if str(member) in physical_items:
                    _clear_l3(physical_items[str(member)], "lan")
        _set_l3(lan_item, "lan", lan_ips)

    # DHCPv4 server and DNS on the LAN interface (configured by the installer).
    dhcp_enabled = _bool(form.get("dhcp_enabled", True))
    dns_enabled = _bool(form.get("dns_enabled", True))
    if dhcp_enabled:
        dhcp_start = str(form.get("dhcp_start") or "").strip()
        dhcp_end = str(form.get("dhcp_end") or "").strip()
        dhcp_lease = str(form.get("dhcp_lease") or "12h").strip() or "12h"
        if not dhcp_start or not dhcp_end:
            try:
                net4 = ipaddress.ip_interface(lan_v4).network
                if net4.prefixlen <= 24:
                    dhcp_start = dhcp_start or str(net4.network_address + 100)
                    dhcp_end = dhcp_end or str(net4.network_address + 200)
                else:
                    hosts = list(net4.hosts())
                    if len(hosts) >= 4:
                        dhcp_start = dhcp_start or str(hosts[1])
                        dhcp_end = dhcp_end or str(hosts[-2])
            except ValueError:
                pass
        lan_item["dhcp_server"] = {
            "enabled": True,
            "start": dhcp_start,
            "end": dhcp_end,
            "lease": dhcp_lease,
        }
    else:
        lan_item["dhcp_server"] = {
            "enabled": False,
            "start": "",
            "end": "",
            "lease": str(form.get("dhcp_lease") or "12h").strip() or "12h",
        }
    lan_item["dns"] = {"enabled": dns_enabled}
    upstream_raw = form.get("dns_upstream") if hasattr(form, "get") else "1.1.1.1, 9.9.9.9"
    upstream = [
        part.strip()
        for part in re.split(r"[,\s;]+", str(upstream_raw or "").strip())
        if part.strip()
    ]
    for server in upstream:
        try:
            ipaddress.ip_address(server)
        except ValueError as exc:
            raise InstallerError(f"Ungueltiger DNS-Upstream: {server!r}") from exc
    if not upstream:
        upstream = ["1.1.1.1", "9.9.9.9"]
    state["dns"] = {"upstream": upstream}

    if dedicated:
        if mgmt_name == wan_if:
            raise InstallerError("Das WAN-Interface darf nicht Management-Interface sein")
        if mgmt_name == lan_name or mgmt_name in members:
            raise InstallerError("Management- und LAN-Interface duerfen nicht identisch sein")
        _set_l3(physical_items[mgmt_name], "mgmt", mgmt_ips)
        state["zones"]["lan"]["management"] = False
        state["zones"]["mgmt"]["management"] = True
    else:
        state["zones"]["lan"]["management"] = True

    try:
        normalized = ifaces.normalize_state(state, inventory, strict=True)
    except (ifaces.InterfaceError, ValueError) as exc:
        raise InstallerError(str(exc)) from exc

    management = normalized.get("management") or {}
    expected_name = mgmt_name if dedicated else lan_name
    expected_ip = _host(mgmt_ips[0] if dedicated else lan_ips[0])
    if management.get("interface") != expected_name or management.get("ip") != expected_ip:
        raise InstallerError(
            "Die Management-IP wird von einer anderen Schnittstelle bestimmt "
            f"({management.get('interface') or '-'} {management.get('ip') or '-'}); "
            "bitte die vorhandene Management-/LAN-Konfiguration zuerst bereinigen"
        )

    lan_ip_host = _host(lan_ips[0])
    lan_network = str(ipaddress.ip_interface(lan_ips[0]).network)
    old_lan_ip = str(cfg.get("lan_ip") or "")
    old_endpoint = str(cfg.get("wg_endpoint") or "")
    config_updates: dict[str, str] = {
        "site_name": hostname,
        "hostname": hostname,
        "fqdn": fqdn,
        "wan_if": wan_if,
        "lan_if": lan_name,
        "lan_ip": lan_ip_host,
        "lan_net": lan_network,
    }
    if not old_endpoint or old_endpoint == old_lan_ip:
        config_updates["wg_endpoint"] = lan_ip_host

    summary = {
        "hostname": hostname,
        "fqdn": fqdn,
        "wan_interface": wan_if,
        "wan_dhcp4": wan_dhcp4,
        "wan_ipv4": wan_v4,
        "wan_ipv6": wan_v6,
        "wan_gateway": wan_gateway,
        "wan_gateway6": wan_gateway6,
        "dedicated_mgmt": dedicated,
        "mgmt_interface": expected_name if dedicated else "",
        "mgmt_ipv4": mgmt_v4 if dedicated else lan_v4,
        "mgmt_ipv6": mgmt_v6 if dedicated else lan_v6,
        "lan_interface": lan_name,
        "lan_kind": lan_kind,
        "lan_ipv4": lan_v4,
        "lan_ipv6": lan_v6,
        "bridge_name": bridge_name,
        "bridge_members": list(members),
        "bridge_auto": _bool(form.get("bridge_auto")) if create_bridge else False,
        "dhcp_enabled": dhcp_enabled,
        "dhcp_start": str((lan_item.get("dhcp_server") or {}).get("start") or ""),
        "dhcp_end": str((lan_item.get("dhcp_server") or {}).get("end") or ""),
        "dhcp_lease": str((lan_item.get("dhcp_server") or {}).get("lease") or "12h"),
        "dns_enabled": dns_enabled,
        "dns_upstream": ", ".join(upstream),
        "management": management,
    }
    return {
        "hostname": hostname,
        "fqdn": fqdn,
        "state": normalized,
        "summary": summary,
        "config_updates": config_updates,
    }


def validate_payload(raw_text: str, inventory: list[dict] | None) -> dict:
    import json

    try:
        payload = json.loads(raw_text or "{}")
    except ValueError as exc:
        raise InstallerError("Installer-Payload ist kein gueltiges JSON") from exc
    if not isinstance(payload, dict):
        raise InstallerError("Installer-Payload ist unvollstaendig")
    return payload
