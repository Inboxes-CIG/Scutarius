"""Generate the full nftables ruleset for the fw01 gateway.

The generated file is written to /etc/nftables.conf and is the single source
of truth at runtime. The GUI edits JSON state, this module renders it, the
root helper validates it with ``nft -c`` and only then applies it.

Two modes:
  * legacy  - installer-managed wan0/lan0 (until the network is adopted)
  * zone    - zone/interface state from interfaces.py (after adoption)

Everything here is deliberately defensive: every value is re-validated on the
root side (never trust the web process).
"""

from __future__ import annotations

import ipaddress
import re

import guiaccess

DESC_RE = re.compile(r"[^\w .,:\-]")
PROTOS = {"tcp", "udp"}

GUI_PORT = 8443
BLOCK_LOG_PREFIX = "scutarius:BLOCK:"
RULE_LOG_PREFIX = "scutarius:RULE:"
RSYSLOG_UID = "syslog"
RSYSLOG_CONNMARK = "0x40000000"
BLOCK_LOG_LIMIT = "limit rate 60/minute burst 120 packets"
OCSERV_IF = "vpns*"
GROUP_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,21}")
GROUP_ACTIONS = {"accept", "drop", "reject"}
GROUP_PROTOS = {"any", "tcp", "udp", "icmp", "icmpv6"}


class RuleError(ValueError):
    pass


def _block_log_rule(conditions: str, token: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.:-]+", "-", str(token or "block")).strip("-") or "block"
    return (
        f"        {conditions.strip()} {BLOCK_LOG_LIMIT} "
        f'log prefix "{BLOCK_LOG_PREFIX}{safe} "'
    )


def _gui_access_lines(cfg: dict, wan_ifaces: list[str], gui_port: int) -> list[str]:
    try:
        networks = guiaccess.active_networks(cfg)
    except Exception:  # noqa: BLE001 - malformed config must not break firewall render
        return []
    lines: list[str] = []
    seen_wan: set[str] = set()
    for wan in wan_ifaces:
        if not wan or wan in seen_wan:
            continue
        seen_wan.add(wan)
        for item in networks:
            try:
                network = ipaddress.ip_network(item, strict=False)
            except ValueError:
                continue
            family = "ip" if network.version == 4 else "ip6"
            lines.append(
                f'        iifname "{wan}" {family} saddr {network} '
                f'tcp dport {gui_port} accept comment "gui access"'
            )
    return lines


ADDRESS_LIST_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
IF_MATCH_RE = re.compile(r"^[a-z0-9][a-z0-9_.*-]{0,14}$")
CT_STATES = ("new", "established", "related", "invalid", "untracked")
TCP_FLAGS = ("syn", "ack", "fin", "rst", "psh", "urg", "ecn", "cwr")
RATE_UNITS = ("second", "minute", "hour", "day")
MAX_RATE = 1_000_000
FILTER_PROTOS = (
    "any",
    "tcp",
    "udp",
    "sctp",
    "icmp",
    "icmpv6",
    "igmp",
    "gre",
    "esp",
    "ah",
    "ospf",
    "pim",
    "vrrp",
    "hip",
    "other",
)
IP_PROTOCOL_NUMBERS = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
    "icmpv6": 58,
    "igmp": 2,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "ospf": 89,
    "pim": 103,
    "vrrp": 112,
    "sctp": 132,
    "hip": 139,
}
DEFAULT_RULE_HOOKS = (
    "input_pre",
    "input_post",
    "forward_pre",
    "forward_auth",
    "forward_wan_drop",
)
ICMP_TYPES = (
    "echo-request",
    "echo-reply",
    "destination-unreachable",
    "time-exceeded",
    "parameter-problem",
    "packet-too-big",
    "source-quench",
    "redirect",
    "router-advertisement",
    "router-solicitation",
    "timestamp-request",
    "timestamp-reply",
    "address-mask-request",
    "address-mask-reply",
)
MAX_LIST_ENTRIES = 256


def _flag(value: object, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("0", "false", "off", "no", "")


def _bounded_int(value: object, what: str, minimum: int, maximum: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise RuleError(f"{what} muss eine ganze Zahl zwischen {minimum} und {maximum} sein")
    text = str(value).strip()
    if not text:
        return None
    try:
        number = int(text)
    except (TypeError, ValueError) as exc:
        raise RuleError(
            f"{what} muss eine ganze Zahl zwischen {minimum} und {maximum} sein"
        ) from exc
    if not minimum <= number <= maximum:
        raise RuleError(f"{what} muss zwischen {minimum} und {maximum} liegen")
    return number


def _tcp_flag_list(value: object, what: str = "TCP-Flags") -> list[str]:
    if value is None:
        tokens: list[object] = []
    elif isinstance(value, str):
        tokens = [part for part in re.split(r"[,\s]+", value.strip()) if part]
    elif isinstance(value, (list, tuple, set)):
        tokens = list(value)
    else:
        raise RuleError(f"{what} ist ungueltig")
    seen: set[str] = set()
    for token in tokens:
        flag = str(token).strip().lower()
        if not flag:
            continue
        if flag not in TCP_FLAGS:
            raise RuleError(f"Ungueltiger TCP-Flag {token!r}")
        seen.add(flag)
    return [flag for flag in TCP_FLAGS if flag in seen]


def _fmt_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    max_prefix = 32 if network.version == 4 else 128
    if network.prefixlen == max_prefix:
        return str(network.network_address)
    return str(network)


def normalize_address_list(raw: dict) -> dict:
    if not isinstance(raw, dict):
        raise RuleError("Adressliste ist ungueltig")
    name = str(raw.get("name") or "").strip().lower()
    if not ADDRESS_LIST_NAME_RE.fullmatch(name):
        raise RuleError(
            f"Ungueltiger Adresslisten-Name {raw.get('name')!r} (a-z, 0-9, _, max. 32, Beginn mit Buchstabe)"
        )
    family = str(raw.get("family") or "ipv4").strip().lower()
    if family not in ("ipv4", "ipv6"):
        raise RuleError("Adresslisten-Familie muss ipv4 oder ipv6 sein")
    version = 4 if family == "ipv4" else 6
    raw_entries = raw.get("entries")
    if isinstance(raw_entries, str):
        tokens = [part for part in re.split(r"[,\s;]+", raw_entries.strip()) if part]
    elif isinstance(raw_entries, (list, tuple, set)):
        tokens = list(raw_entries)
    else:
        tokens = []
    networks = []
    for token in tokens:
        text = str(token).strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise RuleError(f"Ungueltiger Adresslisten-Eintrag {token!r}") from exc
        if network.version != version:
            raise RuleError(f"Adresslisten-Eintrag {token!r} passt nicht zu {family}")
        networks.append(network)
    if not networks:
        raise RuleError(f"Adressliste {name} benoetigt mindestens einen Eintrag")
    if len(networks) > MAX_LIST_ENTRIES:
        raise RuleError(f"Adressliste {name} hat zu viele Eintraege (max. {MAX_LIST_ENTRIES})")
    collapsed = sorted(
        ipaddress.collapse_addresses(networks),
        key=lambda net: (int(net.network_address), net.prefixlen),
    )
    desc = str(raw.get("description") or "").strip()
    desc = re.sub(r"[^A-Za-z0-9 ._:-]", "", desc)[:64]
    return {
        "name": name,
        "family": family,
        "entries": [_fmt_network(net) for net in collapsed],
        "description": desc,
    }


def normalize_address_lists(raw: object) -> list[dict]:
    if raw is None:
        return []
    if isinstance(raw, dict):
        raw = raw.get("lists") or []
    if not isinstance(raw, list):
        raise RuleError("Adresslisten muessen eine Liste sein")
    result: list[dict] = []
    names: set[str] = set()
    for item in raw:
        norm = normalize_address_list(item)  # type: ignore[arg-type]
        if norm["name"] in names:
            raise RuleError(f"Doppelte Adressliste {norm['name']}")
        names.add(norm["name"])
        result.append(norm)
    result.sort(key=lambda entry: entry["name"])
    return result


def address_lists_index(raw: object) -> dict[str, dict]:
    return {entry["name"]: entry for entry in normalize_address_lists(raw)}


def _ensure_list_index(value: object) -> dict[str, dict]:
    if value is None:
        return {}
    if isinstance(value, dict):
        if "lists" in value:
            return address_lists_index(value)
        result: dict[str, dict] = {}
        for name, item in value.items():
            if not isinstance(item, dict):
                raise RuleError(f"Adressliste {name!r} ist ungueltig")
            copy = dict(item)
            copy.setdefault("name", name)
            norm = normalize_address_list(copy)
            result[norm["name"]] = norm
        return result
    return address_lists_index(value)


def _blocklist_fragments(
    blocklists: object,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Render nftables sets and automatic drop rules for active IP blocklists."""
    if not blocklists:
        return [], [], [], []
    import blocklists as blmod

    try:
        raw = blocklists if isinstance(blocklists, dict) else {"lists": blocklists}
        state = blmod.normalize_state(raw)
    except blmod.BlocklistError as exc:
        raise RuleError(f"Blocklisten ungueltig: {exc}") from exc
    v4, v6 = blmod.effective_entries(state)
    if not v4 and not v6:
        return [], [], [], []
    set_lines: list[str] = []

    def add_set(name: str, family: str, entries: list[str]) -> None:
        set_type = "ipv4_addr" if family == "ipv4" else "ipv6_addr"
        set_lines.extend(
            [
                f"    set {name} {{",
                f"        type {set_type}",
                "        flags interval",
                "        elements = {",
            ]
        )
        for index in range(0, len(entries), 128):
            chunk = entries[index : index + 128]
            suffix = "," if index + 128 < len(entries) else ""
            set_lines.append("            " + ", ".join(chunk) + suffix)
        set_lines.extend(["        }", "    }"])

    if v4:
        add_set("bl_ipv4", "ipv4", v4)
    if v6:
        add_set("bl_ipv6", "ipv6", v6)
    input_lines: list[str] = []
    forward_lines: list[str] = []
    output_lines: list[str] = []
    if v4:
        input_lines.append(_block_log_rule("ip saddr @bl_ipv4", "blocklist-ipv4-src"))
        input_lines.append('        ip saddr @bl_ipv4 drop comment "blocklist ipv4"')
        forward_lines.extend(
            [
                _block_log_rule("ip saddr @bl_ipv4", "blocklist-ipv4-src"),
                '        ip saddr @bl_ipv4 drop comment "blocklist ipv4"',
                _block_log_rule("ip daddr @bl_ipv4", "blocklist-ipv4-dst"),
                '        ip daddr @bl_ipv4 drop comment "blocklist ipv4"',
            ]
        )
        output_lines.append(_block_log_rule("ip daddr @bl_ipv4", "blocklist-ipv4-dst"))
        output_lines.append('        ip daddr @bl_ipv4 drop comment "blocklist ipv4"')
    if v6:
        input_lines.append(_block_log_rule("ip6 saddr @bl_ipv6", "blocklist-ipv6-src"))
        input_lines.append('        ip6 saddr @bl_ipv6 drop comment "blocklist ipv6"')
        forward_lines.extend(
            [
                _block_log_rule("ip6 saddr @bl_ipv6", "blocklist-ipv6-src"),
                '        ip6 saddr @bl_ipv6 drop comment "blocklist ipv6"',
                _block_log_rule("ip6 daddr @bl_ipv6", "blocklist-ipv6-dst"),
                '        ip6 daddr @bl_ipv6 drop comment "blocklist ipv6"',
            ]
        )
        output_lines.append(_block_log_rule("ip6 daddr @bl_ipv6", "blocklist-ipv6-dst"))
        output_lines.append('        ip6 daddr @bl_ipv6 drop comment "blocklist ipv6"')
    return set_lines, input_lines, forward_lines, output_lines


def _geoip_fragments(
    geoip: object,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Render nftables sets and automatic drop rules for Geo-IP countries."""
    if geoip is None:
        return [], [], [], []
    import geoip as geomod

    try:
        raw = geoip if isinstance(geoip, dict) else {}
        state = geomod.normalize_state(raw)
    except geomod.GeoIpError as exc:
        raise RuleError(f"Geo-IP ungueltig: {exc}") from exc
    mode = state.get("mode", geomod.DEFAULT_MODE)
    v4, v6 = geomod.effective_entries(state)
    if not v4 and not v6:
        return [], [], [], []
    w4, w6 = geomod.effective_whitelist(state)
    set_lines: list[str] = []

    def add_set(name: str, family: str, entries: list[str]) -> None:
        set_type = "ipv4_addr" if family == "ipv4" else "ipv6_addr"
        set_lines.extend(
            [
                f"    set {name} {{",
                f"        type {set_type}",
                "        flags interval",
                "        elements = {",
            ]
        )
        for index in range(0, len(entries), 128):
            chunk = entries[index : index + 128]
            suffix = "," if index + 128 < len(entries) else ""
            set_lines.append("            " + ", ".join(chunk) + suffix)
        set_lines.extend(["        }", "    }"])

    if v4:
        add_set("geo_ipv4", "ipv4", v4)
        if w4:
            add_set("geo_whitelist_ipv4", "ipv4", w4)
    if v6:
        add_set("geo_ipv6", "ipv6", v6)
        if w6:
            add_set("geo_whitelist_ipv6", "ipv6", w6)
    if mode == "allow":
        if v4:
            add_set("geo_local_ipv4", "ipv4", list(geomod.LOCAL_IPV4_NETWORKS))
        if v6:
            add_set("geo_local_ipv6", "ipv6", list(geomod.LOCAL_IPV6_NETWORKS))
    input_lines: list[str] = []
    forward_lines: list[str] = []
    output_lines: list[str] = []
    if v4:
        wl4 = " ip saddr != @geo_whitelist_ipv4" if w4 else ""
        if mode == "allow":
            cond_src = f"ct state new ip saddr != @geo_ipv4 ip saddr != @geo_local_ipv4{wl4}"
            input_lines.append(_block_log_rule(cond_src, "geoip-allow-ipv4-src"))
            input_lines.append(f'        {cond_src} drop comment "geoip allow ipv4 src"')
            forward_lines.extend(
                [
                    _block_log_rule(cond_src, "geoip-allow-ipv4-src"),
                    f'        {cond_src} drop comment "geoip allow ipv4 src"',
                ]
            )
        else:
            cond_src = f"ct state new ip saddr @geo_ipv4{wl4}"
            input_lines.append(_block_log_rule(cond_src, "geoip-block-ipv4-src"))
            input_lines.append(f'        {cond_src} drop comment "geoip ipv4 src"')
            forward_lines.extend(
                [
                    _block_log_rule(cond_src, "geoip-block-ipv4-src"),
                    f'        {cond_src} drop comment "geoip ipv4 src"',
                ]
            )
    if v6:
        wl6 = " ip6 saddr != @geo_whitelist_ipv6" if w6 else ""
        if mode == "allow":
            cond_src = f"ct state new ip6 saddr != @geo_ipv6 ip6 saddr != @geo_local_ipv6{wl6}"
            input_lines.append(_block_log_rule(cond_src, "geoip-allow-ipv6-src"))
            input_lines.append(f'        {cond_src} drop comment "geoip allow ipv6 src"')
            forward_lines.extend(
                [
                    _block_log_rule(cond_src, "geoip-allow-ipv6-src"),
                    f'        {cond_src} drop comment "geoip allow ipv6 src"',
                ]
            )
        else:
            cond_src = f"ct state new ip6 saddr @geo_ipv6{wl6}"
            input_lines.append(_block_log_rule(cond_src, "geoip-block-ipv6-src"))
            input_lines.append(f'        {cond_src} drop comment "geoip ipv6 src"')
            forward_lines.extend(
                [
                    _block_log_rule(cond_src, "geoip-block-ipv6-src"),
                    f'        {cond_src} drop comment "geoip ipv6 src"',
                ]
            )
    return set_lines, input_lines, forward_lines, output_lines


def _address_set_lines(
    lists: list[dict], only_family: str | None = None, indent: str = "    "
) -> list[str]:
    lines: list[str] = []
    for item in lists:
        if only_family and item["family"] != only_family:
            continue
        if not item["entries"]:
            continue
        set_type = "ipv4_addr" if item["family"] == "ipv4" else "ipv6_addr"
        lines += [
            f"{indent}set al_{item['name']} {{",
            f"{indent}    type {set_type}",
            f"{indent}    flags interval",
            f"{indent}    elements = {{ {', '.join(item['entries'])} }}",
            f"{indent}}}",
        ]
    if not lines:
        lines = [f"{indent}# no address lists"]
    return lines


def _ocserv_group_lines(
    groups: list[dict] | None, ipv6_enabled: bool = True
) -> list[str]:
    """Per-group nftables rules for traffic coming from VPN clients (vpns*).

    Every group has its own IPv4 pool and optionally an IPv6 pool. Rules are
    placed before the general VPN forward rules; unmatched traffic falls
    through to the general rules unless the group's default action is 'deny'.
    """
    if not groups:
        return ["        # no OpenConnect group filter rules"]
    lines: list[str] = []
    for group in groups:
        if not isinstance(group, dict):
            raise RuleError("OpenConnect-Gruppenliste ist korrupt")
        gid = str(group.get("id", ""))
        if not GROUP_ID_RE.fullmatch(gid):
            raise RuleError(f"Ungueltige OpenConnect-Gruppen-ID: {gid!r}")
        try:
            pool = ipaddress.ip_network(str(group.get("network", "")), strict=False)
        except ValueError as exc:
            raise RuleError(f"Ungueltiger IP-Pool der Gruppe {gid}") from exc
        if pool.version != 4:
            raise RuleError(f"IP-Pool der Gruppe {gid} muss IPv4 sein")
        pool6: ipaddress.IPv6Network | None = None
        raw_pool6 = str(group.get("ipv6_network") or "").strip()
        if ipv6_enabled and raw_pool6:
            try:
                candidate6 = ipaddress.ip_network(raw_pool6, strict=False)
            except ValueError as exc:
                raise RuleError(f"Ungueltiger IPv6-Pool der Gruppe {gid}") from exc
            if candidate6.version != 6:
                raise RuleError(f"IPv6-Pool der Gruppe {gid} muss IPv6 sein")
            pool6 = candidate6
        default = str(group.get("filter_default", "allow")).strip().lower()
        if default not in ("allow", "deny"):
            raise RuleError(f"Ungueltige Standardaktion der Gruppe {gid}")
        rendered: list[str] = []
        for rule in group.get("filter_rules") or []:
            if not isinstance(rule, dict) or not rule.get("enabled", True):
                continue
            action = str(rule.get("action", "accept")).strip().lower()
            if action not in GROUP_ACTIONS:
                raise RuleError(f"Ungueltige Aktion in Gruppe {gid}")
            proto = str(rule.get("proto", "any")).strip().lower()
            if proto not in GROUP_PROTOS:
                raise RuleError(f"Ungueltiges Protokoll in Gruppe {gid}")
            dest = str(rule.get("dest", "") or "").strip()
            dest_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
            if dest:
                try:
                    dest_net = ipaddress.ip_network(dest, strict=False)
                except ValueError as exc:
                    raise RuleError(f"Ungueltiges Ziel in Gruppe {gid}") from exc
            dport = str(rule.get("dport", "") or "").strip()
            if dport and proto not in ("tcp", "udp"):
                raise RuleError(f"Ports sind in Gruppe {gid} nur bei TCP/UDP erlaubt")
            if proto == "icmp" and dest_net is not None and dest_net.version != 4:
                raise RuleError(f"ICMP-Ziel in Gruppe {gid} muss IPv4 sein")
            if proto == "icmpv6" and dest_net is not None and dest_net.version != 6:
                raise RuleError(f"ICMPv6-Ziel in Gruppe {gid} muss IPv6 sein")
            if dest_net is not None:
                families = ["ipv6" if dest_net.version == 6 else "ipv4"]
            elif proto == "icmpv6":
                families = ["ipv6"]
            elif proto == "icmp":
                families = ["ipv4"]
            else:
                families = ["ipv4"] + (["ipv6"] if pool6 is not None else [])
            for family in families:
                if family == "ipv6":
                    if not ipv6_enabled:
                        continue
                    if pool6 is None:
                        if proto == "icmpv6" or (
                            dest_net is not None and dest_net.version == 6
                        ):
                            raise RuleError(
                                f"IPv6-Filterregel in Gruppe {gid} erfordert einen IPv6-Pool"
                            )
                        continue
                    src_net: ipaddress.IPv4Network | ipaddress.IPv6Network = pool6
                    src_expr = f"ip6 saddr {src_net}"
                else:
                    src_net = pool
                    src_expr = f"ip saddr {src_net}"
                parts = [f'iifname "{OCSERV_IF}"', src_expr]
                if dest_net is not None:
                    parts.append(
                        f"{'ip' if dest_net.version == 4 else 'ip6'} daddr {dest_net}"
                    )
                if proto in ("tcp", "udp"):
                    if dport:
                        parts.append(f"{proto} dport {valid_port(dport)}")
                    else:
                        parts.append(f"meta l4proto {proto}")
                elif proto == "icmp":
                    parts.append("ip protocol icmp")
                elif proto == "icmpv6":
                    parts.append("ip6 nexthdr ipv6-icmp")
                match = " ".join(parts)
                comment = clean_desc(rule.get("desc"), "")
                comment_part = (
                    f'comment "vpn-group {gid}: {comment}"'
                    if comment
                    else f'comment "vpn-group {gid}"'
                )
                if action in ("drop", "reject"):
                    rendered.append(_block_log_rule(match, f"group-{action}-{gid}"))
                rendered.append("        " + " ".join([match, action, comment_part]))
        if not rendered and default == "allow":
            continue
        pool_label = f"{pool}, IPv6 {pool6}" if pool6 is not None else str(pool)
        lines.append(f"        # VPN group {gid} filter (pool {pool_label})")
        lines.extend(rendered)
        if default == "deny":
            cond = f'iifname "{OCSERV_IF}" ip saddr {pool}'
            lines.append(_block_log_rule(cond, f"group-default-deny-{gid}"))
            lines.append(
                f'        {cond} drop comment "vpn-group {gid}: default deny"'
            )
            if pool6 is not None:
                cond6 = f'iifname "{OCSERV_IF}" ip6 saddr {pool6}'
                lines.append(_block_log_rule(cond6, f"group-default-deny-{gid}"))
                lines.append(
                    f'        {cond6} drop comment "vpn-group {gid}: default deny"'
                )
    return lines or ["        # no OpenConnect group filter rules"]

def _ntp_lines(ntp: dict | None) -> list[str]:
    if not isinstance(ntp, dict) or not ntp.get("server_enabled"):
        return ["        # NTP server disabled"]
    allowed = ntp.get("allow") or []
    if not isinstance(allowed, list) or not allowed:
        return ["        # NTP server enabled without allowed client networks"]
    lines: list[str] = []
    for item in allowed:
        try:
            network = ipaddress.ip_network(str(item), strict=False)
        except ValueError as exc:
            raise RuleError(f"Ungueltiges NTP-Erlaubnisnetz: {item!r}") from exc
        family = "ip" if network.version == 4 else "ip6"
        lines.append(
            f'        {family} saddr {network} udp dport 123 accept comment "ntp server"'
        )
    return lines


def _snmp_lines(monitoring: dict | None) -> list[str]:
    if not isinstance(monitoring, dict):
        return ["        # SNMP disabled"]
    snmp = monitoring.get("snmp")
    if not isinstance(snmp, dict) or not snmp.get("enabled"):
        return ["        # SNMP disabled"]
    allowed = snmp.get("allowed_networks") or []
    if not isinstance(allowed, list) or not allowed:
        return ["        # SNMP enabled without allowed networks"]
    lines: list[str] = []
    for item in allowed:
        try:
            network = ipaddress.ip_network(str(item), strict=False)
        except ValueError as exc:
            raise RuleError(f"Ungueltiges SNMP-Erlaubnisnetz: {item!r}") from exc
        if network.prefixlen == 0:
            raise RuleError("SNMP-Erlaubnisnetz darf nicht /0 sein")
        family = "ip" if network.version == 4 else "ip6"
        lines.append(
            f'        {family} saddr {network} udp dport 161 accept comment "snmp"'
        )
    return lines


def _cluster_lines(cluster: dict | None) -> list[str]:
    if not isinstance(cluster, dict) or not cluster.get("enabled"):
        return ["        # cluster disabled"]
    peer = str(cluster.get("sync_peer_ip") or cluster.get("peer_host") or "").strip()
    iface = str(cluster.get("sync_interface") or "lan0").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", iface):
        raise RuleError("Ungueltiges Cluster-Sync-Interface")
    try:
        parsed = ipaddress.ip_address(peer)
    except ValueError:
        return ["        # cluster sync peer address missing/invalid"]
    family = "ip6" if parsed.version == 6 else "ip"
    lines = [
        f'        iifname "{iface}" {family} saddr {parsed} tcp dport 22 accept comment "cluster sync ssh"'
    ]
    if cluster.get("conntrackd", True):
        port = int(cluster.get("conntrackd_port") or 3780)
        lines.append(
            f'        iifname "{iface}" {family} saddr {parsed} udp dport {port} accept comment "cluster conntrackd"'
        )
    return lines


def _wan_vrrp_vip(wan: str, state: dict | None) -> str:
    if not isinstance(state, dict):
        return ""
    for entry in state.get("vrrp") or []:
        if not isinstance(entry, dict) or entry.get("interface") != wan:
            continue
        if str(entry.get("family") or "ipv4") != "ipv4":
            continue
        for vip in entry.get("vips") or []:
            try:
                parsed = ipaddress.ip_interface(str(vip))
            except ValueError:
                continue
            if parsed.version == 4:
                return str(parsed.ip)
    return ""


def _vrrp_lines(vrrp: list[dict] | None) -> list[str]:
    if not vrrp:
        return ["        # no VRRP instances"]
    seen: set[tuple[str, str]] = set()
    lines: list[str] = []
    for entry in vrrp:
        if not isinstance(entry, dict):
            raise RuleError("VRRP-State ist korrupt")
        iface = str(entry.get("interface", "")).strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", iface):
            raise RuleError(f"Ungueltiges VRRP-Interface: {iface!r}")
        family = str(entry.get("family", "ipv4")).strip().lower()
        if family not in ("ipv4", "ipv6"):
            raise RuleError(f"Ungueltige VRRP-Protokollfamilie: {family!r}")
        if (iface, family) in seen:
            continue
        seen.add((iface, family))
        if family == "ipv4":
            lines.append(
                f'        iifname "{iface}" ip protocol 112 accept comment "vrrp"'
            )
        else:
            lines.append(
                f'        iifname "{iface}" ip6 nexthdr 112 accept comment "vrrp"'
            )
    return lines or ["        # no VRRP instances"]


def _ocserv_params(ocserv: dict | None) -> dict:
    if not isinstance(ocserv, dict) or not ocserv.get("enabled"):
        return {
            "enabled": False,
            "bind_ip": "",
            "port": 443,
            "network": "10.30.0.0/24",
            "ipv6_network": "",
        }
    try:
        port = int(ocserv.get("port", 443))
    except (TypeError, ValueError) as exc:
        raise RuleError(f"Ungueltiger OpenConnect-Port: {ocserv.get('port')!r}") from exc
    if not 1 <= port <= 65535:
        raise RuleError(f"OpenConnect-Port ausserhalb 1-65535: {port}")
    try:
        network = ipaddress.ip_network(str(ocserv.get("network", "10.30.0.0/24")), strict=False)
    except ValueError as exc:
        raise RuleError(f"Ungueltiges OpenConnect-Netz: {ocserv.get('network')!r}") from exc
    if network.version != 4:
        raise RuleError("OpenConnect-Netz muss IPv4 sein")
    ipv6_raw = str(ocserv.get("ipv6_network") or "").strip()
    ipv6_network = ""
    if ipv6_raw:
        try:
            net6 = ipaddress.ip_network(ipv6_raw, strict=False)
        except ValueError as exc:
            raise RuleError(
                f"Ungueltiges OpenConnect-IPv6-Netz: {ocserv.get('ipv6_network')!r}"
            ) from exc
        if net6.version != 6:
            raise RuleError("OpenConnect-IPv6-Netz muss IPv6 sein")
        ipv6_network = str(net6)
    bind_raw = str(ocserv.get("bind_ip") or "").strip()
    bind_ip = ""
    if bind_raw:
        try:
            bind_ip = str(ipaddress.ip_address(bind_raw))
        except ValueError as exc:
            raise RuleError(f"Ungueltige OpenConnect-Bind-IP: {bind_raw!r}") from exc
    return {
        "enabled": True,
        "bind_ip": bind_ip,
        "port": port,
        "network": str(network),
        "ipv6_network": ipv6_network,
    }


def _ocserv_accept_lines(wan: str, oc: dict) -> list[str]:
    if not oc.get("enabled"):
        return []
    bind_ip = str(oc.get("bind_ip") or "")
    dest = ""
    if bind_ip:
        family = "ip6" if ":" in bind_ip else "ip"
        dest = f"{family} daddr {bind_ip} "
    return [
        f'        iifname "{wan}" {dest}tcp dport {oc["port"]} accept comment "openconnect tls"',
        f'        iifname "{wan}" {dest}udp dport {oc["port"]} accept comment "openconnect dtls"',
    ]



def _openvpn_params(openvpn: object) -> dict:
    """Validate/normalize the OpenVPN firewall view passed by the root helper."""
    disabled = {
        "uv_enabled": False,
        "uv_port": 1194,
        "uv_proto": "udp",
        "uv_network": "",
        "uv_ipv6_network": "",
        "uv_full_tunnel": False,
        "s2s_enabled": False,
        "s2s_port": 1195,
        "s2s_proto": "udp",
        "client_ifaces": [],
    }
    if not isinstance(openvpn, dict) or not openvpn:
        return disabled
    settings = openvpn.get("settings")
    if not isinstance(settings, dict):
        settings = {}
    s2s_state = openvpn.get("s2s")
    if not isinstance(s2s_state, dict):
        s2s_state = {}
    uv = settings.get("user_vpn") if isinstance(settings.get("user_vpn"), dict) else {}
    s2s = settings.get("s2s") if isinstance(settings.get("s2s"), dict) else {}

    def port(raw: object, default: int, what: str) -> int:
        try:
            value = int(raw if raw not in (None, "") else default)
        except (TypeError, ValueError) as exc:
            raise RuleError(f"Ungueltiger {what}: {raw!r}") from exc
        if not 1 <= value <= 65535:
            raise RuleError(f"{what} ausserhalb 1-65535: {value}")
        return value

    def proto(raw: object, what: str) -> str:
        value = str(raw or "udp").strip().lower()
        if value not in PROTOS:
            raise RuleError(f"Ungueltiges {what}: {value!r}")
        return value

    def network(raw: object, version: int, what: str) -> str:
        text = str(raw or "").strip()
        if not text:
            return ""
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise RuleError(f"Ungueltiges {what}: {text!r}") from exc
        if net.version != version:
            raise RuleError(f"{what} muss IPv{version} sein")
        return str(net)

    client_ifaces: list[str] = []
    for client in s2s_state.get("clients") or []:
        if not isinstance(client, dict) or not client.get("enabled", True):
            continue
        ident = str(client.get("id") or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{12}", ident):
            raise RuleError(f"Ungueltige OpenVPN-Client-ID: {ident!r}")
        name = f"ovpnc{ident[:10]}"
        if name not in client_ifaces:
            client_ifaces.append(name)

    return {
        "uv_enabled": bool(uv.get("enabled")),
        "uv_port": port(uv.get("port"), 1194, "OpenVPN-User-Port"),
        "uv_proto": proto(uv.get("proto"), "OpenVPN-User-Protokoll"),
        "uv_network": network(uv.get("network"), 4, "OpenVPN-User-Netz"),
        "uv_ipv6_network": network(uv.get("ipv6_network"), 6, "OpenVPN-User-IPv6-Netz"),
        "uv_full_tunnel": bool(uv.get("full_tunnel")),
        "s2s_enabled": bool(s2s.get("enabled")),
        "s2s_port": port(s2s.get("port"), 1195, "OpenVPN-S2S-Port"),
        "s2s_proto": proto(s2s.get("proto"), "OpenVPN-S2S-Protokoll"),
        "client_ifaces": client_ifaces,
    }


def _openvpn_accept_lines(wan: str, ov: dict) -> list[str]:
    lines: list[str] = []
    if ov.get("uv_enabled"):
        lines.append(
            f'        iifname "{wan}" {ov["uv_proto"]} dport {ov["uv_port"]} '
            'accept comment "openvpn user"'
        )
    if ov.get("s2s_enabled"):
        lines.append(
            f'        iifname "{wan}" {ov["s2s_proto"]} dport {ov["s2s_port"]} '
            'accept comment "openvpn s2s"'
        )
    return lines


def _openvpn_forward_lines(
    ov: dict, wan_ifaces: list[str], lan_ifaces: list[str]
) -> list[str]:
    lines: list[str] = []
    if ov.get("uv_enabled"):
        for wan in wan_ifaces:
            lines.append(
                f'        iifname "ovpns0" oifname "{wan}" accept comment "openvpn user"'
            )
        for lan in lan_ifaces:
            lines.append(
                f'        iifname "ovpns0" oifname "{lan}" accept comment "openvpn user"'
            )
            lines.append(
                f'        iifname "{lan}" oifname "ovpns0" accept comment "openvpn user"'
            )
    if ov.get("s2s_enabled"):
        lines.append('        iifname "ovpns1" accept comment "openvpn s2s"')
        lines.append('        oifname "ovpns1" accept comment "openvpn s2s"')
    for iface in ov.get("client_ifaces") or []:
        lines.append(f'        iifname "{iface}" accept comment "openvpn client"')
        lines.append(f'        oifname "{iface}" accept comment "openvpn client"')
    if not lines:
        lines.append("        # OpenVPN disabled")
    return lines


def valid_port(value: object) -> str:
    """Accept 1-65535 or a range 1000-2000."""
    text = str(value).strip()
    if re.fullmatch(r"\d{1,5}", text):
        port = int(text)
        if 1 <= port <= 65535:
            return str(port)
        raise RuleError(f"Port ausserhalb 1-65535: {text}")
    match = re.fullmatch(r"(\d{1,5})-(\d{1,5})", text)
    if match:
        low, high = int(match.group(1)), int(match.group(2))
        if 1 <= low <= high <= 65535:
            return f"{low}-{high}"
    raise RuleError(f"Ungueltiger Port: {text!r}")


def valid_network(value: object) -> str:
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as exc:
        raise RuleError(f"Ungueltiges Quellnetz: {value!r}") from exc
    if network.version != 4:
        raise RuleError("Nur IPv4-Netze werden unterstuetzt")
    return str(network)


def valid_address(value: object) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise RuleError(f"Ungueltige IP-Adresse: {value!r}") from exc
    if address.version != 4:
        raise RuleError("Nur IPv4-Adressen werden unterstuetzt")
    return str(address)


def valid_network_any(value: object) -> str:
    try:
        network = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as exc:
        raise RuleError(f"Ungueltiges Netz: {value!r}") from exc
    return str(network)


def clean_desc(value: object, fallback: str = "") -> str:
    text = DESC_RE.sub("", str(value or "")).strip()[:48]
    return text or fallback


def normalize_chain_name(value: object) -> str:
    name = str(value or "").strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,15}", name):
        raise RuleError(f"Ungueltiger Chain-Name {value!r}")
    if name in ("input", "output", "forward"):
        raise RuleError(f"'{name}' ist eine Basis-Chain und kann nicht angelegt werden")
    return name


ZONE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,15}$")


def zone_interface_map(state: object) -> dict[str, list[str]]:
    """Return {zone_id: [interface names]} for zone-based filter rules.

    Only L3 interfaces are included (bridge members and bond slaves are
    skipped, matching the zone firewall renderer).  Zone keys come from the
    configured zones plus any zone referenced by an interface.
    """
    if not isinstance(state, dict):
        return {}
    zones = state.get("zones") if isinstance(state.get("zones"), dict) else {}
    interfaces = [item for item in (state.get("interfaces") or []) if isinstance(item, dict)]
    enslaved: set[str] = set()
    for item in interfaces:
        kind = str(item.get("kind") or "").strip().lower()
        if kind == "bridge":
            for member in item.get("members") or []:
                enslaved.add(str(member or "").strip().lower())
        elif kind == "bond":
            for slave in item.get("slaves") or []:
                enslaved.add(str(slave or "").strip().lower())
    mapping: dict[str, list[str]] = {}
    for zid in zones:
        key = str(zid or "").strip().lower()
        if key:
            mapping.setdefault(key, [])
    for item in interfaces:
        name = str(item.get("name") or "").strip().lower()
        zone = str(item.get("zone") or "").strip().lower()
        if not name or not zone or name in enslaved:
            continue
        mapping.setdefault(zone, [])
        if name not in mapping[zone]:
            mapping[zone].append(name)
    for names in mapping.values():
        names.sort()
    return mapping


def _zone_iface_names(
    zone_ifaces: dict[str, list[str]] | None,
    zone: str,
    what: str = "Zone",
) -> list[str]:
    mapping = zone_ifaces or {}
    names = mapping.get(str(zone or "").strip().lower(), [])
    if not names:
        raise RuleError(f"{what} {zone!r} hat keine Interfaces")
    return [str(name) for name in names]


def _ifname_match(prefix: str, names: list[str]) -> str:
    if len(names) == 1:
        return f'{prefix} "{names[0]}"'
    quoted = ", ".join(f'"{name}"' for name in names)
    return f"{prefix} {{ {quoted} }}"


def normalize_filter_rule(
    rule: dict,
    chains: list[str],
    address_lists: object = None,
    zone_ifaces: dict[str, list[str]] | None = None,
) -> dict:
    list_index = _ensure_list_index(address_lists)
    chain = str(rule.get("chain", "input")).lower()
    if chain not in ("input", "output", "forward") and chain not in chains:
        raise RuleError(f"Unbekannte Chain {chain!r}")
    action = str(rule.get("action", "accept")).lower()
    if action not in ("accept", "drop", "reject", "jump"):
        raise RuleError("Aktion muss accept, drop, reject oder jump sein")
    target = ""
    if action == "jump":
        target = str(rule.get("target", "")).strip().lower()
        if target not in chains:
            raise RuleError(f"Jump-Ziel {target!r} existiert nicht")
        if target == chain:
            raise RuleError("Eine Chain kann nicht auf sich selbst springen")

    proto = str(rule.get("proto", "any")).lower()
    if proto not in FILTER_PROTOS:
        raise RuleError(f"Unbekanntes Protokoll {proto!r}")
    ip_proto: int | None = None
    if proto == "other":
        ip_proto = _bounded_int(rule.get("ip_proto"), "IP-Protokollnummer", 0, 255)
        if ip_proto is None:
            raise RuleError("IP-Protokollnummer ist bei Protokoll other erforderlich")

    source = str(rule.get("source", "")).strip()
    dest = str(rule.get("dest", "")).strip()
    source_list = str(rule.get("source_list", "")).strip().lower()
    dest_list = str(rule.get("dest_list", "")).strip().lower()
    if source and source_list:
        raise RuleError("Quelle: entweder CIDR oder Adressliste angeben, nicht beides")
    if dest and dest_list:
        raise RuleError("Ziel: entweder CIDR oder Adressliste angeben, nicht beides")
    def _filter_addr_token(value: str, what: str) -> str:
        if value == "@bad_ipv6":
            return value
        if value.startswith("@"):
            raise RuleError(f"Unbekanntes internes Set {value!r} fuer {what}")
        return valid_network_any(value)

    source = _filter_addr_token(source, "Quelle") if source else ""
    dest = _filter_addr_token(dest, "Ziel") if dest else ""
    families: set[int] = set()
    for value in (source, dest):
        if value == "@bad_ipv6":
            families.add(6)
        elif value:
            families.add(ipaddress.ip_network(value).version)
    for label, name in (("Quell", source_list), ("Ziel", dest_list)):
        if not name:
            continue
        info = list_index.get(name)
        if info is None:
            raise RuleError(f"{label}-Adressliste {name!r} existiert nicht")
        families.add(4 if info["family"] == "ipv4" else 6)
    if len(families) > 1:
        raise RuleError("Quelle und Ziel muessen dieselbe IP-Familie haben")
    hinted_family = next(iter(families), 0)
    if proto == "icmp" and hinted_family == 6:
        raise RuleError("ICMP-Regel passt nicht zu IPv6-Adressen")
    if proto == "icmpv6" and hinted_family == 4:
        raise RuleError("ICMPv6-Regel passt nicht zu IPv4-Adressen")
    if proto == "igmp" and hinted_family == 6:
        raise RuleError("IGMP-Regel passt nicht zu IPv6-Adressen")
    raw_family = str(rule.get("family", "") or "").strip().lower()
    if raw_family in ("auto", "automatisch"):
        raw_family = ""
    if raw_family and raw_family not in ("ipv4", "ipv6"):
        raise RuleError("Adressfamilie muss ipv4 oder ipv6 sein")
    if raw_family:
        requested_version = 4 if raw_family == "ipv4" else 6
        if hinted_family and hinted_family != requested_version:
            raise RuleError(
                f"Regel passt nicht zur Adressfamilie {raw_family}"
            )
        if proto == "icmp" and raw_family != "ipv4":
            raise RuleError("ICMP-Regel passt nicht zur Adressfamilie ipv6")
        if proto == "icmpv6" and raw_family != "ipv6":
            raise RuleError("ICMPv6-Regel passt nicht zur Adressfamilie ipv4")
        if proto == "igmp" and raw_family != "ipv4":
            raise RuleError("IGMP-Regel passt nicht zur Adressfamilie ipv6")
        family = raw_family
    else:
        family = "ipv6" if hinted_family == 6 else "ipv4"

    dport = str(rule.get("dport", "")).strip()
    if dport:
        if proto not in ("tcp", "udp"):
            raise RuleError("Ports sind nur bei TCP/UDP erlaubt")
        dport = valid_port(dport)

    iif = str(rule.get("iif", "")).strip().lower()
    oif = str(rule.get("oif", "")).strip().lower()
    for label, value in (("Eingangsinterface", iif), ("Ausgangsinterface", oif)):
        if value and not IF_MATCH_RE.fullmatch(value):
            raise RuleError(f"Ungueltiges {label} {value!r}")

    source_zone = str(rule.get("source_zone") or rule.get("src_zone") or "").strip().lower()
    dest_zone = str(rule.get("dest_zone") or rule.get("dst_zone") or "").strip().lower()
    for label, value in (("Quell-Zone", source_zone), ("Ziel-Zone", dest_zone)):
        if value and not ZONE_ID_RE.fullmatch(value):
            raise RuleError(f"Ungueltige {label} {value!r}")
    if source_zone and iif:
        raise RuleError("Quelle: entweder Quell-Zone oder Eingangsinterface angeben, nicht beides")
    if dest_zone and oif:
        raise RuleError("Ziel: entweder Ziel-Zone oder Ausgangsinterface angeben, nicht beides")
    if zone_ifaces is not None:
        zone_map = {
            str(key or "").strip().lower(): [
                str(name or "").strip().lower() for name in (names or []) if str(name or "").strip()
            ]
            for key, names in zone_ifaces.items()
        }
        for label, value in (("Quell-Zone", source_zone), ("Ziel-Zone", dest_zone)):
            if not value:
                continue
            if value not in zone_map:
                raise RuleError(f"{label} {value!r} existiert nicht")
            if not zone_map[value]:
                raise RuleError(f"{label} {value!r} hat keine Interfaces")

    raw_ct = rule.get("ct_state")
    if raw_ct is None:
        ct_tokens: list[object] = []
    elif isinstance(raw_ct, str):
        ct_tokens = [part for part in re.split(r"[,\s]+", raw_ct.strip()) if part]
    elif isinstance(raw_ct, (list, tuple, set)):
        ct_tokens = list(raw_ct)
    else:
        raise RuleError("ct_state ist ungueltig")
    ct_seen: set[str] = set()
    for token in ct_tokens:
        state = str(token).strip().lower()
        if not state:
            continue
        if state not in CT_STATES:
            raise RuleError(f"Ungueltiger Connection-State {token!r}")
        ct_seen.add(state)
    ct_states = [state for state in CT_STATES if state in ct_seen]

    raw_types = rule.get("icmp_types")
    if isinstance(raw_types, (list, tuple, set)):
        type_tokens = [str(item).strip().lower() for item in raw_types if str(item).strip()]
    else:
        type_tokens = [
            part.strip().lower()
            for part in re.split(r"[,\s]+", str(raw_types or "").strip())
            if part.strip()
        ]
    icmp_types: list[str] = []
    for token in type_tokens:
        if token not in ICMP_TYPES:
            raise RuleError(f"Ungueltiger ICMP-Typ {token!r}")
        if token not in icmp_types:
            icmp_types.append(token)
    if icmp_types and proto not in ("icmp", "icmpv6"):
        raise RuleError("ICMP-Typen sind nur bei Protokoll icmp oder icmpv6 erlaubt")

    tcp_flags = _tcp_flag_list(rule.get("tcp_flags"), "TCP-Flags")
    tcp_flags_clear = _tcp_flag_list(rule.get("tcp_flags_clear"), "TCP-Flags (nicht gesetzt)")
    if (tcp_flags or tcp_flags_clear) and proto != "tcp":
        raise RuleError("TCP-Flags sind nur bei Protokoll tcp erlaubt")
    overlap = [flag for flag in tcp_flags if flag in tcp_flags_clear]
    if overlap:
        raise RuleError(
            f"TCP-Flag {overlap[0]!r} kann nicht gleichzeitig gesetzt und nicht gesetzt sein"
        )

    hoplimit_raw = rule.get("hoplimit")
    hoplimit: int | None = None
    if hoplimit_raw is not None and str(hoplimit_raw).strip() != "":
        if isinstance(hoplimit_raw, bool):
            raise RuleError("Ungueltige IPv6-Hop-Limit")
        try:
            hoplimit = int(str(hoplimit_raw).strip())
        except (TypeError, ValueError) as exc:
            raise RuleError(f"Ungueltige IPv6-Hop-Limit: {hoplimit_raw!r}") from exc
        if not 0 <= hoplimit <= 255:
            raise RuleError("IPv6-Hop-Limit muss zwischen 0 und 255 liegen")
    if hoplimit is not None and family != "ipv6":
        raise RuleError("IPv6-Hop-Limit ist nur bei Adressfamilie ipv6 erlaubt")

    rate_limit = _bounded_int(rule.get("rate_limit"), "Rate-Limit", 1, MAX_RATE)
    rate_burst = _bounded_int(rule.get("rate_burst"), "Burst", 1, MAX_RATE)
    rate_unit = str(rule.get("rate_unit", "") or "").strip().lower()
    if rate_limit is None:
        if rate_burst is not None:
            raise RuleError("Burst benoetigt ein Rate-Limit")
        rate_unit = ""
    else:
        if not rate_unit:
            rate_unit = "minute"
        if rate_unit not in RATE_UNITS:
            raise RuleError("Zeiteinheit muss second, minute, hour oder day sein")

    is_default = _flag(rule.get("default"), False)
    hook = str(rule.get("hook", "")).strip().lower()
    stage = str(rule.get("stage", "")).strip().lower()
    if hook and hook not in DEFAULT_RULE_HOOKS:
        raise RuleError(f"Unbekannter Standardregel-Hook {hook!r}")
    if is_default:
        if hook not in DEFAULT_RULE_HOOKS:
            raise RuleError("Standardregel benoetigt einen gueltigen Hook")
        if stage not in ("pre", "post"):
            stage = "pre" if hook.endswith("_pre") else "post"
    else:
        hook = ""
        stage = ""

    return {
        "id": str(rule.get("id", ""))[:64],
        "chain": chain,
        "action": action,
        "target": target,
        "family": family,
        "proto": proto,
        "ip_proto": ip_proto,
        "source": source,
        "source_list": source_list,
        "dest": dest,
        "dest_list": dest_list,
        "dport": dport,
        "iif": iif,
        "oif": oif,
        "source_zone": source_zone,
        "dest_zone": dest_zone,
        "ct_state": ct_states,
        "icmp_types": ", ".join(icmp_types),
        "tcp_flags": tcp_flags,
        "tcp_flags_clear": tcp_flags_clear,
        "hoplimit": hoplimit,
        "rate_limit": rate_limit,
        "rate_unit": rate_unit,
        "rate_burst": rate_burst,
        "log": _flag(rule.get("log"), False),
        "desc": clean_desc(rule.get("desc"), ""),
        "enabled": _flag(rule.get("enabled"), True),
        "default": is_default,
        "hook": hook,
        "stage": stage,
    }


def filter_rule_families(rule: object, address_lists: object = None) -> tuple[str, ...]:
    """Return the IP family of a filter rule.

    Family-specific rules carry exactly one ``family`` (ipv4 or ipv6). Legacy
    rules without that field fall back to inference; shared legacy rules are
    split by migration and are no longer rendered as both families.
    """
    if not isinstance(rule, dict):
        return ("ipv4", "ipv6")
    explicit = str(rule.get("family") or "").strip().lower()
    if explicit in ("ipv4", "ipv6"):
        return (explicit,)
    list_index = _ensure_list_index(address_lists) if address_lists is not None else {}
    families: set[str] = set()

    def _add_address(value: object) -> None:
        text = str(value or "").strip()
        if not text:
            return
        if text == "@bad_ipv6":
            families.add("ipv6")
            return
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return
        families.add("ipv4" if network.version == 4 else "ipv6")

    _add_address(rule.get("source"))
    _add_address(rule.get("dest"))
    for key in ("source_list", "dest_list"):
        name = str(rule.get(key) or "").strip().lower()
        if not name:
            continue
        info = list_index.get(name)
        if isinstance(info, dict) and info.get("family") in ("ipv4", "ipv6"):
            families.add(str(info["family"]))
    proto = str(rule.get("proto") or "any").strip().lower()
    if proto in ("icmp", "igmp"):
        families.add("ipv4")
    elif proto == "icmpv6":
        families.add("ipv6")
    hoplimit = rule.get("hoplimit")
    if hoplimit is not None and str(hoplimit).strip() not in ("", "none"):
        families.add("ipv6")
    if not families:
        return ("ipv4", "ipv6")
    return tuple(family for family in ("ipv4", "ipv6") if family in families)


def filter_rule_matches_family(
    rule: object, family: str, address_lists: object = None
) -> bool:
    return str(family).strip().lower() in filter_rule_families(rule, address_lists)


def reorder_selected_items(items: object, ids: object) -> list | None:
    """Reorder selected item ids while keeping unselected items in their slots.

    This lets filtered IPv4/IPv6 views reorder only the visible rules without
    moving rules of the other family. Returns None for invalid/unknown ids.
    """
    if not isinstance(items, list) or not isinstance(ids, list) or not ids:
        return None
    if any(not isinstance(value, str) or not value for value in ids):
        return None
    if len(set(ids)) != len(ids):
        return None
    by_id = {
        str(entry.get("id")): entry
        for entry in items
        if isinstance(entry, dict) and entry.get("id")
    }
    if any(ident not in by_id for ident in ids):
        return None
    selected = set(ids)
    queue = iter(ids)
    result: list = []
    for entry in items:
        entry_id = str(entry.get("id")) if isinstance(entry, dict) and entry.get("id") else ""
        if entry_id in selected:
            result.append(by_id[next(queue)])
        else:
            result.append(entry)
    return result


def _normalize_v4_list_ref(list_index: dict[str, dict], name: str, what: str) -> str:
    name = name.strip().lower()
    if not name:
        return ""
    info = list_index.get(name)
    if info is None:
        raise RuleError(f"{what}-Adressliste {name!r} existiert nicht")
    if info["family"] != "ipv4":
        raise RuleError(f"{what}-Adressliste {name!r} muss IPv4 sein (NAT ist IPv4-only)")
    return name


def normalize_srcnat(rule: dict, address_lists: object = None) -> dict:
    list_index = _ensure_list_index(address_lists)
    action = str(rule.get("action", "masquerade")).lower()
    if action not in ("masquerade", "snat"):
        raise RuleError("srcnat-Aktion muss masquerade oder snat sein")
    source = str(rule.get("source", "")).strip()
    dest = str(rule.get("dest", "")).strip()
    source_list = str(rule.get("source_list", "")).strip().lower()
    dest_list = str(rule.get("dest_list", "")).strip().lower()
    if source and source_list:
        raise RuleError("srcnat-Quelle: entweder CIDR oder Adressliste angeben")
    if dest and dest_list:
        raise RuleError("srcnat-Ziel: entweder CIDR oder Adressliste angeben")
    source = valid_network(source) if source else ""
    dest = valid_network(dest) if dest else ""
    source_list = _normalize_v4_list_ref(list_index, source_list, "Quell")
    dest_list = _normalize_v4_list_ref(list_index, dest_list, "Ziel")
    to = str(rule.get("to", "")).strip()
    if action == "snat" and not to:
        raise RuleError("snat benoetigt eine Zieladresse")
    to = valid_address(to) if to else ""
    oif = str(rule.get("oif", "")).strip().lower()
    if oif and not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", oif):
        raise RuleError(f"Ungueltiges Ausgangsinterface {oif!r}")
    return {
        "id": str(rule.get("id", ""))[:64],
        "action": action,
        "oif": oif,
        "source": source,
        "source_list": source_list,
        "dest": dest,
        "dest_list": dest_list,
        "to": to,
        "desc": clean_desc(rule.get("desc"), ""),
        "enabled": _flag(rule.get("enabled"), True),
    }


def normalize_dstnat(rule: dict, default_iif: str, address_lists: object = None) -> dict:
    list_index = _ensure_list_index(address_lists)
    proto = str(rule.get("proto", "tcp")).lower()
    if proto not in ("tcp", "udp"):
        raise RuleError("dstnat unterstuetzt TCP und UDP")
    iif = str(rule.get("iif", "")).strip().lower() or default_iif
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,14}", iif):
        raise RuleError(f"Ungueltiges Eingangsinterface {iif!r}")
    source = str(rule.get("source", "")).strip()
    source_list = str(rule.get("source_list", "")).strip().lower()
    if source and source_list:
        raise RuleError("dstnat-Quelle: entweder CIDR oder Adressliste angeben")
    source = valid_network(source) if source else ""
    source_list = _normalize_v4_list_ref(list_index, source_list, "Quell")
    ext_ip_raw = str(rule.get("ext_ip", "")).strip()
    ext_ip = valid_address(ext_ip_raw) if ext_ip_raw else ""
    return {
        "id": str(rule.get("id", ""))[:64],
        "proto": proto,
        "iif": iif,
        "ext_ip": ext_ip,
        "source": source,
        "source_list": source_list,
        "ext_port": valid_port(rule.get("ext_port", "")),
        "int_ip": valid_address(rule.get("int_ip", "")),
        "int_port": valid_port(rule.get("int_port", "")),
        "desc": clean_desc(rule.get("desc"), "Portfreigabe"),
        "enabled": _flag(rule.get("enabled"), True),
    }


def normalize_nat_state(nat_rules: dict, wan: str, address_lists: object = None) -> dict:
    nat_rules = nat_rules if isinstance(nat_rules, dict) else {}
    srcnat = [normalize_srcnat(r, address_lists) for r in (nat_rules.get("srcnat") or [])]
    dstnat = [
        normalize_dstnat(r, wan, address_lists) for r in (nat_rules.get("dstnat") or [])
    ]
    return {"srcnat": srcnat, "dstnat": dstnat}


def _filter_conditions(
    rule: dict,
    list_index: dict[str, dict] | None = None,
    zone_ifaces: dict[str, list[str]] | None = None,
) -> list[str]:
    list_index = list_index or {}
    parts: list[str] = []
    rule_family = str(rule.get("family") or "").strip().lower()
    if rule_family == "ipv4":
        parts.append("meta nfproto ipv4")
    elif rule_family == "ipv6":
        parts.append("meta nfproto ipv6")
    if rule.get("source_zone"):
        names = _zone_iface_names(zone_ifaces, str(rule["source_zone"]), "Quell-Zone")
        parts.append(_ifname_match("iifname", names))
    elif rule.get("iif"):
        parts.append(f'iifname "{rule["iif"]}"')
    if rule.get("dest_zone"):
        names = _zone_iface_names(zone_ifaces, str(rule["dest_zone"]), "Ziel-Zone")
        parts.append(_ifname_match("oifname", names))
    elif rule.get("oif"):
        parts.append(f'oifname "{rule["oif"]}"')
    if rule.get("hoplimit") is not None:
        parts.append(f'ip6 hoplimit {int(rule["hoplimit"])}')
    if rule.get("ct_state"):
        parts.append(f'ct state {{ {", ".join(rule["ct_state"])} }}')
    if rule["source"]:
        if rule["source"] == "@bad_ipv6":
            parts.append("ip6 saddr @bad_ipv6")
        else:
            family = "ip6" if ipaddress.ip_network(rule["source"]).version == 6 else "ip"
            parts.append(f'{family} saddr {rule["source"]}')
    elif rule.get("source_list"):
        info = list_index.get(rule["source_list"]) or {"family": "ipv4"}
        family = "ip6" if info["family"] == "ipv6" else "ip"
        parts.append(f'{family} saddr @al_{rule["source_list"]}')
    if rule["dest"]:
        if rule["dest"] == "@bad_ipv6":
            parts.append("ip6 daddr @bad_ipv6")
        else:
            family = "ip6" if ipaddress.ip_network(rule["dest"]).version == 6 else "ip"
            parts.append(f'{family} daddr {rule["dest"]}')
    elif rule.get("dest_list"):
        info = list_index.get(rule["dest_list"]) or {"family": "ipv4"}
        family = "ip6" if info["family"] == "ipv6" else "ip"
        parts.append(f'{family} daddr @al_{rule["dest_list"]}')
    if rule["proto"] in ("tcp", "udp"):
        if rule["dport"]:
            parts.append(f'{rule["proto"]} dport {rule["dport"]}')
        else:
            parts.append(f'meta l4proto {rule["proto"]}')
    elif rule["proto"] == "icmp":
        types = str(rule.get("icmp_types") or "").strip()
        if types:
            if "," in types:
                parts.append(f"icmp type {{ {types} }}")
            else:
                parts.append(f"icmp type {types}")
        else:
            parts.append("ip protocol icmp")
    elif rule["proto"] == "icmpv6":
        types = str(rule.get("icmp_types") or "").strip()
        if types:
            if "," in types:
                parts.append(f"icmpv6 type {{ {types} }}")
            else:
                parts.append(f"icmpv6 type {types}")
        else:
            parts.append("meta l4proto ipv6-icmp")
    elif rule["proto"] == "other":
        parts.append(f"meta l4proto {int(rule['ip_proto'])}")
    elif rule["proto"] in IP_PROTOCOL_NUMBERS:
        parts.append(f"meta l4proto {IP_PROTOCOL_NUMBERS[rule['proto']]}")
    flags_set = _tcp_flag_list(rule.get("tcp_flags"))
    flags_clear = _tcp_flag_list(rule.get("tcp_flags_clear"))
    if flags_set or flags_clear:
        mask = flags_set + [flag for flag in flags_clear if flag not in flags_set]
        mask_expr = " | ".join(mask)
        if flags_set:
            value_expr = " | ".join(flags_set)
            if len(flags_set) > 1:
                value_expr = f"({value_expr})"
            parts.append(f"tcp flags & ({mask_expr}) == {value_expr}")
        else:
            parts.append(f"tcp flags & ({mask_expr}) == 0")
    return parts


def _rate_limit_clause(rule: dict) -> str:
    rate_raw = rule.get("rate_limit")
    if rate_raw is None or str(rate_raw).strip() == "":
        return ""
    rate = int(str(rate_raw).strip())
    unit = str(rule.get("rate_unit") or "").strip().lower() or "minute"
    if unit not in RATE_UNITS:
        raise RuleError("Zeiteinheit muss second, minute, hour oder day sein")
    clause = f"limit rate {rate}/{unit}"
    burst_raw = rule.get("rate_burst")
    if burst_raw is not None and str(burst_raw).strip() != "":
        clause += f" burst {int(str(burst_raw).strip())} packets"
    return clause


def _filter_line(
    rule: dict,
    list_index: dict[str, dict] | None = None,
    zone_ifaces: dict[str, list[str]] | None = None,
) -> str:
    parts = _filter_conditions(rule, list_index, zone_ifaces)
    limit_clause = _rate_limit_clause(rule)
    if limit_clause:
        parts.append(limit_clause)
    if rule.get("log"):
        label = rule.get("desc") or rule.get("action", "rule")
        label = label.replace('"', "")
        action = str(rule.get("action", "rule")).replace('"', "")
        parts.append(f'log prefix "{RULE_LOG_PREFIX}{action}:{label} "')

    if rule["action"] == "jump":
        parts.append(f'jump {rule["target"]}')
    else:
        parts.append(rule["action"])
    line = " ".join(parts)
    if rule["desc"]:
        line += f' comment "{rule["desc"]}"'
    return line


def wg_interfaces(cfg: dict) -> list[dict]:
    """Return WireGuard interfaces for firewall rendering (multi-interface safe)."""
    result: list[dict] = []
    raw = cfg.get("wg_interfaces")
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip().lower()
            if not re.fullmatch(r"wg[0-9]{1,3}", name):
                continue
            if item.get("enabled") is False:
                continue
            if any(existing["name"] == name for existing in result):
                continue
            try:
                network = str(ipaddress.ip_network(str(item.get("network") or ""), strict=False))
                port = int(item.get("port") or 0)
            except (ValueError, TypeError):
                continue
            if not 1 <= port <= 65535:
                continue
            result.append({"name": name, "network": network, "port": port})
    if not isinstance(raw, list):
        result.append(
            {
                "name": "wg0",
                "network": str(ipaddress.ip_network(cfg.get("wg_net", "10.10.0.0/24"), strict=False)),
                "port": int(cfg.get("wg_port", 51820)),
            }
        )
    result.sort(key=lambda item: int(item["name"][2:]))
    return result


def _wg_nat_sources(cfg: dict) -> str:
    wgs = wg_interfaces(cfg)
    return ", ".join(
        [str(cfg.get("lan_net", "192.168.56.0/24"))]
        + [item["network"] for item in wgs]
    )


DEFAULT_RULE_DESCRIPTIONS = {
    "defconf-input-invalid": "Drop invalid input connection state",
    "defconf-input-icmp": "Allow basic ICMPv4 diagnostics",
    "defconf-input-icmpv6": "Allow ICMPv6 discovery and diagnostics",
    "defconf-input-traceroute": "Allow UDP traceroute probes",
    "defconf-input-dhcpv6-client": "Allow DHCPv6 client replies",
    "defconf-input-established": "Allow established and related input",
    "defconf-forward-invalid": "Drop invalid forward connection state",
    "defconf-forward-bad-ipv6-src": "Drop reserved or invalid IPv6 sources",
    "defconf-forward-bad-ipv6-dst": "Drop reserved or invalid IPv6 destinations",
    "defconf-forward-hoplimit1": "Drop ICMPv6 with hop limit 1",
    "defconf-forward-established": "Allow established and related forward",
    "defconf-forward-icmpv6": "Allow ICMPv6 forwarding",
}
DEFAULT_WAN_DROP_DESC = "Block WAN traffic unless explicitly allowed"
DEFAULT_WAN_DROP_ID = "defconf-forward-wan-drop"
LEGACY_WAN_DROP_PREFIX = "defconf-forward-wan-drop-"


def default_rule_description(rule_id: str) -> str:
    rid = str(rule_id or "")
    if rid.endswith("-v6"):
        rid = rid[:-3]
    if rid == DEFAULT_WAN_DROP_ID or rid.startswith(LEGACY_WAN_DROP_PREFIX):
        return DEFAULT_WAN_DROP_DESC
    return DEFAULT_RULE_DESCRIPTIONS.get(rid, "")


def refresh_default_rule_descriptions(rules: object) -> tuple[list, int]:
    """Replace old built-in descriptions (defconf: prefix) with own wording.

    Custom descriptions and user-defined rules are preserved. Existing stable
    rule ids stay unchanged so merge/restore and saved rules keep working.
    """
    if not isinstance(rules, list):
        return rules, 0  # type: ignore[return-value]
    updated: list = []
    changed = 0
    for entry in rules:
        if not isinstance(entry, dict):
            updated.append(entry)
            continue
        desc = str(entry.get("desc") or "")
        new_desc = ""
        if entry.get("default") and desc.startswith("defconf:"):
            new_desc = default_rule_description(str(entry.get("id") or ""))
        if new_desc and new_desc != desc:
            rule = dict(entry)
            rule["desc"] = new_desc
            updated.append(rule)
            changed += 1
        else:
            updated.append(entry)
    return updated, changed


def _unique_rule_id(base: str, used: set[str]) -> str:
    candidate = base[:64]
    if candidate not in used:
        return candidate
    for number in range(2, 10000):
        suffix = f"-{number}"
        candidate = base[: 64 - len(suffix)] + suffix
        if candidate not in used:
            return candidate
    return base[:64]


def split_filter_rules_to_families(
    rules: object, address_lists: object = None
) -> tuple[list, int]:
    """Assign every legacy rule a single family; duplicate shared rules.

    Rules with an explicit family stay unchanged. Legacy family-specific rules
    receive that family. Legacy shared rules (no family hints) are duplicated
    into IPv4 (keeping the original id) and IPv6 (id + ``-v6``).
    """
    if not isinstance(rules, list):
        return rules, 0  # type: ignore[return-value]
    list_index = _ensure_list_index(address_lists) if address_lists is not None else {}
    used = {
        str(entry.get("id"))
        for entry in rules
        if isinstance(entry, dict) and entry.get("id")
    }
    result: list = []
    changed = 0
    for index, entry in enumerate(rules):
        if not isinstance(entry, dict):
            result.append(entry)
            continue
        raw_family = str(entry.get("family") or "").strip().lower()
        if raw_family in ("ipv4", "ipv6"):
            result.append(entry)
            continue
        families = filter_rule_families(entry, list_index)
        if len(families) == 1:
            rule = dict(entry)
            rule["family"] = families[0]
            result.append(rule)
            changed += 1
            continue
        base = str(entry.get("id") or f"rule-{index:04d}").strip()[:64] or f"rule-{index:04d}"
        v4 = dict(entry)
        v4["family"] = "ipv4"
        v4["id"] = base
        v6 = dict(entry)
        v6["family"] = "ipv6"
        v6["id"] = _unique_rule_id(base + "-v6", used)
        used.add(v6["id"])
        result.extend([v4, v6])
        changed += 1
    return result, changed


def default_filter_rules(wan_ifaces: object = None) -> list[dict]:
    """Return editable built-in default firewall rules with stable ids.

    WAN-scoped default rules use the source zone ``wan`` so they follow all
    configured WAN interfaces dynamically. ``wan_ifaces`` is kept for caller
    compatibility but no longer creates per-interface rules.
    """
    _ = wan_ifaces

    raw_rules: list[dict] = [
        {
            "id": "defconf-input-invalid",
            "family": "both",
            "chain": "input",
            "action": "drop",
            "proto": "any",
            "ct_state": ["invalid"],
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-invalid"],
            "default": True,
            "hook": "input_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-input-icmp",
            "family": "ipv4",
            "chain": "input",
            "action": "accept",
            "proto": "icmp",
            "icmp_types": "echo-request, destination-unreachable, time-exceeded, parameter-problem",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-icmp"],
            "default": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-input-icmpv6",
            "family": "ipv6",
            "chain": "input",
            "action": "accept",
            "proto": "icmpv6",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-icmpv6"],
            "default": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-input-traceroute",
            "family": "both",
            "chain": "input",
            "action": "accept",
            "proto": "udp",
            "dport": "33434-33534",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-traceroute"],
            "default": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-input-dhcpv6-client",
            "family": "ipv6",
            "chain": "input",
            "action": "accept",
            "proto": "udp",
            "source": "fe80::/10",
            "dport": "546",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-dhcpv6-client"],
            "default": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-input-established",
            "family": "both",
            "chain": "input",
            "action": "accept",
            "proto": "any",
            "ct_state": ["established", "related"],
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-input-established"],
            "default": True,
            "hook": "input_post",
            "stage": "post",
        },
        {
            "id": "defconf-forward-invalid",
            "family": "both",
            "chain": "forward",
            "action": "drop",
            "proto": "any",
            "source_zone": "wan",
            "ct_state": ["invalid"],
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-invalid"],
            "default": True,
            "hook": "forward_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-forward-bad-ipv6-src",
            "family": "ipv6",
            "chain": "forward",
            "action": "drop",
            "proto": "any",
            "source": "@bad_ipv6",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-bad-ipv6-src"],
            "default": True,
            "hook": "forward_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-forward-bad-ipv6-dst",
            "family": "ipv6",
            "chain": "forward",
            "action": "drop",
            "proto": "any",
            "dest": "@bad_ipv6",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-bad-ipv6-dst"],
            "default": True,
            "hook": "forward_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-forward-hoplimit1",
            "family": "ipv6",
            "chain": "forward",
            "action": "drop",
            "proto": "icmpv6",
            "hoplimit": 1,
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-hoplimit1"],
            "default": True,
            "hook": "forward_pre",
            "stage": "pre",
        },
        {
            "id": "defconf-forward-established",
            "family": "both",
            "chain": "forward",
            "action": "accept",
            "proto": "any",
            "source_zone": "wan",
            "ct_state": ["established", "related"],
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-established"],
            "default": True,
            "hook": "forward_auth",
            "stage": "post",
        },
        {
            "id": "defconf-forward-icmpv6",
            "family": "ipv6",
            "chain": "forward",
            "action": "accept",
            "proto": "icmpv6",
            "desc": DEFAULT_RULE_DESCRIPTIONS["defconf-forward-icmpv6"],
            "default": True,
            "hook": "forward_auth",
            "stage": "post",
        },
    ]
    expanded: list[dict] = []
    for rule in raw_rules:
        if rule.get("family") == "both":
            v4 = dict(rule)
            v4["family"] = "ipv4"
            v6 = dict(rule)
            v6["family"] = "ipv6"
            v6["id"] = f"{rule['id']}-v6"
            expanded.extend([v4, v6])
        else:
            expanded.append(rule)
    raw_rules = expanded
    for id_suffix, family in (("", "ipv4"), ("-v6", "ipv6")):
        raw_rules.append(
            {
                "id": f"{DEFAULT_WAN_DROP_ID}{id_suffix}",
                "family": family,
                "chain": "forward",
                "action": "drop",
                "proto": "any",
                "source_zone": "wan",
                "desc": DEFAULT_WAN_DROP_DESC,
                "default": True,
                "hook": "forward_wan_drop",
                "stage": "post",
            }
        )
    return [normalize_filter_rule(rule, []) for rule in raw_rules]


def migrate_default_filter_rules_v29(raw: object) -> tuple[list, int]:
    """Phase 92: zone-based WAN defaults and removal of default HIP rules.

    - Drops built-in HIP default rules (custom rules with proto hip stay).
    - Sets source_zone=wan on untouched forward invalid/established defaults.
    - Converts legacy per-WAN-interface drop defaults into one source-zone WAN
      rule per address family (preserving other rule settings).
    """
    if not isinstance(raw, list):
        return raw, 0  # type: ignore[return-value]
    existing_new_families: set[str] = set()
    for entry in raw:
        if not isinstance(entry, dict) or entry.get("default") is not True:
            continue
        rid = str(entry.get("id") or "")
        if rid in (DEFAULT_WAN_DROP_ID, f"{DEFAULT_WAN_DROP_ID}-v6"):
            fam = str(entry.get("family") or ("ipv6" if rid.endswith("-v6") else "ipv4")).strip().lower()
            existing_new_families.add(fam if fam in ("ipv4", "ipv6") else "ipv4")
    migrated_wan_families = set(existing_new_families)
    result: list = []
    changed = 0
    for entry in raw:
        if not isinstance(entry, dict) or entry.get("default") is not True:
            result.append(entry)
            continue
        rid = str(entry.get("id") or "")
        base = rid[:-3] if rid.endswith("-v6") else rid
        if base == "defconf-forward-hip":
            changed += 1
            continue
        rule = dict(entry)
        if base in ("defconf-forward-invalid", "defconf-forward-established"):
            if not str(rule.get("source_zone") or "").strip() and not str(rule.get("iif") or "").strip():
                rule["source_zone"] = "wan"
                changed += 1
        elif base.startswith(LEGACY_WAN_DROP_PREFIX):
            fam = str(rule.get("family") or ("ipv6" if rid.endswith("-v6") else "ipv4")).strip().lower()
            if fam not in ("ipv4", "ipv6"):
                fam = "ipv6" if rid.endswith("-v6") else "ipv4"
            if fam in migrated_wan_families:
                changed += 1
                continue
            rule["id"] = f"{DEFAULT_WAN_DROP_ID}-v6" if fam == "ipv6" else DEFAULT_WAN_DROP_ID
            rule["family"] = fam
            rule["source_zone"] = "wan"
            rule["iif"] = ""
            migrated_wan_families.add(fam)
            changed += 1
        result.append(rule)
    return result, changed


LEGACY_UNTRACKED_RULE_IDS = ("defconf-input-untracked", "defconf-forward-untracked")


def remove_legacy_untracked_default_rules(raw: object) -> tuple[list, int]:
    """Remove old built-in accept-untracked rules while keeping user rules.

    Only untouched default rules (accept, proto any, ct_state untracked, no
    other match constraints) with the legacy default ids are removed; custom
    rules that explicitly allow untracked traffic are preserved.
    """
    if not isinstance(raw, list):
        return raw, 0  # type: ignore[return-value]
    result: list = []
    removed = 0
    for entry in raw:
        if isinstance(entry, dict) and entry.get("default") is True:
            rid = str(entry.get("id") or "")
            base = rid[:-3] if rid.endswith("-v6") else rid
            ct_raw = entry.get("ct_state")
            if isinstance(ct_raw, str):
                ct_tokens = sorted(
                    {part.strip().lower() for part in re.split(r"[,\s]+", ct_raw) if part.strip()}
                )
            elif isinstance(ct_raw, (list, tuple, set)):
                ct_tokens = sorted(
                    {str(part).strip().lower() for part in ct_raw if str(part).strip()}
                )
            else:
                ct_tokens = []
            constraints = any(
                entry.get(key)
                for key in (
                    "source",
                    "source_list",
                    "dest",
                    "dest_list",
                    "dport",
                    "iif",
                    "oif",
                    "source_zone",
                    "dest_zone",
                    "icmp_types",
                    "tcp_flags",
                    "tcp_flags_clear",
                    "rate_limit",
                    "rate_burst",
                    "log",
                )
            ) or entry.get("hoplimit") is not None or entry.get("ip_proto") is not None
            if (
                base in LEGACY_UNTRACKED_RULE_IDS
                and str(entry.get("action") or "accept").lower() == "accept"
                and str(entry.get("proto") or "any").lower() == "any"
                and ct_tokens == ["untracked"]
                and not constraints
            ):
                removed += 1
                continue
        result.append(entry)
    return result, removed


def merge_default_filter_rules(existing: object, wan_ifaces: object = None) -> tuple[list[dict], int]:
    """Add missing default rules while preserving user rules and existing defaults."""
    current = [entry for entry in (existing if isinstance(existing, list) else []) if isinstance(entry, dict)]
    defaults = default_filter_rules(wan_ifaces)
    present = {str(entry.get("id") or "") for entry in current}
    missing = [rule for rule in defaults if rule["id"] not in present]
    if not missing:
        return current, 0
    if not current:
        return defaults, len(defaults)
    pre = [rule for rule in missing if rule.get("stage") == "pre"]
    rest = [rule for rule in missing if rule.get("stage") != "pre"]
    return pre + current + rest, len(missing)


def _default_rule_blocks(
    rules: list[dict],
    list_index: dict[str, dict] | None = None,
    zone_ifaces: dict[str, list[str]] | None = None,
) -> tuple[str, str, str, str, str]:
    grouped: dict[str, list[str]] = {hook: [] for hook in DEFAULT_RULE_HOOKS}
    for rule in rules:
        if not rule.get("default") or not rule.get("enabled", True):
            continue
        hook = rule.get("hook")
        if hook in grouped:
            if rule.get("action") in ("drop", "reject") and not rule.get("log"):
                conditions = " ".join(_filter_conditions(rule, list_index, zone_ifaces))
                token = "default-" + str(rule.get("id") or "rule")
                grouped[hook].append(_block_log_rule(conditions, token))
            grouped[hook].append("        " + _filter_line(rule, list_index, zone_ifaces))
    return tuple("\n".join(grouped[hook]) for hook in DEFAULT_RULE_HOOKS)  # type: ignore[return-value]


def render_filter_rules(
    rules: list[dict],
    chains: list[str],
    list_index: dict[str, dict] | None = None,
    zone_ifaces: dict[str, list[str]] | None = None,
) -> dict:
    list_index = list_index or {}
    input_lines: list[str] = []
    output_lines: list[str] = []
    forward_lines: list[str] = []
    custom: dict[str, list[str]] = {name: [] for name in chains}
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        line = _filter_line(rule, list_index, zone_ifaces)
        if rule["chain"] == "input":
            input_lines.append(line)
        elif rule["chain"] == "output":
            output_lines.append(line)
        elif rule["chain"] == "forward":
            forward_lines.append(line)
        else:
            custom[rule["chain"]].append(line)

    # Detect jump cycles between custom chains.
    graph = {name: set() for name in chains}
    for rule in rules:
        if rule.get("enabled", True) and rule["action"] == "jump" and rule["chain"] in graph:
            graph[rule["chain"]].add(rule["target"])

    def visit(node: str, stack: set[str]) -> None:
        if node in stack:
            raise RuleError("Jump-Zyklus zwischen Custom-Chains erkannt")
        stack.add(node)
        for nxt in graph.get(node, set()):
            visit(nxt, stack)
        stack.remove(node)

    for name in chains:
        visit(name, set())

    def block(lines: list[str]) -> str:
        return "\n".join(f"        {line}" for line in lines)

    custom_blocks = []
    for name in chains:
        lines = custom.get(name) or []
        body = block(lines) if lines else "        # (no rules)"
        custom_blocks.append(f"    chain {name} {{\n{body}\n    }}")

    return {
        "input": block(input_lines),
        "output": block(output_lines),
        "forward": block(forward_lines),
        "custom": "\n".join(custom_blocks),
    }


def render_nat_rules(
    nat_rules: dict, wan: str, list_index: dict[str, dict] | None = None
) -> dict:
    list_index = list_index or {}
    src_lines = []
    for rule in nat_rules["srcnat"]:
        if not rule.get("enabled", True):
            continue
        oif = rule["oif"] or wan
        parts = [f'oifname "{oif}"']
        if rule["source"]:
            parts.append(f'ip saddr {rule["source"]}')
        elif rule.get("source_list"):
            parts.append(f'ip saddr @al_{rule["source_list"]}')
        if rule["dest"]:
            parts.append(f'ip daddr {rule["dest"]}')
        elif rule.get("dest_list"):
            parts.append(f'ip daddr @al_{rule["dest_list"]}')
        if rule["action"] == "snat":
            parts.append(f'snat to {rule["to"]}')
        else:
            parts.append("masquerade")
        line = " ".join(parts)
        if rule["desc"]:
            line += f' comment "{rule["desc"]}"'
        src_lines.append(line)

    dst_lines = []
    fwd_lines = []
    for rule in nat_rules["dstnat"]:
        if not rule.get("enabled", True):
            continue
        iif = rule["iif"] or wan
        source_match = ""
        if rule.get("source"):
            source_match = f"ip saddr {rule['source']} "
        elif rule.get("source_list"):
            source_match = f"ip saddr @al_{rule['source_list']} "
        ext_match = ""
        if rule.get("ext_ip"):
            ext_match = f"ip daddr {rule['ext_ip']} "
        line = (
            f'iifname "{iif}" {ext_match}{source_match}{rule["proto"]} dport {rule["ext_port"]} '
            f'dnat to {rule["int_ip"]}:{rule["int_port"]}'
        )
        if rule["desc"]:
            line += f' comment "{rule["desc"]}"'
        dst_lines.append(line)
        accept = (
            f'iifname "{iif}" {source_match}ip daddr {rule["int_ip"]} {rule["proto"]} '
            f'dport {rule["int_port"]} accept'
        )
        if rule["desc"]:
            accept += f' comment "pf: {rule["desc"]}"'
        fwd_lines.append(accept)

    def block(lines: list[str]) -> str:
        return "\n".join(f"        {line}" for line in lines)

    return {
        "srcnat": block(src_lines),
        "dstnat": block(dst_lines),
        "forward": block(fwd_lines),
    }


def normalize_input_rule(rule: dict) -> dict:
    proto = str(rule.get("proto", "tcp")).lower()
    if proto not in PROTOS:
        raise RuleError("Protokoll muss tcp oder udp sein")
    return {
        "id": str(rule.get("id", ""))[:64],
        "proto": proto,
        "port": valid_port(rule.get("port", "")),
        "source": valid_network(rule.get("source", "192.168.56.0/24")),
        "desc": clean_desc(rule.get("desc"), "GUI-Regel"),
    }


def normalize_forward(rule: dict) -> dict:
    proto = str(rule.get("proto", "tcp")).lower()
    if proto not in PROTOS:
        raise RuleError("Protokoll muss tcp oder udp sein")
    return {
        "id": str(rule.get("id", ""))[:64],
        "proto": proto,
        "ext_port": valid_port(rule.get("ext_port", "")),
        "int_ip": valid_address(rule.get("int_ip", "")),
        "int_port": valid_port(rule.get("int_port", "")),
        "desc": clean_desc(rule.get("desc"), "Portfreigabe"),
    }


def _managed_fragments(wan: str, inputs: list[dict], forwards: list[dict]) -> tuple[str, str, str]:
    managed_input = "\n".join(
        f'        ip saddr {r["source"]} {r["proto"]} dport {r["port"]} '
        f'accept comment "gui: {r["desc"]}"'
        for r in inputs
    )
    managed_fwd_in = "\n".join(
        f'        iifname "{wan}" ip daddr {r["int_ip"]} {r["proto"]} '
        f'dport {r["int_port"]} accept comment "pf: {r["desc"]}"'
        for r in forwards
    )
    managed_dnat = "\n".join(
        f'        iifname "{wan}" {r["proto"]} dport {r["ext_port"]} '
        f'dnat to {r["int_ip"]}:{r["int_port"]} comment "pf: {r["desc"]}"'
        for r in forwards
    )
    return managed_input, managed_fwd_in, managed_dnat


def _render(
    *,
    wan: str,
    management_lines: list[str],
    dhcp_client_lines: list[str],
    service_lines: list[str],
    outbound_lines: list[str],
    vpn_lines: list[str],
    ipsec_lines: list[str],
    wg_lines: list[str],
    ocserv_lines: list[str],
    openvpn_lines: list[str] | None = None,
    group_filter_lines: list[str],
    ntp_lines: list[str],
    snmp_lines: list[str] | None = None,
    vrrp_lines: list[str] | None = None,
    cluster_lines: list[str] | None = None,
    nat_line: str,
    managed_input: str,
    managed_fwd_in: str,
    managed_dnat: str,
    gui_port: int,
    user_input: str = "",
    user_output: str = "",
    user_forward: str = "",
    custom_chains: str = "",
    user_srcnat: str = "",
    user_dstnat: str = "",
    forward_accepts: str = "",
    address_set_lines: list[str] | None = None,
    nat_set_lines: list[str] | None = None,
    blocklist_set_lines: list[str] | None = None,
    blocklist_input_lines: list[str] | None = None,
    blocklist_forward_lines: list[str] | None = None,
    blocklist_output_lines: list[str] | None = None,
    suricata_ips: bool = True,
    nat6_lines: str = "",
    default_rule_blocks: tuple[str, str, str, str, str] | None = None,
    geoip_set_lines: list[str] | None = None,
    geoip_input_lines: list[str] | None = None,
    geoip_forward_lines: list[str] | None = None,
    geoip_output_lines: list[str] | None = None,
) -> str:
    default_input_pre, default_input_post, default_forward_pre, default_forward_auth, default_forward_wan_drop = (
        default_rule_blocks or ("", "", "", "", "")
    )
    def block(lines: list[str]) -> str:
        return "\n".join(lines)

    nat6_enabled = bool(nat6_lines.strip())
    nat6_flush = "add table ip6 nat\ndelete table ip6 nat\n" if nat6_enabled else ""
    nat6_block = (
        f"""
table ip6 nat {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
{nat6_lines}
    }}
}}
"""
        if nat6_enabled
        else ""
    )

    if suricata_ips:
        ips_block = (
            "\n    # Inline IPS runs BEFORE the policy chains (priority -10). An NFQUEUE\n"
            "    # verdict does not skip other base chains, so the filter rules below\n"
            "    # still enforce the policy even when Suricata accepts a packet.\n"
            "    # Forwarded traffic and local input/output traffic (except loopback)\n"
            "    # are queued to Suricata; the bypass flag keeps traffic flowing when\n"
            "    # no NFQUEUE listener is present.\n"
            "    chain ips {\n"
            "        type filter hook forward priority -10; policy accept;\n"
            "        queue flags bypass to 0\n"
            "    }\n"
            "    chain ips_input {\n"
            "        type filter hook input priority -10; policy accept;\n"
            "        # rsyslog connections bypass IPS in both directions; otherwise\n"
            "        # Suricata sees only the reply SYN-ACK and drops it as midstream.\n"
            f"        ct mark {RSYSLOG_CONNMARK} return\n"
            "        iifname != \"lo\" queue flags bypass to 0\n"
            "    }\n"
            "    chain ips_output {\n"
            "        type filter hook output priority -10; policy accept;\n"
            f"        meta skuid \"{RSYSLOG_UID}\" ct mark set {RSYSLOG_CONNMARK}\n"
            f"        meta skuid \"{RSYSLOG_UID}\" return\n"
            "        oifname != \"lo\" queue flags bypass to 0\n"
            "    }\n"
        )
    else:
        ips_block = (
            "\n    # Suricata IDS mode (AF_PACKET, alert-only): no inline NFQUEUE chains\n"
        )

    return f"""#!/usr/sbin/nft -f
# ============================================================================
# fw01 nftables ruleset - GENERATED by scutarius (rules.py).
# Manual edits are overwritten the next time the WebGUI applies a change.
# Apply:  nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf
# ============================================================================
# Only our own tables are flushed - fail2ban keeps its own nftables table.
add table inet fw
delete table inet fw
add table ip nat
delete table ip nat
{nat6_flush}
table inet fw {{
    set bad_ipv6 {{
        type ipv6_addr
        flags interval
        auto-merge
        elements = {{ ::/128, ::1/128, fec0::/10, ::ffff:0:0/96, ::/96, 100::/64, 2001:db8::/32, 2001:10::/28, 3ffe::/16 }}
    }}
{block(address_set_lines or ["    # no address lists"])}
{block(blocklist_set_lines or [])}
{block(geoip_set_lines or [])}

    chain input {{
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
{default_input_pre}
{block(blocklist_input_lines or [])}
{block(geoip_input_lines or [])}

        # --- user filter rules (chain input). They run before the built-in
        # services so they can accept or block everything. ---
{user_input}

        # NTP server (allowed client networks)
{block(ntp_lines)}

        # SNMP agent (allowed client networks)
{block(snmp_lines or ["        # SNMP disabled"])}

        # VRRP (keepalived)
{block(vrrp_lines or ["        # no VRRP instances"])}

        # Cluster sync (SSH + conntrackd)
{block(cluster_lines or ["        # cluster disabled"])}

{block(dhcp_client_lines)}

{default_input_post}

        # management (ports 22 + {gui_port})
{block(management_lines)}

        # DHCP/DNS services on their interfaces
{block(service_lines)}

        # WireGuard + IPsec on the WAN interface
{block(vpn_lines)}

        # OpenConnect group filters also apply to traffic to the firewall itself
{block(group_filter_lines)}

        # --- managed by WebGUI (input allow rules) ---
{managed_input}

        limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:input-policy "
        counter comment "unmatched input"
    }}
{ips_block}
    chain forward {{
        type filter hook forward priority filter; policy drop;
{default_forward_pre}
{block(blocklist_forward_lines or [])}
{block(geoip_forward_lines or [])}

        # --- user filter rules (chain forward) ---
{user_forward}
{default_forward_auth}

        # OpenConnect group filters (only traffic originating from vpns*)
{block(group_filter_lines)}

        # outbound zones / VPN
{block(outbound_lines)}

        # WireGuard roadwarrior
{block(wg_lines)}

        # OpenConnect VPN clients (tun devices vpns*)
{block(ocserv_lines)}

        # OpenVPN (User-VPN ovpns0, Site-to-Site ovpns1/ovpnc*)
{block(openvpn_lines or [])}

        # IPsec VTI site-to-site (route-based, LAN bridge)
{block(ipsec_lines)}

        # --- dstnat accept rules from NAT ---
{forward_accepts}

        # --- legacy port forwards ---
{managed_fwd_in}

        # default rule: drop WAN traffic not explicitly accepted/DSTNATed
{default_forward_wan_drop}

        limit rate 60/minute burst 120 packets log prefix "scutarius:BLOCK:forward-policy "
        counter comment "unmatched forward"
    }}

    chain output {{
        type filter hook output priority filter; policy accept;
        # Exclude local rsyslog forwarding from output filtering/logging (log loop protection)
        meta skuid "{RSYSLOG_UID}" return
{block(blocklist_output_lines or [])}
{block(geoip_output_lines or [])}
{user_output}
    }}

{custom_chains}
}}

table ip nat {{
{block(nat_set_lines or ["    # no address lists"])}

    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        # --- user dstnat rules ---
{user_dstnat}
        # --- legacy DNAT port forwards ---
{managed_dnat}
    }}

    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        # --- user srcnat rules (before the system masquerade) ---
{user_srcnat}
{nat_line}
    }}
}}
{nat6_block}"""


def _ipsec_policy_net_list(value: object) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        return []
    result: list[str] = []
    for item in value:
        try:
            network = ipaddress.ip_network(str(item), strict=False)
        except ValueError:
            continue
        if network.version != 4 or network.prefixlen == 0:
            continue
        text = str(network)
        if text not in result:
            result.append(text)
    return result


def _ipsec_ts_items(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        raw = re.split(r"[\s,;]+", value.strip())
    elif isinstance(value, (list, tuple)):
        raw = [str(item) for item in value]
    else:
        return []
    return [str(item).strip() for item in raw if str(item or "").strip()]


def _ipsec_ts_networks(
    value: object, allow_zero: bool = False
) -> tuple[list[str], list[str], bool, bool]:
    v4: list[str] = []
    v6: list[str] = []
    wildcard4 = False
    wildcard6 = False
    for text in _ipsec_ts_items(value):
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if network.prefixlen == 0:
            if allow_zero:
                if network.version == 4:
                    wildcard4 = True
                else:
                    wildcard6 = True
            continue
        canonical = str(network)
        target = v4 if network.version == 4 else v6
        if canonical not in target:
            target.append(canonical)
    return v4, v6, wildcard4, wildcard6


def _ipsec_policy_connection_list(
    value: object, fallback_nets: list[str]
) -> list[dict]:
    """Normalize policy-based connection traffic selectors into rule pairs."""
    connections: list[dict] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            if not isinstance(item, dict):
                continue
            remote_v4, remote_v6, _rw4, _rw6 = _ipsec_ts_networks(
                item.get("remote_ts"), allow_zero=False
            )
            if not remote_v4 and not remote_v6:
                continue
            local_items = _ipsec_ts_items(item.get("local_ts"))
            if not local_items:
                local_v4, local_v6 = [], []
                wildcard4 = True
                wildcard6 = True
            else:
                local_v4, local_v6, wildcard4, wildcard6 = _ipsec_ts_networks(
                    item.get("local_ts"), allow_zero=True
                )
            connections.append(
                {
                    "remote4": remote_v4,
                    "remote6": remote_v6,
                    "local4": local_v4,
                    "local6": local_v6,
                    "wildcard4": wildcard4,
                    "wildcard6": wildcard6,
                }
            )
    elif fallback_nets:
        connections.append(
            {
                "remote4": list(fallback_nets),
                "remote6": [],
                "local4": [],
                "local6": [],
                "wildcard4": True,
                "wildcard6": True,
            }
        )
    return connections


def _nft_addr_value(networks: list[str]) -> str:
    if len(networks) == 1:
        return networks[0]
    return "{ " + ", ".join(networks) + " }"


def _ipsec_policy_accept_lines(
    wan_ifaces: list[str], connections: list[dict] | None
) -> list[str]:
    """Allow only IPsec-decrypted WAN traffic for each connection's selectors."""
    lines: list[str] = []
    for conn in connections or []:
        for wan in wan_ifaces:
            if conn.get("remote4"):
                if not conn.get("wildcard4") and not conn.get("local4"):
                    pass
                else:
                    rule = (
                        f'        iifname "{wan}" ipsec in ip saddr '
                        f'{_nft_addr_value(conn["remote4"])}'
                    )
                    if not conn.get("wildcard4"):
                        rule += f' ip daddr {_nft_addr_value(conn["local4"])}'
                    lines.append(rule + " accept")
            if conn.get("remote6"):
                if not conn.get("wildcard6") and not conn.get("local6"):
                    pass
                else:
                    rule = (
                        f'        iifname "{wan}" ipsec in ip6 saddr '
                        f'{_nft_addr_value(conn["remote6"])}'
                    )
                    if not conn.get("wildcard6"):
                        rule += f' ip6 daddr {_nft_addr_value(conn["local6"])}'
                    lines.append(rule + " accept")
    return lines


def ipsec_policy_nets_from_state(state: object) -> list[str]:
    """Return IPv4 remote_ts networks of enabled policy-based IPsec connections."""
    nets: list[str] = []
    if not isinstance(state, dict):
        return nets
    for conn in state.get("connections") or []:
        if not isinstance(conn, dict):
            continue
        if not conn.get("enabled") or str(conn.get("mode") or "vti") != "policy":
            continue
        remote4, _remote6, _rw4, _rw6 = _ipsec_ts_networks(
            conn.get("remote_ts"), allow_zero=False
        )
        for net in remote4:
            if net not in nets:
                nets.append(net)
    return nets


def _nat_exempt_expr(policy_nets: list[str]) -> str:
    targets: list[str] = []
    for net in policy_nets:
        if net not in targets:
            targets.append(net)
    if not targets:
        return ""
    if len(targets) == 1:
        return f" ip daddr != {targets[0]}"
    return " ip daddr != { " + ", ".join(targets) + " }"


def _render_legacy(
    cfg: dict,
    inputs: list[dict],
    forwards: list[dict],
    user: dict | None = None,
    nat: dict | None = None,
    ocserv: dict | None = None,
    vpn_groups: list[dict] | None = None,
    ntp: dict | None = None,
    address_set_lines: list[str] | None = None,
    nat_set_lines: list[str] | None = None,
    blocklist_fragments: tuple[list[str], list[str], list[str], list[str]] | None = None,
    geoip_fragments: tuple[list[str], list[str], list[str], list[str]] | None = None,
    default_rule_blocks: tuple[str, str, str, str, str] | None = None,
    suricata_ips: bool = True,
    monitoring: dict | None = None,
    ipsec_policy_nets: list[str] | None = None,
    openvpn: object = None,
    ipsec_policy_conns: list[dict] | None = None,
    cluster: dict | None = None,
) -> str:
    user = user or {}
    nat = nat or {}
    bl_set, bl_in, bl_fwd, bl_out = blocklist_fragments or ([], [], [], [])
    geo_set, geo_in, geo_fwd, geo_out = geoip_fragments or ([], [], [], [])
    wan = cfg.get("wan_if", "wan0")
    lan = cfg.get("lan_if", "lan0")
    lan_net = cfg.get("lan_net", "192.168.56.0/24")
    wg_ifaces = wg_interfaces(cfg)
    wg_names = [item["name"] for item in wg_ifaces]
    wg_ports = [item["port"] for item in wg_ifaces]
    ipsec_active = bool(cfg.get("ipsec_configured", True))
    gui_port = int(cfg.get("gui_port", GUI_PORT))
    oc = _ocserv_params(ocserv)
    ov = _openvpn_params(openvpn)

    managed_input, managed_fwd_in, managed_dnat = _managed_fragments(wan, inputs, forwards)

    management = [
        f'        iifname "{lan}" tcp dport 22 accept',
        f'        iifname "{lan}" tcp dport {gui_port} accept',
    ]
    management += _gui_access_lines(cfg, [wan], gui_port)
    management += [f'        iifname "{name}" tcp dport 22 accept' for name in wg_names]
    if oc["enabled"]:
        management.append(f'        iifname "{OCSERV_IF}" tcp dport 22 accept')
    if ov["uv_enabled"]:
        management.append('        iifname "ovpns0" tcp dport 22 accept')
    dhcp_client = [
        f'        # DHCP client on {wan}',
        f'        iifname "{wan}" udp dport 68 accept',
        f'        iifname "{wan}" udp dport 546 accept',
    ]
    vpn_lines = [
        f'        iifname "{wan}" udp dport {port} accept' for port in wg_ports
    ]
    if ipsec_active:
        vpn_lines += [
            f'        iifname "{wan}" udp dport {{ 500, 4500 }} accept',
            f'        iifname "{wan}" meta l4proto esp accept',
            f'        iifname "{wan}" meta l4proto ah accept',
        ]
    vpn_lines += _ocserv_accept_lines(wan, oc)
    vpn_lines += _openvpn_accept_lines(wan, ov)
    outbound = [
        f'        iifname "{lan}" oifname "{wan}" accept',
    ]
    wg: list[str] = []
    for wg_name in wg_names:
        wg += [
            f'        iifname "{wg_name}" oifname "{wan}" accept',
            f'        iifname "{wg_name}" oifname "{lan}" accept',
            f'        iifname "{lan}" oifname "{wg_name}" accept',
        ]
    if oc["enabled"]:
        ocserv_fwd = [
            f'        iifname "{OCSERV_IF}" oifname "{wan}" accept',
            f'        iifname "{OCSERV_IF}" oifname "{lan}" accept',
            f'        iifname "{lan}" oifname "{OCSERV_IF}" accept',
        ]
    else:
        ocserv_fwd = ["        # OpenConnect VPN disabled"]
    group_filter = (
        _ocserv_group_lines(vpn_groups, ipv6_enabled=bool(oc["ipv6_network"]))
        if oc["enabled"]
        else ["        # OpenConnect VPN disabled"]
    )
    ipsec_lines = []
    if ipsec_active:
        ipsec_lines += [
            f'        iifname "vti-*" oifname "{lan}" accept',
            f'        iifname "{lan}" oifname "vti-*" accept',
        ]
        ipsec_lines.extend(_ipsec_policy_accept_lines([wan], ipsec_policy_conns))
    if not ipsec_lines:
        ipsec_lines.append("        # IPsec deaktiviert oder keine LAN-Schnittstelle fuer VTI")
    openvpn_fwd = _openvpn_forward_lines(ov, [wan], [lan])
    nat_sources = _wg_nat_sources(cfg)
    if oc["enabled"]:
        nat_sources += f", {oc['network']}"
    if ov["uv_enabled"] and ov["uv_full_tunnel"] and ov["uv_network"]:
        nat_sources += f", {ov['uv_network']}"
    exempt_expr = _nat_exempt_expr(list(ipsec_policy_nets or []))
    nat_line = (
        f'        # Internet access for LAN/WireGuard/OpenConnect clients;\n'
        f'        # policy-based S2S remote networks stay un-NATed.\n'
        f'        oifname "{wan}" ip saddr {{ {nat_sources} }}{exempt_expr} masquerade'
    )
    nat6_parts: list[str] = []
    if oc["enabled"] and oc["ipv6_network"]:
        nat6_parts.append(
            f'        oifname "{wan}" ip6 saddr {oc["ipv6_network"]} '
            'masquerade comment "openconnect ipv6 nat"'
        )
    if ov["uv_enabled"] and ov["uv_full_tunnel"] and ov["uv_ipv6_network"]:
        nat6_parts.append(
            f'        oifname "{wan}" ip6 saddr {ov["uv_ipv6_network"]} '
            'masquerade comment "openvpn ipv6 nat"'
        )
    nat6_line = "\n".join(nat6_parts)

    return _render(
        wan=wan,
        management_lines=management,
        dhcp_client_lines=dhcp_client,
        service_lines=["        # no DHCP/DNS server (legacy mode)"],
        outbound_lines=outbound,
        vpn_lines=vpn_lines,
        ipsec_lines=ipsec_lines,
        wg_lines=wg,
        ocserv_lines=ocserv_fwd,
        openvpn_lines=openvpn_fwd,
        group_filter_lines=group_filter,
        ntp_lines=_ntp_lines(ntp),
        snmp_lines=_snmp_lines(monitoring),
        vrrp_lines=["        # no VRRP instances"],
        cluster_lines=_cluster_lines(cluster),
        nat_line=nat_line,
        managed_input=managed_input,
        managed_fwd_in=managed_fwd_in,
        managed_dnat=managed_dnat,
        gui_port=gui_port,
        user_input=user.get("input", ""),
        user_output=user.get("output", ""),
        user_forward=user.get("forward", ""),
        custom_chains=user.get("custom", ""),
        user_srcnat=nat.get("srcnat", ""),
        user_dstnat=nat.get("dstnat", ""),
        forward_accepts=nat.get("forward", ""),
        address_set_lines=address_set_lines,
        nat_set_lines=nat_set_lines,
        blocklist_set_lines=bl_set,
        blocklist_input_lines=bl_in,
        blocklist_forward_lines=bl_fwd,
        blocklist_output_lines=bl_out,
        geoip_set_lines=geo_set,
        geoip_input_lines=geo_in,
        geoip_forward_lines=geo_fwd,
        geoip_output_lines=geo_out,
        suricata_ips=suricata_ips,
        nat6_lines=nat6_line,
        default_rule_blocks=default_rule_blocks,
    )


def _render_zones(
    cfg: dict,
    state: dict,
    inputs: list[dict],
    forwards: list[dict],
    user: dict | None = None,
    nat: dict | None = None,
    ocserv: dict | None = None,
    vpn_groups: list[dict] | None = None,
    ntp: dict | None = None,
    address_set_lines: list[str] | None = None,
    nat_set_lines: list[str] | None = None,
    blocklist_fragments: tuple[list[str], list[str], list[str], list[str]] | None = None,
    geoip_fragments: tuple[list[str], list[str], list[str], list[str]] | None = None,
    default_rule_blocks: tuple[str, str, str, str, str] | None = None,
    suricata_ips: bool = True,
    monitoring: dict | None = None,
    ipsec_policy_nets: list[str] | None = None,
    openvpn: object = None,
    ipsec_policy_conns: list[dict] | None = None,
    cluster: dict | None = None,
) -> str:
    user = user or {}
    nat = nat or {}
    bl_set, bl_in, bl_fwd, bl_out = blocklist_fragments or ([], [], [], [])
    geo_set, geo_in, geo_fwd, geo_out = geoip_fragments or ([], [], [], [])
    zones = state.get("zones") or {}
    interfaces = state.get("interfaces") or []
    wan_if = next((i for i in interfaces if i.get("zone") == "wan"), None)
    if wan_if is None:
        raise RuleError("Kein WAN-Interface konfiguriert")
    wan = wan_if["name"]

    bridge_of: dict[str, str] = {}
    bond_of: dict[str, str] = {}
    for item in interfaces:
        if item.get("kind") == "bridge":
            for member in item.get("members") or []:
                bridge_of[member] = item.get("name", "")
        elif item.get("kind") == "bond":
            for slave in item.get("slaves") or []:
                bond_of[slave] = item.get("name", "")
    enslaved = set(bridge_of) | set(bond_of)
    l3_ifaces = [item for item in interfaces if item.get("name") not in enslaved]

    wg_ifaces = wg_interfaces(cfg)
    wg_names = [item["name"] for item in wg_ifaces]
    wg_ports = [item["port"] for item in wg_ifaces]
    gui_port = int(cfg.get("gui_port", GUI_PORT))
    oc = _ocserv_params(ocserv)
    ov = _openvpn_params(openvpn)

    management_ifs = [
        i["name"] for i in l3_ifaces
        if (zones.get(i.get("zone"), {}) or {}).get("management")
    ]
    lan_ifs = [i["name"] for i in l3_ifaces if i.get("zone") == "lan"]
    outbound_ifs = [
        i["name"] for i in l3_ifaces
        if (zones.get(i.get("zone"), {}) or {}).get("outbound") and i["name"] != wan
    ]
    dhcp_clients = [
        (i["name"], bool(i.get("dhcp4")), bool(i.get("dhcp6")))
        for i in l3_ifaces if i.get("dhcp4") or i.get("dhcp6")
    ]
    dhcp_servers = [
        i["name"] for i in l3_ifaces
        if (i.get("dhcp_server") or {}).get("enabled")
    ]
    dns_ifs = [
        i["name"] for i in l3_ifaces
        if (i.get("dns") or {}).get("enabled")
    ]

    managed_input, managed_fwd_in, managed_dnat = _managed_fragments(wan, inputs, forwards)

    wan_ifaces = [i["name"] for i in l3_ifaces if i.get("zone") == "wan"] or [wan]
    management = []
    for name in management_ifs:
        management.append(f'        iifname "{name}" tcp dport 22 accept')
        management.append(f'        iifname "{name}" tcp dport {gui_port} accept')
    management += _gui_access_lines(cfg, wan_ifaces, gui_port)
    management += [f'        iifname "{name}" tcp dport 22 accept' for name in wg_names]
    if oc["enabled"]:
        management.append(f'        iifname "{OCSERV_IF}" tcp dport 22 accept')
    if ov["uv_enabled"]:
        management.append('        iifname "ovpns0" tcp dport 22 accept')

    dhcp_client = []
    for name, has4, has6 in dhcp_clients:
        dhcp_client.append(f'        # DHCP client on {name}')
        if has4:
            dhcp_client.append(f'        iifname "{name}" udp dport 68 accept')
        if has6:
            dhcp_client.append(f'        iifname "{name}" udp dport 546 accept')

    services = []
    for name in dhcp_servers:
        services.append(f'        iifname "{name}" udp dport 67 accept')
    ipv6_servers = [
        i["name"] for i in l3_ifaces
        if (i.get("ipv6_server") or {}).get("enabled")
    ]
    for name in ipv6_servers:
        services.append(f'        iifname "{name}" udp dport 547 accept')
    for name in dns_ifs:
        services.append(f'        iifname "{name}" udp dport 53 accept')
        services.append(f'        iifname "{name}" tcp dport 53 accept')
    if not services:
        services.append("        # no DHCP/DNS server enabled")

    ipsec_active = bool(cfg.get("ipsec_configured", True))
    vpn = []
    for _wan in wan_ifaces:
        for port in wg_ports:
            vpn.append(f'        iifname "{_wan}" udp dport {port} accept')
        if ipsec_active:
            vpn += [
                f'        iifname "{_wan}" udp dport {{ 500, 4500 }} accept',
                f'        iifname "{_wan}" meta l4proto esp accept',
                f'        iifname "{_wan}" meta l4proto ah accept',
            ]
        vpn += _ocserv_accept_lines(_wan, oc)
        vpn += _openvpn_accept_lines(_wan, ov)

    outbound = [
        f'        iifname "{name}" oifname "{_wan}" accept'
        for name in outbound_ifs
        for _wan in wan_ifaces
    ]
    if not outbound:
        outbound.append("        # no outbound zone")

    wg = [
        f'        iifname "{wg_name}" oifname "{_wan}" accept'
        for wg_name in wg_names
        for _wan in wan_ifaces
    ]
    for name in lan_ifs:
        for wg_name in wg_names:
            wg.append(f'        iifname "{wg_name}" oifname "{name}" accept')
            wg.append(f'        iifname "{name}" oifname "{wg_name}" accept')
    if oc["enabled"]:
        ocserv_fwd = [
            f'        iifname "{OCSERV_IF}" oifname "{_wan}" accept' for _wan in wan_ifaces
        ]
        for name in lan_ifs:
            ocserv_fwd.append(f'        iifname "{OCSERV_IF}" oifname "{name}" accept')
            ocserv_fwd.append(f'        iifname "{name}" oifname "{OCSERV_IF}" accept')
    else:
        ocserv_fwd = ["        # OpenConnect VPN disabled"]
    group_filter = (
        _ocserv_group_lines(vpn_groups, ipv6_enabled=bool(oc["ipv6_network"]))
        if oc["enabled"]
        else ["        # OpenConnect VPN disabled"]
    )
    ipsec_lines = []
    if ipsec_active:
        for name in lan_ifs:
            ipsec_lines.append(f'        iifname "vti-*" oifname "{name}" accept')
            ipsec_lines.append(f'        iifname "{name}" oifname "vti-*" accept')
        ipsec_lines.extend(
            _ipsec_policy_accept_lines(wan_ifaces, ipsec_policy_conns)
        )
    if not ipsec_lines:
        ipsec_lines.append("        # IPsec deaktiviert oder keine LAN-Schnittstelle fuer VTI")
    openvpn_fwd = _openvpn_forward_lines(ov, wan_ifaces, lan_ifs)

    exempt_expr = _nat_exempt_expr(list(ipsec_policy_nets or []))
    nat_lines = [
        "        # Outbound NAT (WAN VRRP VIP when configured, else masquerade);",
        "        # policy-based S2S remote nets stay un-NATed.",
    ]
    for _wan in wan_ifaces:
        vip = _wan_vrrp_vip(_wan, state)
        if vip:
            nat_lines.append(
                f'        oifname "{_wan}"{exempt_expr} snat to {vip} comment "cluster wan vip snat"'
            )
        else:
            nat_lines.append(f'        oifname "{_wan}"{exempt_expr} masquerade')
    nat_line = "\n".join(nat_lines)
    nat6_parts: list[str] = []
    if oc["enabled"] and oc["ipv6_network"]:
        nat6_parts += [
            f'        oifname "{_wan}" ip6 saddr {oc["ipv6_network"]} '
            f'masquerade comment "openconnect ipv6 nat"'
            for _wan in wan_ifaces
        ]
    if ov["uv_enabled"] and ov["uv_full_tunnel"] and ov["uv_ipv6_network"]:
        nat6_parts += [
            f'        oifname "{_wan}" ip6 saddr {ov["uv_ipv6_network"]} '
            f'masquerade comment "openvpn ipv6 nat"'
            for _wan in wan_ifaces
        ]
    nat6_line = "\n".join(nat6_parts)

    return _render(
        wan=wan,
        management_lines=management,
        dhcp_client_lines=dhcp_client,
        service_lines=services,
        outbound_lines=outbound,
        vpn_lines=vpn,
        ipsec_lines=ipsec_lines,
        wg_lines=wg,
        ocserv_lines=ocserv_fwd,
        openvpn_lines=openvpn_fwd,
        group_filter_lines=group_filter,
        ntp_lines=_ntp_lines(ntp),
        snmp_lines=_snmp_lines(monitoring),
        vrrp_lines=_vrrp_lines(state.get("vrrp")),
        cluster_lines=_cluster_lines(cluster),
        nat_line=nat_line,
        managed_input=managed_input,
        managed_fwd_in=managed_fwd_in,
        managed_dnat=managed_dnat,
        gui_port=gui_port,
        user_input=user.get("input", ""),
        user_output=user.get("output", ""),
        user_forward=user.get("forward", ""),
        custom_chains=user.get("custom", ""),
        user_srcnat=nat.get("srcnat", ""),
        user_dstnat=nat.get("dstnat", ""),
        forward_accepts=nat.get("forward", ""),
        address_set_lines=address_set_lines,
        nat_set_lines=nat_set_lines,
        blocklist_set_lines=bl_set,
        blocklist_input_lines=bl_in,
        blocklist_forward_lines=bl_fwd,
        blocklist_output_lines=bl_out,
        geoip_set_lines=geo_set,
        geoip_input_lines=geo_in,
        geoip_forward_lines=geo_fwd,
        geoip_output_lines=geo_out,
        suricata_ips=suricata_ips,
        nat6_lines=nat6_line,
        default_rule_blocks=default_rule_blocks,
    )


def normalize_chains(raw: object) -> list[str]:
    chains: list[str] = []
    if not isinstance(raw, list):
        return chains
    for value in raw:
        name = normalize_chain_name(value)
        if name in chains:
            raise RuleError(f"Doppelte Chain {name}")
        chains.append(name)
    return chains


def render_firewall(
    cfg: dict,
    input_rules: list[dict],
    port_forwards: list[dict],
    state: dict | None = None,
    filter_rules: list[dict] | None = None,
    chains: list[str] | None = None,
    nat_rules: dict | None = None,
    ocserv: dict | None = None,
    vpn_groups: list[dict] | None = None,
    ntp: dict | None = None,
    address_lists: object = None,
    blocklists: object = None,
    geoip: object = None,
    suricata_ips: bool = True,
    monitoring: dict | None = None,
    ipsec_policy_nets: object = None,
    openvpn: object = None,
    ipsec_policy_conns: object = None,
    cluster: dict | None = None,
) -> str:
    inputs = [normalize_input_rule(r) for r in input_rules]
    forwards = [normalize_forward(r) for r in port_forwards]
    chains = normalize_chains(chains or [])
    norm_lists = normalize_address_lists(address_lists or [])
    list_index = {entry["name"]: entry for entry in norm_lists}
    address_set_lines = _address_set_lines(norm_lists)
    nat_set_lines = _address_set_lines(norm_lists, only_family="ipv4")
    blocklist_fragments = _blocklist_fragments(blocklists)
    geoip_fragments = _geoip_fragments(geoip)
    zone_ifaces = dict(zone_interface_map(state))
    if not zone_ifaces.get("wan"):
        wan_name = str(cfg.get("wan_if") or "wan0").strip().lower() or "wan0"
        zone_ifaces["wan"] = [wan_name]
    if not zone_ifaces.get("lan"):
        lan_name = str(cfg.get("lan_if") or "lan0").strip().lower() or "lan0"
        zone_ifaces["lan"] = [lan_name]
    rules = [
        normalize_filter_rule(r, chains, list_index, zone_ifaces=zone_ifaces)
        for r in (filter_rules or [])
    ]
    default_rule_blocks = _default_rule_blocks(rules, list_index, zone_ifaces)
    user_rules = [rule for rule in rules if not rule.get("default")]
    user = render_filter_rules(user_rules, chains, list_index, zone_ifaces)

    wan = cfg.get("wan_if", "wan0")
    if state and state.get("adopted"):
        wan_if = next((i for i in state.get("interfaces", []) if i.get("zone") == "wan"), None)
        if wan_if:
            wan = wan_if["name"]
    nat_state = normalize_nat_state(nat_rules or {}, wan, list_index)
    nat = render_nat_rules(nat_state, wan, list_index)
    policy_nets = _ipsec_policy_net_list(ipsec_policy_nets)
    policy_conns = _ipsec_policy_connection_list(
        ipsec_policy_conns if ipsec_policy_conns is not None else None,
        policy_nets,
    )
    for conn in policy_conns:
        for net in conn.get("remote4") or []:
            if net not in policy_nets:
                policy_nets.append(net)

    if state and state.get("adopted") and state.get("interfaces"):
        return _render_zones(
            cfg, state, inputs, forwards, user, nat, ocserv, vpn_groups, ntp,
            address_set_lines=address_set_lines,
            nat_set_lines=nat_set_lines,
            blocklist_fragments=blocklist_fragments,
            geoip_fragments=geoip_fragments,
            default_rule_blocks=default_rule_blocks,
            suricata_ips=suricata_ips,
            monitoring=monitoring,
            ipsec_policy_nets=policy_nets,
            openvpn=openvpn,
            ipsec_policy_conns=policy_conns,
            cluster=cluster,
        )
    return _render_legacy(
        cfg, inputs, forwards, user, nat, ocserv, vpn_groups, ntp,
        address_set_lines=address_set_lines,
        nat_set_lines=nat_set_lines,
        blocklist_fragments=blocklist_fragments,
        geoip_fragments=geoip_fragments,
        default_rule_blocks=default_rule_blocks,
        suricata_ips=suricata_ips,
        monitoring=monitoring,
        ipsec_policy_nets=policy_nets,
        openvpn=openvpn,
        ipsec_policy_conns=policy_conns,
        cluster=cluster,
    )
