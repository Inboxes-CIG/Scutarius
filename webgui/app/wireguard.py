"""WireGuard state, interfaces and client configuration helpers (Phase 21).

State /etc/scutarius/wireguard.json version 2:

    {"version": 2,
     "interfaces": [{"name": "wg0", "port": 51820, "network": "10.10.0.0/24",
                     "endpoint": "192.168.56.10", "enabled": true}],
     "peers": [{"id", "name", "interface": "wg0", "address": "10.10.0.2/32",
                "pubkey", "private", "preshared", "full_tunnel",
                "allowed_ips": [], "dns": [], "created"}]}

Legacy {"peers": [...]} states are transparently upgraded with a wg0 interface
built from config.json (wg_net/wg_port/wg_endpoint).
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import uuid

MAX_INTERFACES = 16
MAX_PEERS = 500
MAX_NETWORKS = 32
MAX_DNS = 8
MTU_MIN = 576
MTU_MAX = 65535
DEFAULT_DNS = ["1.1.1.1"]
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
IFACE_RE = re.compile(r"^wg[0-9]{1,3}$")
PEER_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]{3,120}$")
EXPORT_FORMAT = "scutarius-wireguard-export"
EXPORT_VERSION = 1
MAX_IMPORT_BYTES = 2_000_000


class WireGuardError(ValueError):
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
            raise WireGuardError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise WireGuardError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise WireGuardError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise WireGuardError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise WireGuardError(f"{what} darf hoechstens {maximum} sein")
    return number


def _clean_name(value: object, what: str = "Name", max_len: int = 64) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if not text:
        raise WireGuardError(f"{what} fehlt")
    if len(text) > max_len:
        raise WireGuardError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise WireGuardError(f"{what} enthaelt Steuerzeichen")
    return text


def _endpoint(value: object, default: str = "") -> str:
    text = str(value or "").strip() or str(default or "").strip()
    if not text:
        raise WireGuardError("Endpoint fehlt")
    if not ENDPOINT_RE.fullmatch(text):
        raise WireGuardError(f"Ungueltiger Endpoint {text!r}")
    return text


def _key(value: object, what: str, required: bool = True) -> str:
    text = str(value or "").strip()
    if not text:
        if required:
            raise WireGuardError(f"{what} fehlt")
        return ""
    if not KEY_RE.fullmatch(text):
        raise WireGuardError(f"Ungueltiger WireGuard-Schluessel ({what})")
    return text


def _optional_mtu(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise WireGuardError("MTU ist ungueltig")
    text = str(value).strip()
    if not text:
        return None
    if not re.fullmatch(r"\d+", text):
        raise WireGuardError(f"MTU ist ungueltig: {value!r}")
    number = int(text)
    if number < MTU_MIN or number > MTU_MAX:
        raise WireGuardError(f"MTU muss zwischen {MTU_MIN} und {MTU_MAX} liegen")
    return number


def validate_key(value: object, what: str = "WireGuard-Schluessel", required: bool = True) -> str:
    return _key(value, what, required)


def _split_items(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for item in value:
            parts.extend(_split_items(item))
        return parts
    return [part for part in re.split(r"[\s,;]+", str(value).strip()) if part]


def parse_networks(value: object, default: list[str] | None = None) -> list[str]:
    items = _split_items(value)
    if len(items) > MAX_NETWORKS:
        raise WireGuardError(f"Hoechstens {MAX_NETWORKS} Split-Tunnel-Netze erlaubt")
    result: list[str] = []
    for item in items:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise WireGuardError(f"Ungueltiges Netz {item!r} (CIDR erwartet)") from exc
        if network.prefixlen == 0:
            raise WireGuardError(
                "Default-Route ist im Split-Tunnel nicht erlaubt (Full Tunnel aktivieren)"
            )
        text = str(network)
        if text not in result:
            result.append(text)
    if not result and default:
        for item in default:
            network = ipaddress.ip_network(str(item), strict=False)
            text = str(network)
            if text not in result:
                result.append(text)
    return result


def ensure_wg_network(routes: list[str], network: object) -> list[str]:
    result = list(routes)
    wg_net = ipaddress.ip_network(str(network or ""), strict=False)
    covered = False
    for item in result:
        try:
            if wg_net.subnet_of(ipaddress.ip_network(item, strict=False)):
                covered = True
                break
        except (ValueError, TypeError):
            continue
    if not covered:
        result.append(str(wg_net))
    return result


def build_split_routes(value: object, cfg: dict, interface: dict) -> list[str]:
    routes = parse_networks(value)
    if not routes:
        routes = parse_networks(
            "", default=[str(cfg["lan_net"]), str(interface["network"])]
        )
    return ensure_wg_network(routes, interface["network"])


def parse_dns(value: object, default: list[str] | None = None) -> list[str]:
    items = _split_items(value)
    if len(items) > MAX_DNS:
        raise WireGuardError(f"Hoechstens {MAX_DNS} DNS-Server erlaubt")
    result: list[str] = []
    for item in items:
        try:
            address = ipaddress.ip_address(item)
        except ValueError as exc:
            raise WireGuardError(f"Ungueltiger DNS-Server {item!r}") from exc
        if address.is_unspecified or address.is_multicast:
            raise WireGuardError(f"DNS-Server {item!r} ist nicht verwendbar")
        text = str(address)
        if text not in result:
            result.append(text)
    if not result and default:
        result = list(default)
    return result


def server_address(network: object) -> ipaddress.IPv4Address:
    try:
        net = ipaddress.ip_network(str(network), strict=False)
    except ValueError as exc:
        raise WireGuardError(f"Ungueltiges WireGuard-Netz {network!r}") from exc
    if net.version != 4:
        raise WireGuardError("WireGuard-Interface-Netz muss IPv4 sein")
    hosts = net.hosts()
    try:
        return next(hosts)
    except StopIteration as exc:
        raise WireGuardError("WireGuard-Netz ist zu klein") from exc


def default_interface(cfg: dict) -> dict:
    return {
        "name": "wg0",
        "port": _int(cfg.get("wg_port"), "Listen-Port", 51820, 1, 65535),
        "network": str(ipaddress.ip_network(str(cfg.get("wg_net") or "10.10.0.0/24"), strict=False)),
        "endpoint": _endpoint(cfg.get("wg_endpoint"), "192.168.56.10"),
        "enabled": True,
    }


def _normalize_interface(
    raw: object,
    cfg: dict,
    names: set[str],
    ports: set[int],
    networks: list[ipaddress.IPv4Network],
) -> tuple[dict, ipaddress.IPv4Network]:
    if not isinstance(raw, dict):
        raise WireGuardError("WireGuard-Interface ist korrupt")
    name = str(raw.get("name") or "").strip().lower()
    if not IFACE_RE.fullmatch(name):
        raise WireGuardError(f"Ungueltiger Interface-Name {raw.get('name')!r} (wg0 bis wg999)")
    if name in names:
        raise WireGuardError(f"Doppeltes WireGuard-Interface {name}")
    port = _int(raw.get("port"), f"{name}: Listen-Port", None, 1, 65535)
    if port in ports:
        raise WireGuardError(f"Listen-Port {port} ist bereits belegt")
    try:
        net = ipaddress.ip_network(str(raw.get("network") or "").strip(), strict=False)
    except ValueError as exc:
        raise WireGuardError(f"{name}: ungueltiges Netz {raw.get('network')!r}") from exc
    if net.version != 4:
        raise WireGuardError(f"{name}: Netz muss IPv4 sein")
    if not 8 <= net.prefixlen <= 30:
        raise WireGuardError(f"{name}: Netzgroesse muss zwischen /8 und /30 liegen")
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
        raise WireGuardError(f"{name}: Netz {net} ist nicht verwendbar")
    for label, other in [("LAN", cfg.get("lan_net")), ("IPsec", cfg.get("ipsec_pool"))]:
        if not other:
            continue
        try:
            other_net = ipaddress.ip_network(str(other), strict=False)
        except ValueError:
            continue
        if net.version == other_net.version and net.overlaps(other_net):
            raise WireGuardError(f"{name}: Netz {net} ueberlappt mit {label}-Netz {other_net}")
    for other_net in networks:
        if net.overlaps(other_net):
            raise WireGuardError(f"{name}: Netz {net} ueberlappt mit {other_net}")
    endpoint = _endpoint(raw.get("endpoint"), cfg.get("wg_endpoint", ""))
    mtu = _optional_mtu(raw.get("mtu"))
    private_key = _key(raw.get("private_key"), f"{name}: PrivateKey", required=False)
    public_key = _key(raw.get("public_key"), f"{name}: PublicKey", required=False)
    if bool(private_key) != bool(public_key):
        raise WireGuardError(f"{name}: PrivateKey und PublicKey muessen gemeinsam gesetzt sein")
    result = {
        "name": name,
        "port": port,
        "network": str(net),
        "endpoint": endpoint,
        "enabled": _bool(raw.get("enabled"), True),
    }
    if mtu is not None:
        result["mtu"] = mtu
    if private_key:
        result["private_key"] = private_key
        result["public_key"] = public_key
    return result, net


def _normalize_peer(raw: object, interfaces: dict[str, dict]) -> dict:
    if not isinstance(raw, dict):
        raise WireGuardError("WireGuard-Peer ist korrupt")
    ident = str(raw.get("id") or "").strip() or uuid.uuid4().hex
    if not PEER_ID_RE.fullmatch(ident):
        raise WireGuardError(f"Ungueltige Peer-ID {raw.get('id')!r}")
    name = _clean_name(raw.get("name"), "Peer-Name", 64)
    iface_name = str(raw.get("interface") or "wg0").strip().lower()
    interface = interfaces.get(iface_name)
    if interface is None:
        raise WireGuardError(f"Peer {name}: Interface {iface_name!r} existiert nicht")
    address_raw = str(raw.get("address") or "").strip()
    try:
        addr = ipaddress.ip_interface(address_raw)
    except ValueError as exc:
        raise WireGuardError(f"Peer {name}: ungueltige Adresse {address_raw!r}") from exc
    if addr.version != 4 or addr.network.prefixlen != 32:
        raise WireGuardError(f"Peer {name}: Adresse muss IPv4 /32 sein")
    net = ipaddress.ip_network(interface["network"])
    if addr.ip not in net:
        raise WireGuardError(f"Peer {name}: Adresse {addr.ip} liegt nicht in {net}")
    if addr.ip == server_address(net):
        raise WireGuardError(f"Peer {name}: Server-Adresse {addr.ip} ist reserviert")
    if addr.ip in (net.network_address, net.broadcast_address):
        raise WireGuardError(f"Peer {name}: Netz-/Broadcast-Adresse ist nicht erlaubt")
    pubkey = _key(raw.get("pubkey"), f"{name}: PublicKey")
    private = _key(raw.get("private"), f"{name}: PrivateKey")
    preshared = _key(raw.get("preshared"), f"{name}: PresharedKey", required=False)
    return {
        "id": ident,
        "name": name,
        "interface": iface_name,
        "address": str(addr),
        "pubkey": pubkey,
        "private": private,
        "preshared": preshared,
        "full_tunnel": _bool(raw.get("full_tunnel"), True),
        "allowed_ips": parse_networks(raw.get("allowed_ips") or []),
        "dns": parse_dns(raw.get("dns") or []),
        "created": _int(raw.get("created"), "Erstellungszeit", 0, 0, 4294967295),
    }


def normalize_state(raw: object, cfg: dict) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise WireGuardError("WireGuard-State ist korrupt")
    raw_interfaces = raw.get("interfaces")
    if raw_interfaces is None:
        raw_interfaces = [default_interface(cfg)]
    if not isinstance(raw_interfaces, list):
        raise WireGuardError("interfaces muss eine Liste sein")
    if len(raw_interfaces) > MAX_INTERFACES:
        raise WireGuardError(f"Hoechstens {MAX_INTERFACES} WireGuard-Interfaces erlaubt")
    if not raw_interfaces:
        raw_interfaces = [default_interface(cfg)]
    raw_interfaces = list(raw_interfaces)
    if not any(isinstance(i, dict) and str(i.get("name") or "").strip().lower() == "wg0" for i in raw_interfaces):
        raw_interfaces.insert(0, default_interface(cfg))
    interfaces: list[dict] = []
    names: set[str] = set()
    ports: set[int] = set()
    networks: list[ipaddress.IPv4Network] = []
    for item in raw_interfaces:
        iface, net = _normalize_interface(item, cfg, names, ports, networks)
        names.add(iface["name"])
        ports.add(iface["port"])
        networks.append(net)
        interfaces.append(iface)
    interfaces.sort(key=lambda i: int(i["name"][2:]))
    by_name = {i["name"]: i for i in interfaces}

    raw_peers = raw.get("peers")
    if raw_peers is None:
        raw_peers = []
    if not isinstance(raw_peers, list):
        raise WireGuardError("peers muss eine Liste sein")
    if len(raw_peers) > MAX_PEERS:
        raise WireGuardError(f"Hoechstens {MAX_PEERS} WireGuard-Peers erlaubt")
    peers: list[dict] = []
    ids: set[str] = set()
    addresses: set[str] = set()
    for item in raw_peers:
        peer = _normalize_peer(item, by_name)
        if peer["id"] in ids:
            raise WireGuardError(f"Doppelte Peer-ID {peer['id']}")
        if peer["address"] in addresses:
            raise WireGuardError(f"Doppelte Peer-Adresse {peer['address']}")
        ids.add(peer["id"])
        addresses.add(peer["address"])
        peers.append(peer)
    return {"version": 2, "interfaces": interfaces, "peers": peers}


def default_state(cfg: dict) -> dict:
    return normalize_state({"peers": []}, cfg)


def find_interface(state: dict, name: str) -> dict | None:
    ident = str(name or "").strip().lower()
    return next((i for i in state.get("interfaces") or [] if i.get("name") == ident), None)


def find_peer(state: dict, peer_id: str) -> dict | None:
    return next((p for p in state.get("peers") or [] if p.get("id") == peer_id), None)


def peers_for_interface(state: dict, name: str) -> list[dict]:
    return [p for p in state.get("peers") or [] if p.get("interface") == name]


def allocate_address(state: dict, interface_name: str) -> str | None:
    interface = find_interface(state, interface_name)
    if interface is None:
        return None
    net = ipaddress.ip_network(interface["network"])
    server = server_address(net)
    used = {
        ipaddress.ip_interface(p["address"]).ip
        for p in state.get("peers") or []
        if p.get("interface") == interface_name
    }
    for host in net.hosts():
        if host == server or host in used:
            continue
        return f"{host}/32"
    return None


def suggest_interface(state: dict, cfg: dict) -> dict:
    existing = state.get("interfaces") or []
    numbers = {int(i["name"][2:]) for i in existing if IFACE_RE.fullmatch(str(i.get("name", "")))}
    number = 1
    while number in numbers and number < 1000:
        number += 1
    name = f"wg{number}"
    used_ports = {int(i["port"]) for i in existing}
    port = _int(cfg.get("wg_port"), "Listen-Port", 51820, 1, 65535) + 1
    while port in used_ports and port < 65535:
        port += 1
    base = ipaddress.ip_network(str(cfg.get("wg_net") or "10.10.0.0/24"), strict=False)
    existing_nets = [ipaddress.ip_network(i["network"]) for i in existing]
    for label in ("lan_net", "ipsec_pool"):
        if cfg.get(label):
            try:
                existing_nets.append(ipaddress.ip_network(str(cfg[label]), strict=False))
            except ValueError:
                pass
    candidate = None
    for step in range(1, 255):
        raw_int = int(base.network_address) + step * base.num_addresses
        if raw_int > 0xFFFFFFFF:
            break
        net = ipaddress.ip_network((raw_int, base.prefixlen), strict=False)
        if not any(net.overlaps(other) for other in existing_nets if other.version == 4):
            candidate = net
            break
    return {
        "name": name,
        "port": port,
        "network": str(candidate) if candidate is not None else "",
        "endpoint": str(cfg.get("wg_endpoint") or ""),
        "enabled": True,
    }


def parse_conf_mtu(text: object) -> int | None:
    match = re.search(r"(?m)^\s*MTU\s*=\s*(\d+)\s*$", str(text or ""))
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def render_interface_conf(interface: dict, peers: list[dict], private_key: str) -> dict:
    private = _key(private_key, "PrivateKey")
    net = ipaddress.ip_network(interface["network"])
    server = f"{server_address(net)}/{net.prefixlen}"
    lines = [
        "[Interface]",
        f"Address = {server}",
        f"ListenPort = {interface['port']}",
        f"PrivateKey = {private}",
    ]
    if interface.get("mtu") is not None:
        lines.append(f"MTU = {interface['mtu']}")
    lines.append("")
    fast = ["[Interface]", f"ListenPort = {interface['port']}", f"PrivateKey = {private}", ""]
    count = 0
    for peer in peers:
        if peer.get("interface") != interface["name"]:
            continue
        pub = _key(peer.get("pubkey"), "PublicKey")
        name = _clean_name(peer.get("name"), "Peer-Name")
        address = str(ipaddress.ip_interface(peer["address"]))
        lines += ["[Peer]", f"# {name}", f"PublicKey = {pub}"]
        fast += ["[Peer]", f"PublicKey = {pub}"]
        psk = str(peer.get("preshared") or "").strip()
        if psk:
            psk = _key(psk, "PresharedKey")
            lines.append(f"PresharedKey = {psk}")
            fast.append(f"PresharedKey = {psk}")
        lines += [f"AllowedIPs = {address}", "PersistentKeepalive = 25", ""]
        fast += [f"AllowedIPs = {address}", ""]
        count += 1
    return {
        "conf": "\n".join(lines),
        "fast": "\n".join(fast),
        "server_address": server,
        "peers": count,
    }


def effective_allowed(peer: dict, cfg: dict, interface: dict) -> list[str]:
    if bool(peer.get("full_tunnel", True)):
        return ["0.0.0.0/0", "::/0"]
    routes = parse_networks(
        peer.get("allowed_ips") or [],
        default=[str(cfg.get("lan_net", "192.168.56.0/24")), str(interface["network"])],
    )
    return ensure_wg_network(routes, interface["network"])


def effective_dns(peer: dict) -> list[str]:
    stored = peer.get("dns") or []
    if stored:
        return parse_dns(stored)
    return list(DEFAULT_DNS)


def client_config(peer: dict, cfg: dict, interface: dict, server_pub: str) -> str:
    allowed = ", ".join(effective_allowed(peer, cfg, interface))
    dns = ", ".join(effective_dns(peer))
    lines = [
        "[Interface]",
        f"PrivateKey = {peer.get('private', '')}",
        f"Address = {peer.get('address', '')}",
        f"DNS = {dns}",
        "",
        "[Peer]",
        f"PublicKey = {server_pub}",
    ]
    if peer.get("preshared"):
        lines.append(f"PresharedKey = {peer['preshared']}")
    lines += [
        f"Endpoint = {interface['endpoint']}:{interface['port']}",
        f"AllowedIPs = {allowed}",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def build_export(state: dict, exported_at: int) -> dict:
    """Build the portable JSON export document (contains private keys)."""
    normalized = normalize_state(copy.deepcopy(state), {})
    return {
        "format": EXPORT_FORMAT,
        "export_version": EXPORT_VERSION,
        "exported_at": int(exported_at),
        "wireguard": normalized,
    }


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"ungueltiger Wert {value}")


def parse_export(data: bytes | str) -> dict:
    """Parse an exported JSON document or a raw WireGuard state dict."""
    if isinstance(data, bytes):
        if len(data) > MAX_IMPORT_BYTES:
            raise WireGuardError(
                f"Importdatei zu gross (max. {MAX_IMPORT_BYTES // 1_000_000} MB)"
            )
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WireGuardError("Importdatei ist kein gueltiges UTF-8") from exc
    else:
        text = str(data or "")
        if len(text.encode("utf-8")) > MAX_IMPORT_BYTES:
            raise WireGuardError(
                f"Importdatei zu gross (max. {MAX_IMPORT_BYTES // 1_000_000} MB)"
            )
    if not text.strip():
        raise WireGuardError("Importdatei ist leer")
    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (ValueError, TypeError) as exc:
        raise WireGuardError(f"Importdatei ist kein gueltiges JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise WireGuardError("Importdatei enthaelt kein JSON-Objekt")
    if "format" in parsed or "export_version" in parsed:
        if parsed.get("format") != EXPORT_FORMAT:
            raise WireGuardError("Unbekanntes Exportformat")
        if parsed.get("export_version") != EXPORT_VERSION:
            raise WireGuardError("Nicht unterstuetzte Exportversion")
        state = parsed.get("wireguard")
        if not isinstance(state, dict):
            raise WireGuardError("Export enthaelt keinen WireGuard-State")
        return state
    if not any(key in parsed for key in ("interfaces", "peers")):
        raise WireGuardError("Importdatei enthaelt keinen WireGuard-State")
    return parsed


def summary(state: dict) -> dict:
    interfaces = state.get("interfaces") or []
    peers = state.get("peers") or []
    return {
        "interfaces": len(interfaces),
        "interfaces_enabled": sum(1 for i in interfaces if i.get("enabled")),
        "peers": len(peers),
    }
