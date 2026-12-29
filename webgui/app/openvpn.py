"""OpenVPN User-VPN and Site-to-Site state/config helpers."""

from __future__ import annotations

import ipaddress
import re
import uuid
from pathlib import Path

import openconnect as ocmod

SETTINGS_FILE = "openvpn.json"
USERS_FILE = "openvpn-users.json"
S2S_FILE = "openvpn-s2s.json"
AUTH_STATE_FILE = "openvpn-auth-state.json"
DIR = Path("/etc/openvpn/scutarius")
CCD_DIR = DIR / "ccd"
CCD_USER_DIR = DIR / "ccd-user"
PEERS_DIR = DIR / "peers"
CLIENTS_DIR = DIR / "clients"
USER_CONF = DIR / "user-vpn.conf"
S2S_SERVER_CONF = DIR / "s2s-server.conf"
CA_CERT = DIR / "ca.crt"
CA_KEY = DIR / "ca.key"
SERVER_CERT = DIR / "server.crt"
SERVER_KEY = DIR / "server.key"
S2S_SERVER_CERT = DIR / "server-s2s.crt"
S2S_SERVER_KEY = DIR / "server-s2s.key"
DH_PEM = DIR / "dh.pem"
TLS_CRYPT = DIR / "tls-crypt.key"
USER_SOCKET = Path("/run/scutarius-openvpn-user.sock")
S2S_SOCKET = Path("/run/scutarius-openvpn-s2s.sock")
USER_STATUS = Path("/run/scutarius-openvpn-user.status")
S2S_STATUS = Path("/run/scutarius-openvpn-s2s.status")
CONFIG_DIR = "/etc/openvpn/scutarius"
USER_SOCKET_TEXT = "/run/scutarius-openvpn-user.sock"
S2S_SOCKET_TEXT = "/run/scutarius-openvpn-s2s.sock"
USER_STATUS_TEXT = "/run/scutarius-openvpn-user.status"
S2S_STATUS_TEXT = "/run/scutarius-openvpn-s2s.status"

USERNAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{1,63}")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{1,47}$")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}")
ID_RE = re.compile(r"^[a-f0-9]{12}$")
CIPHERS = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"


class OpenVpnError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(value: object, what: str, default: int, lo: int, hi: int) -> int:
    try:
        num = int(str(value).strip()) if value not in (None, "") else default
    except (TypeError, ValueError) as exc:
        raise OpenVpnError(f"{what} ist ungueltig") from exc
    if num < lo or num > hi:
        raise OpenVpnError(f"{what} muss zwischen {lo} und {hi} liegen")
    return num


def _text(value: object, limit: int = 200) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def _host(value: object, what: str) -> str:
    text = _text(value, 253)
    if not text:
        return ""
    if not HOST_RE.fullmatch(text):
        raise OpenVpnError(f"{what} ist ungueltig")
    return text


def _network(value: object, version: int, what: str, private: bool = True) -> str:
    try:
        net = ipaddress.ip_network(str(value or "").strip(), strict=False)
    except ValueError as exc:
        raise OpenVpnError(f"{what} ist ungueltig") from exc
    if net.version != version:
        raise OpenVpnError(f"{what} muss IPv{version} sein")
    if version == 4 and net.prefixlen == 0:
        raise OpenVpnError(f"{what} darf nicht 0.0.0.0/0 sein")
    if version == 4 and net.prefixlen > 30:
        raise OpenVpnError(f"{what} muss mindestens ein /30-Netz sein")
    if version == 6:
        if net.prefixlen != 64:
            raise OpenVpnError(f"{what} muss ein /64-Netz sein")
    if private and not net.is_private:
        if version == 4:
            raise OpenVpnError(f"{what} muss ein privates Netz sein")
        raise OpenVpnError(f"{what} muss ein ULA-/privates Netz sein")
    return str(net)


def _cidr_list(value: object, what: str) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else re.split(r"[\s,]+", str(value))
    result: list[str] = []
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise OpenVpnError(f"{what}: ungueltiges Netz {text!r}") from exc
        if net.prefixlen == 0:
            raise OpenVpnError(f"{what}: 0/0 ist nicht erlaubt")
        cidr = str(net)
        if cidr not in result:
            result.append(cidr)
    return result


def _dns_list(value: object) -> list[str]:
    items = value if isinstance(value, list) else re.split(r"[\s,]+", str(value or ""))
    result: list[str] = []
    for item in items:
        text = str(item or "").strip()
        if not text:
            continue
        try:
            addr = ipaddress.ip_address(text)
        except ValueError as exc:
            raise OpenVpnError(f"Ungueltiger DNS-Server: {text!r}") from exc
        if str(addr) not in result:
            result.append(str(addr))
    if len(result) > 4:
        raise OpenVpnError("Hoechstens 4 DNS-Server erlaubt")
    return result


def _pem(value: object, what: str, required: bool = True) -> str:
    text = str(value or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        if required:
            raise OpenVpnError(f"{what} fehlt")
        return ""
    if "-----BEGIN " not in text or "-----END " not in text:
        raise OpenVpnError(f"{what} ist kein PEM-Block")
    if len(text) > 65536:
        raise OpenVpnError(f"{what} ist zu lang")
    return text + "\n"


def default_settings() -> dict:
    return {
        "version": 1,
        "user_vpn": {
            "enabled": False,
            "port": 1194,
            "proto": "udp",
            "network": "10.40.0.0/24",
            "ipv6_network": "fd40::/64",
            "public_host": "",
            "dns": ["1.1.1.1", "9.9.9.9"],
            "full_tunnel": True,
            "routes": [],
            "max_clients": 64,
            "lockout_enabled": True,
            "lockout_attempts": 5,
            "lockout_minutes": 15,
        },
        "s2s": {
            "enabled": False,
            "port": 1195,
            "proto": "udp",
            "network": "10.50.0.0/24",
            "ipv6_network": "fd50::/64",
            "public_host": "",
            "local_networks": [],
        },
    }


def normalize_settings(raw: object) -> dict:
    base = default_settings()
    raw = raw if isinstance(raw, dict) else {}
    uv = raw.get("user_vpn") if isinstance(raw.get("user_vpn"), dict) else {}
    s2s = raw.get("s2s") if isinstance(raw.get("s2s"), dict) else {}
    proto = str(uv.get("proto") or "udp").strip().lower()
    if proto not in ("udp", "tcp"):
        raise OpenVpnError("User-VPN-Protokoll muss udp oder tcp sein")
    s2s_proto = str(s2s.get("proto") or "udp").strip().lower()
    if s2s_proto not in ("udp", "tcp"):
        raise OpenVpnError("Site-to-Site-Protokoll muss udp oder tcp sein")
    default_uv = base["user_vpn"]
    default_s2s = base["s2s"]
    network_raw = str(uv.get("network", default_uv["network"]) or "").strip()
    ipv6_raw = str(uv.get("ipv6_network", default_uv["ipv6_network"]) or "").strip()
    s2s_net_raw = str(s2s.get("network", default_s2s["network"]) or "").strip()
    s2s_v6_raw = str(s2s.get("ipv6_network", default_s2s["ipv6_network"]) or "").strip()
    if not network_raw and not ipv6_raw:
        raise OpenVpnError("User-VPN benoetigt ein IPv4- oder IPv6-Netz")
    if not s2s_net_raw and not s2s_v6_raw:
        raise OpenVpnError("Site-to-Site benoetigt ein IPv4- oder IPv6-Netz")
    return {
        "version": 1,
        "user_vpn": {
            "enabled": _bool(uv.get("enabled"), False),
            "port": _int(uv.get("port"), "User-VPN-Port", 1194, 1, 65535),
            "proto": proto,
            "network": _network(network_raw, 4, "User-VPN-Netz") if network_raw else "",
            "ipv6_network": _network(ipv6_raw, 6, "User-VPN-IPv6-Netz") if ipv6_raw else "",
            "public_host": _host(uv.get("public_host"), "Oeffentlicher Host (User-VPN)"),
            "dns": _dns_list(uv.get("dns", default_uv["dns"])),
            "full_tunnel": _bool(uv.get("full_tunnel"), True),
            "routes": _cidr_list(uv.get("routes"), "User-VPN-Routen"),
            "max_clients": _int(uv.get("max_clients"), "Max. Clients", 64, 1, 1024),
            "lockout_enabled": _bool(uv.get("lockout_enabled"), True),
            "lockout_attempts": _int(uv.get("lockout_attempts"), "Fehlversuche", 5, 1, 20),
            "lockout_minutes": _int(uv.get("lockout_minutes"), "Sperrdauer", 15, 1, 1440),
        },
        "s2s": {
            "enabled": _bool(s2s.get("enabled"), False),
            "port": _int(s2s.get("port"), "Site-to-Site-Port", 1195, 1, 65535),
            "proto": s2s_proto,
            "network": _network(s2s_net_raw, 4, "Site-to-Site-Netz") if s2s_net_raw else "",
            "ipv6_network": _network(s2s_v6_raw, 6, "Site-to-Site-IPv6-Netz") if s2s_v6_raw else "",
            "public_host": _host(s2s.get("public_host"), "Oeffentlicher Host (Site-to-Site)"),
            "local_networks": _cidr_list(s2s.get("local_networks"), "Lokale Netze"),
        },
    }


def normalize_username(value: object) -> str:
    name = str(value or "").strip()
    if not USERNAME_RE.fullmatch(name):
        raise OpenVpnError("Ungueltiger Benutzername (2-64 Zeichen: Buchstaben, Ziffern, . _ @ -)")
    return name


def default_users_state() -> dict:
    return {"version": 1, "users": {}}


def _ip_address(value: object, version: int, what: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise OpenVpnError(f"Ungueltige {what}") from exc
    if addr.version != version:
        raise OpenVpnError(f"{what} muss IPv{version} sein")
    return str(addr)


def normalize_user(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise OpenVpnError("OpenVPN-Benutzer ist korrupt")
    username = normalize_username(raw.get("username"))
    totp_secret = str(raw.get("totp_secret") or "").strip()
    if totp_secret:
        try:
            totp_secret = ocmod.normalize_totp_secret(totp_secret)
        except Exception as exc:  # noqa: BLE001
            raise OpenVpnError(f"TOTP-Secret: {exc}") from exc
    return {
        "username": username,
        "password_hash": str(raw.get("password_hash") or "").strip(),
        "totp_secret": totp_secret,
        "enabled": _bool(raw.get("enabled"), True),
        "static_ip4": _ip_address(raw.get("static_ip4"), 4, "statische IPv4"),
        "static_ip6": _ip_address(raw.get("static_ip6"), 6, "statische IPv6"),
        "desc": _text(raw.get("desc"), 120),
        "created_at": _int(raw.get("created_at"), "Erstellungszeit", 0, 0, 4294967295),
    }


def normalize_users_state(raw: object) -> dict:
    out = default_users_state()
    if not isinstance(raw, dict) or not isinstance(raw.get("users"), dict):
        return out
    for key, item in raw["users"].items():
        if not isinstance(item, dict):
            continue
        item = dict(item)
        item.setdefault("username", key)
        try:
            user = normalize_user(item)
        except OpenVpnError:
            continue
        if not user["password_hash"]:
            continue
        out["users"][user["username"]] = user
    return out


def validate_user_network(user: dict, settings: dict, other_users: dict | None = None) -> None:
    """Ensure static addresses fit the configured pools and are unique."""
    uv = settings["user_vpn"]
    others = other_users or {}
    static4 = str(user.get("static_ip4") or "")
    if static4:
        if not uv.get("network"):
            raise OpenVpnError("Statische IPv4 nicht moeglich: User-VPN hat kein IPv4-Netz")
        net4 = ipaddress.ip_network(uv["network"])
        addr4 = ipaddress.ip_address(static4)
        reserved = {net4.network_address, net4.broadcast_address, net4.network_address + 1}
        if addr4 not in net4 or addr4 in reserved:
            raise OpenVpnError(f"Statische IPv4 {static4} liegt nicht im nutzbaren Bereich von {net4}")
        for name, other in others.items():
            if name == user.get("username"):
                continue
            if str(other.get("static_ip4") or "") == static4:
                raise OpenVpnError(f"Statische IPv4 {static4} wird bereits von {name} verwendet")
    static6 = str(user.get("static_ip6") or "")
    if static6:
        if not uv.get("ipv6_network"):
            raise OpenVpnError("Statische IPv6 nicht moeglich: User-VPN hat kein IPv6-Netz")
        net6 = ipaddress.ip_network(uv["ipv6_network"])
        addr6 = ipaddress.ip_address(static6)
        reserved6 = {net6.network_address, net6.network_address + 1}
        if addr6 not in net6 or addr6 in reserved6:
            raise OpenVpnError(f"Statische IPv6 {static6} liegt nicht im nutzbaren Bereich von {net6}")
        for name, other in others.items():
            if name == user.get("username"):
                continue
            if str(other.get("static_ip6") or "") == static6:
                raise OpenVpnError(f"Statische IPv6 {static6} wird bereits von {name} verwendet")


def public_user(user: dict) -> dict:
    return {
        "username": user["username"],
        "enabled": bool(user.get("enabled", True)),
        "totp_enabled": bool(user.get("totp_secret")),
        "static_ip4": user.get("static_ip4", ""),
        "static_ip6": user.get("static_ip6", ""),
        "desc": user.get("desc", ""),
        "created_at": int(user.get("created_at") or 0),
    }


def default_s2s_state() -> dict:
    return {"version": 1, "peers": [], "clients": []}


def normalize_s2s_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        return default_s2s_state()
    peers: list[dict] = []
    seen_peers: set[str] = set()
    for item in raw.get("peers") or []:
        if not isinstance(item, dict):
            continue
        ident = str(item.get("id") or "").strip().lower()
        if not ID_RE.fullmatch(ident) or ident in seen_peers:
            continue
        name = _text(item.get("name"), 48)
        if not NAME_RE.fullmatch(name):
            raise OpenVpnError(f"Ungueltiger Peer-Name: {name!r}")
        seen_peers.add(ident)
        peers.append(
            {
                "id": ident,
                "name": name,
                "enabled": _bool(item.get("enabled"), True),
                "remote_networks": _cidr_list(item.get("remote_networks"), f"Peer {name}"),
            }
        )
    clients: list[dict] = []
    seen_clients: set[str] = set()
    for item in raw.get("clients") or []:
        if not isinstance(item, dict):
            continue
        ident = str(item.get("id") or "").strip().lower()
        if not ID_RE.fullmatch(ident) or ident in seen_clients:
            continue
        name = _text(item.get("name"), 48)
        if not NAME_RE.fullmatch(name):
            raise OpenVpnError(f"Ungueltiger Client-Name: {name!r}")
        host = _host(item.get("remote_host"), f"Client {name}: Remote-Host")
        if not host:
            raise OpenVpnError(f"Client {name}: Remote-Host fehlt")
        proto = str(item.get("proto") or "udp").strip().lower()
        if proto not in ("udp", "tcp"):
            raise OpenVpnError(f"Client {name}: Protokoll muss udp oder tcp sein")
        seen_clients.add(ident)
        clients.append(
            {
                "id": ident,
                "name": name,
                "enabled": _bool(item.get("enabled"), True),
                "remote_host": host,
                "remote_port": _int(item.get("remote_port"), f"Client {name}: Port", 1194, 1, 65535),
                "proto": proto,
                "ca_cert": _pem(item.get("ca_cert"), f"Client {name}: CA-Zertifikat"),
                "client_cert": _pem(item.get("client_cert"), f"Client {name}: Client-Zertifikat"),
                "client_key": _pem(item.get("client_key"), f"Client {name}: Client-Key"),
                "tls_crypt": _pem(item.get("tls_crypt"), f"Client {name}: tls-crypt-Key", required=False),
                "remote_networks": _cidr_list(item.get("remote_networks"), f"Client {name}: Remote-Netze"),
            }
        )
    return {"version": 1, "peers": peers, "clients": clients}


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _route_line(cidr: str, prefix: str = "") -> list[str]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version == 4:
        return [f"{prefix}route {net.network_address} {net.netmask}"]
    return [f"{prefix}route-ipv6 {net}"]


def render_user_server_config(settings: dict, users: dict) -> str:
    uv = settings["user_vpn"]
    lines = [
        "# GENERATED by scutarius (openvpn.py) - do not edit",
        f"port {uv['port']}",
        f"proto {uv['proto']}",
        "dev ovpns0",
        "dev-type tun",
        "topology subnet",
    ]
    if uv.get("network"):
        net4 = ipaddress.ip_network(uv["network"])
        lines.append(f"server {net4.network_address} {net4.netmask}")
    if uv.get("ipv6_network"):
        lines.append(f"server-ipv6 {uv['ipv6_network']}")
    lines += [
        f"max-clients {uv['max_clients']}",
        "duplicate-cn",
        "keepalive 10 60",
        "persist-key",
        "persist-tun",
        f"ca {CONFIG_DIR}/ca.crt",
        f"cert {CONFIG_DIR}/server.crt",
        f"key {CONFIG_DIR}/server.key",
        f"dh {CONFIG_DIR}/dh.pem",
        "tls-server",
        "tls-version-min 1.2",
        "verify-client-cert none",
        "username-as-common-name",
        "script-security 2",
        "auth-user-pass-verify /usr/local/sbin/scutarius-openvpn-auth via-file",
        f"data-ciphers {CIPHERS}",
        f"tls-crypt {CONFIG_DIR}/tls-crypt.key",
        f"client-config-dir {CONFIG_DIR}/ccd-user",
        f"management {USER_SOCKET_TEXT} unix",
        "management-client-user root",
        "management-client-group root",
        f"status {USER_STATUS_TEXT} 5",
        "verb 3",
    ]
    if uv.get("full_tunnel"):
        lines.append('push "redirect-gateway def1 bypass-dhcp ipv6"')
    for dns in uv.get("dns") or []:
        lines.append(f'push "dhcp-option DNS {dns}"')
    for route in uv.get("routes") or []:
        net = ipaddress.ip_network(route, strict=False)
        if net.version == 4:
            lines.append(f'push "route {net.network_address} {net.netmask}"')
        else:
            lines.append(f'push "route-ipv6 {net}"')
    return "\n".join(lines) + "\n"


def render_user_ccd(settings: dict, users: dict) -> dict[str, str]:
    uv = settings["user_vpn"]
    net4 = ipaddress.ip_network(uv["network"]) if uv.get("network") else None
    net6 = ipaddress.ip_network(uv["ipv6_network"]) if uv.get("ipv6_network") else None
    files: dict[str, str] = {}
    for name, user in users.items():
        entries: list[str] = []
        if user.get("static_ip4") and net4 is not None:
            entries.append(f"ifconfig-push {user['static_ip4']} {net4.netmask}")
        if user.get("static_ip6") and net6 is not None:
            gateway = net6.network_address + 1
            entries.append(f"ifconfig-ipv6-push {user['static_ip6']}/{net6.prefixlen} {gateway}")
        if entries:
            files[name] = "\n".join(entries) + "\n"
    return files


def render_user_client_config(settings: dict, public_host: str, ca_cert: str, tls_crypt: str) -> str:
    uv = settings["user_vpn"]
    lines = [
        "# GENERATED by scutarius (openvpn.py)",
        "# Login: username + password; if TOTP is enabled append the 6-digit code to the password.",
        "client",
        "dev tun",
        "dev-type tun",
        f"proto {uv['proto']}",
        f"remote {public_host} {uv['port']}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        "auth-nocache",
        "auth-user-pass",
        f"data-ciphers {CIPHERS}",
        "tls-version-min 1.2",
        "verb 3",
    ]
    lines += ["<ca>", ca_cert.strip(), "</ca>"]
    if tls_crypt:
        lines += ["<tls-crypt>", tls_crypt.strip(), "</tls-crypt>"]
    return "\n".join(lines) + "\n"


def render_s2s_server_config(settings: dict, s2s_state: dict) -> tuple[str, dict[str, str]]:
    s2s = settings["s2s"]
    lines = [
        "# GENERATED by scutarius (openvpn.py) - do not edit",
        f"port {s2s['port']}",
        f"proto {s2s['proto']}",
        "dev ovpns1",
        "dev-type tun",
        "topology subnet",
    ]
    if s2s.get("network"):
        net4 = ipaddress.ip_network(s2s["network"])
        lines.append(f"server {net4.network_address} {net4.netmask}")
    if s2s.get("ipv6_network"):
        lines.append(f"server-ipv6 {s2s['ipv6_network']}")
    lines += [
        "keepalive 10 60",
        "persist-key",
        "persist-tun",
        f"ca {CONFIG_DIR}/ca.crt",
        f"cert {CONFIG_DIR}/server-s2s.crt",
        f"key {CONFIG_DIR}/server-s2s.key",
        f"dh {CONFIG_DIR}/dh.pem",
        "tls-server",
        "tls-version-min 1.2",
        f"data-ciphers {CIPHERS}",
        f"tls-crypt {CONFIG_DIR}/tls-crypt.key",
        f"client-config-dir {CONFIG_DIR}/ccd",
        "ccd-exclusive",
        f"management {S2S_SOCKET_TEXT} unix",
        "management-client-user root",
        "management-client-group root",
        f"status {S2S_STATUS_TEXT} 5",
        "verb 3",
    ]
    for net in s2s.get("local_networks") or []:
        n = ipaddress.ip_network(net, strict=False)
        if n.version == 4:
            lines.append(f'push "route {n.network_address} {n.netmask}"')
        else:
            lines.append(f'push "route-ipv6 {n}"')
    ccd_files: dict[str, str] = {}
    for peer in s2s_state.get("peers") or []:
        ccd_lines: list[str] = []
        if not peer.get("enabled", True):
            ccd_files[peer["id"]] = "disable\n"
            continue
        for net in peer.get("remote_networks") or []:
            n = ipaddress.ip_network(net, strict=False)
            if n.version == 4:
                lines.append(f"route {n.network_address} {n.netmask}")
                ccd_lines.append(f"iroute {n.network_address} {n.netmask}")
            else:
                lines.append(f"route-ipv6 {n}")
                ccd_lines.append(f"iroute-ipv6 {n}")
        ccd_files[peer["id"]] = "\n".join(ccd_lines) + "\n" if ccd_lines else "# no routes\n"
    return "\n".join(lines) + "\n", ccd_files


def render_peer_client_config(
    settings: dict,
    peer: dict,
    public_host: str,
    ca_cert: str,
    tls_crypt: str,
    peer_cert: str,
    peer_key: str,
) -> str:
    s2s = settings["s2s"]
    lines = [
        "# GENERATED by scutarius (openvpn.py)",
        f"# Site-to-site peer: {peer.get('name', peer['id'])}",
        "client",
        "dev tun",
        "dev-type tun",
        f"proto {s2s['proto']}",
        f"remote {public_host} {s2s['port']}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        f"data-ciphers {CIPHERS}",
        "tls-version-min 1.2",
        "verb 3",
        "<ca>",
        ca_cert.strip(),
        "</ca>",
        "<cert>",
        peer_cert.strip(),
        "</cert>",
        "<key>",
        peer_key.strip(),
        "</key>",
    ]
    if tls_crypt:
        lines += ["<tls-crypt>", tls_crypt.strip(), "</tls-crypt>"]
    return "\n".join(lines) + "\n"


def render_s2s_client_config(client: dict) -> str:
    lines = [
        "# GENERATED by scutarius (openvpn.py) - do not edit",
        "client",
        f"dev {client_interface_name(client)}",
        "dev-type tun",
        f"proto {client['proto']}",
        f"remote {client['remote_host']} {client['remote_port']}",
        "resolv-retry infinite",
        "nobind",
        "persist-key",
        "persist-tun",
        "remote-cert-tls server",
        f"data-ciphers {CIPHERS}",
        "tls-version-min 1.2",
        "verb 3",
        f"management {client_socket_text(client['id'])} unix",
        "management-client-user root",
        "management-client-group root",
    ]
    for net in client.get("remote_networks") or []:
        lines += _route_line(net)
    lines += [
        "<ca>",
        client["ca_cert"].strip(),
        "</ca>",
        "<cert>",
        client["client_cert"].strip(),
        "</cert>",
        "<key>",
        client["client_key"].strip(),
        "</key>",
    ]
    if client.get("tls_crypt"):
        lines += ["<tls-crypt>", client["tls_crypt"].strip(), "</tls-crypt>"]
    return "\n".join(lines) + "\n"


def client_interface_name(client: dict) -> str:
    return f"ovpnc{client['id'][:10]}"


def client_socket_text(client_id: object) -> str:
    ident = str(client_id or "").strip().lower()
    if not ID_RE.fullmatch(ident):
        raise OpenVpnError("Ungueltige Client-ID")
    return f"/run/scutarius-openvpn-client-{ident}.sock"


def client_socket_path(client_id: object) -> Path:
    return Path(client_socket_text(client_id))


def parse_management_state(text: object) -> dict | None:
    """Return the latest state line from an OpenVPN management `state` reply.

    Management state lines are ``timestamp,state,detail,local_ip,remote_ip,
    remote_port,local_ipv6,remote_ipv6``.  Returns None if no state line is
    present.
    """
    latest: list[str] | None = None
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or "," not in line:
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        latest = parts
    if latest is None:
        return None
    try:
        timestamp = int(latest[0])
    except (TypeError, ValueError):
        timestamp = 0
    ipv6_fields = [part for part in latest[6:] if ":" in part]
    return {
        "time": timestamp,
        "state": latest[1].upper(),
        "detail": latest[2].upper(),
        "local_ip": latest[3] if len(latest) > 3 else "",
        "remote_ip": latest[4] if len(latest) > 4 else "",
        "remote_port": latest[5] if len(latest) > 5 else "",
        "local_ip6": ipv6_fields[0] if ipv6_fields else "",
        "remote_ip6": ipv6_fields[1] if len(ipv6_fields) > 1 else "",
        "connected": latest[1].upper() == "CONNECTED" and latest[2].upper() == "SUCCESS",
    }


def to_otpauth_uri(username: str, secret: str, issuer: str) -> str:
    return ocmod.build_otpauth_uri(username, secret, issuer=issuer)
