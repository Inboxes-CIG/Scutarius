"""Allowlisted diagnostics for fw01 (Phase 7).

Everything here is pure parameter validation / command construction;
the root helper executes only argv lists built by these functions (never a
shell). Covers terminal allowlist, IP scan, packet capture, conntrack
parsing and Netwatch probes.
"""

from __future__ import annotations

import ipaddress
import math
import re
import shlex
import socket
import struct
import subprocess
import time
import xml.etree.ElementTree as ET

MAX_OUTPUT = 65536
HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$")
IFACE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,14}$")
SID_RE = re.compile(r"^\d+$")

TERMINAL_COMMANDS = {
    "ping": "Ping (ICMP, IPv4/IPv6)",
    "trace": "Traceroute (mtr Report, 5 Pakete)",
    "dns": "DNS-Abfrage (dig)",
    "routes": "IP-Routen",
    "interfaces": "Interfaces (ip -br addr)",
    "neighbors": "ARP-/Nachbartabelle",
    "sockets": "Sockets (ss)",
    "nft": "nftables-Regelsatz",
    "wg": "WireGuard-Status",
    "conntrack": "Conntrack-Verbindungen",
    "journal": "Dienst-Log (journalctl)",
}

JOURNAL_UNITS = (
    "scutarius",
    "suricata",
    "frr",
    "strongswan",
    "ocserv",
    "scutarius-openvpn-user",
    "scutarius-openvpn-s2s-server",
    "dnsmasq",
    "nftables",
    "keepalived",
    "wg-quick@wg0",
    "fail2ban",
    "ssh",
    "chrony",
    "cron",
    "scutarius-l2",
    "scutarius-qos",
    "scutarius-netwatch.service",
    "scutarius-netwatch.timer",
)

DNS_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "ANY")
SCAN_PROFILES = {
    "discovery": "Host-Discovery (nmap -sn, kein Portscan)",
    "top": "Top-100-TCP-Ports (Connect-Scan)",
    "ports": "Eigene TCP-Ports (Connect-Scan)",
}
CAPTURE_PROTOS = ("any", "tcp", "udp", "icmp", "icmp6", "arp")


class DiagnosticsError(ValueError):
    pass


def _int(
    value: object,
    what: str,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is None:
            raise DiagnosticsError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise DiagnosticsError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise DiagnosticsError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise DiagnosticsError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise DiagnosticsError(f"{what} darf hoechstens {maximum} sein")
    return number


def clean_host(value: object, what: str = "Ziel") -> str:
    text = str(value or "").strip()
    if not text:
        raise DiagnosticsError(f"{what} fehlt")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not HOST_RE.fullmatch(text):
        raise DiagnosticsError(
            f"{what} muss eine IP-Adresse oder ein gueltiger Hostname sein: {value!r}"
        )
    return text


def is_ipv6(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def clean_interface(value: object, allowed: list[str] | tuple[str, ...]) -> str:
    name = str(value or "").strip().lower()
    if not IFACE_RE.fullmatch(name) or name == "lo" and "lo" not in allowed:
        raise DiagnosticsError(f"Ungueltiges Interface {value!r}")
    allowed_norm = {str(item).strip().lower() for item in allowed}
    if name not in allowed_norm:
        raise DiagnosticsError(f"Interface {name!r} ist nicht verfuegbar")
    return name


def normalize_port_spec(value: object, max_ports: int = 128) -> str:
    """Validate a comma list of ports/ranges (e.g. 22,80,8000-8010)."""
    text = str(value or "").strip()
    if not text:
        raise DiagnosticsError("Portliste fehlt (z. B. 22,80,8000-8010)")
    if len(text) > 512:
        raise DiagnosticsError("Portliste ist zu lang")
    result: list[str] = []
    total = 0
    for part in re.split(r"[,\s]+", text):
        if not part:
            continue
        single = re.fullmatch(r"(\d{1,5})", part)
        rng = re.fullmatch(r"(\d{1,5})-(\d{1,5})", part)
        if single:
            port = int(single.group(1))
            if not 1 <= port <= 65535:
                raise DiagnosticsError(f"Port ausserhalb 1-65535: {part}")
            total += 1
            result.append(str(port))
        elif rng:
            low, high = int(rng.group(1)), int(rng.group(2))
            if not (1 <= low <= high <= 65535):
                raise DiagnosticsError(f"Ungueltiger Portbereich: {part}")
            total += high - low + 1
            result.append(f"{low}-{high}")
        else:
            raise DiagnosticsError(
                f"Ungueltiger Port {part!r} (erlaubt: Port oder Bereich a-b)"
            )
        if total > max_ports:
            raise DiagnosticsError(f"Zu viele Ports (max. {max_ports})")
    if not result:
        raise DiagnosticsError("Portliste ist leer")
    return ",".join(result)


def build_terminal(params: dict) -> tuple[list[str], str, int]:
    """Return (argv, display, timeout_seconds) for an allowlisted command."""
    if not isinstance(params, dict):
        raise DiagnosticsError("Parameter ungueltig")
    kind = str(params.get("kind") or "ping").strip().lower()
    if kind not in TERMINAL_COMMANDS:
        raise DiagnosticsError(f"Befehl {kind!r} ist nicht erlaubt")

    if kind == "ping":
        target = clean_host(params.get("target"), "Ping-Ziel")
        count = _int(params.get("count"), "Ping-Anzahl", 4, 1, 20)
        argv = ["/usr/bin/ping"]
        if is_ipv6(target):
            argv.append("-6")
        argv += ["-n", "-c", str(count), target]
        timeout = min(45, count * 2 + 8)
    elif kind == "trace":
        target = clean_host(params.get("target"), "Traceroute-Ziel")
        argv = ["/usr/bin/mtr", "-n", "-r", "-w", "-c", "5"]
        if is_ipv6(target):
            argv.append("-6")
        argv.append(target)
        timeout = 35
    elif kind == "dns":
        name = clean_host(params.get("target"), "DNS-Name")
        rtype = str(params.get("record") or "A").strip().upper()
        if rtype not in DNS_TYPES:
            raise DiagnosticsError("DNS-Typ muss A, AAAA, CNAME, MX, TXT, NS oder ANY sein")
        argv = ["/usr/bin/dig", "+time=3", "+tries=1", name, rtype]
        timeout = 15
    elif kind == "routes":
        family = str(params.get("family") or "v4").strip().lower()
        if family not in ("v4", "v6"):
            raise DiagnosticsError("Familie muss v4 oder v6 sein")
        argv = ["/usr/bin/ip"]
        if family == "v6":
            argv.append("-6")
        argv += ["route", "show"]
        timeout = 10
    elif kind == "interfaces":
        argv = ["/usr/bin/ip", "-br", "addr", "show"]
        timeout = 10
    elif kind == "neighbors":
        argv = ["/usr/bin/ip", "neigh", "show"]
        timeout = 10
    elif kind == "sockets":
        mode = str(params.get("sockets_mode") or "listening").strip().lower()
        if mode not in ("listening", "all"):
            raise DiagnosticsError("Socket-Modus muss listening oder all sein")
        argv = ["/usr/bin/ss", "-tulpn" if mode == "listening" else "-tunap"]
        timeout = 10
    elif kind == "nft":
        argv = ["/usr/sbin/nft", "list", "ruleset"]
        timeout = 15
    elif kind == "wg":
        argv = ["/usr/bin/wg", "show"]
        timeout = 10
    elif kind == "conntrack":
        mode = str(params.get("conntrack_mode") or "list").strip().lower()
        if mode not in ("list", "count"):
            raise DiagnosticsError("Conntrack-Modus muss list oder count sein")
        argv = ["/usr/sbin/conntrack", "-L" if mode == "list" else "-C"]
        timeout = 12
    elif kind == "journal":
        unit = str(params.get("unit") or "scutarius").strip()
        if unit not in JOURNAL_UNITS:
            raise DiagnosticsError(f"Dienst {unit!r} ist nicht erlaubt")
        lines = _int(params.get("lines"), "Log-Zeilen", 50, 10, 200)
        argv = [
            "/usr/bin/journalctl",
            "-u",
            unit,
            "-n",
            str(lines),
            "--no-pager",
            "-o",
            "short-iso",
        ]
        timeout = 15
    else:  # pragma: no cover - guarded above
        raise DiagnosticsError("Befehl nicht erlaubt")
    return argv, shlex.join(argv), timeout


def build_scan(params: dict) -> tuple[list[str], str, int]:
    if not isinstance(params, dict):
        raise DiagnosticsError("Parameter ungueltig")
    raw_target = str(params.get("target") or "").strip()
    if not raw_target:
        raise DiagnosticsError("Scan-Ziel fehlt (IP oder CIDR)")
    try:
        network = ipaddress.ip_network(raw_target, strict=False)
    except ValueError as exc:
        raise DiagnosticsError(
            "Scan-Ziel muss eine IP-Adresse oder ein CIDR-Netz sein"
        ) from exc
    if network.version == 4 and network.prefixlen < 24:
        raise DiagnosticsError("IPv4-Scan-Ziel zu gross (max. /24 = 256 Adressen)")
    if network.version == 6 and network.prefixlen < 120:
        raise DiagnosticsError("IPv6-Scan-Ziel zu gross (max. /120 = 256 Adressen)")
    if network.num_addresses > 256:
        raise DiagnosticsError("Scan-Ziel umfasst mehr als 256 Adressen")
    target = str(network.network_address) if network.num_addresses == 1 else str(network)
    profile = str(params.get("profile") or "discovery").strip().lower()
    if profile not in SCAN_PROFILES:
        raise DiagnosticsError("Scan-Profil muss discovery, top oder ports sein")
    argv = ["/usr/bin/nmap", "-n"]
    if network.version == 6:
        argv.append("-6")
    if profile == "discovery":
        argv += ["-sn", "-oX", "-", "--max-retries", "1", "--host-timeout", "10s"]
    elif profile == "top":
        argv += [
            "-T4", "-Pn", "-sT", "--top-ports", "100",
            "--max-retries", "1", "--host-timeout", "15s",
        ]
    else:
        ports = normalize_port_spec(params.get("ports"), 128)
        argv += [
            "-T4", "-Pn", "-sT", "-p", ports,
            "--max-retries", "1", "--host-timeout", "15s",
        ]
    argv.append(target)
    return argv, shlex.join(argv), 75


def parse_nmap_xml_hosts(text: object) -> list[dict]:
    """Parse nmap -oX XML into responding hosts sorted by IP address."""
    raw = str(text or "").strip()
    if not raw:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []
    hosts: list[dict] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = ""
        mac = ""
        vendor = ""
        for address in host.findall("address"):
            addr_type = str(address.get("addrtype") or "").lower()
            if addr_type in ("ipv4", "ipv6") and not ip:
                ip = str(address.get("addr") or "")
            elif addr_type == "mac":
                mac = str(address.get("addr") or "")
                vendor = str(address.get("vendor") or "")
        if not ip:
            continue
        hostname = ""
        for hn in host.findall("hostnames/hostname"):
            if hn.get("type") == "PTR" or not hostname:
                hostname = str(hn.get("name") or "")
                if hn.get("type") == "PTR":
                    break
        hosts.append(
            {
                "ip": ip,
                "hostname": hostname,
                "netbios": "",
                "mac": mac,
                "vendor": vendor,
            }
        )

    def sort_key(item: dict):
        try:
            addr = ipaddress.ip_address(item["ip"])
            return (addr.version, int(addr))
        except ValueError:
            return (9, item["ip"])

    hosts.sort(key=sort_key)
    return hosts


def nbstat_query_packet(transaction_id: int = 0x4242) -> bytes:
    """Build a NetBIOS node status (NBSTAT) query for the wildcard name."""
    header = struct.pack("!HHHHHH", transaction_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    qname = b"\x20" + b"CK" + (b"AA" * 15) + b"\x00"
    return header + qname + struct.pack("!HH", 0x0021, 0x0001)


def _skip_nb_name(data: bytes, offset: int) -> int:
    if offset >= len(data):
        return offset
    length = data[offset]
    if length & 0xC0 == 0xC0:
        return offset + 2
    offset += 1
    while length and offset < len(data):
        offset += length
        if offset >= len(data):
            break
        length = data[offset]
        offset += 1
    return offset


def parse_nbstat_names(data: object) -> list[str]:
    """Extract unique NetBIOS names from an NBSTAT response packet."""
    raw = bytes(data or b"")
    if len(raw) < 12:
        return []
    try:
        _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack(
            "!HHHHHH", raw[:12]
        )
    except struct.error:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_nb_name(raw, offset)
        offset += 4
        if offset > len(raw):
            return []
    names: list[str] = []
    preferred: list[str] = []
    for _ in range(ancount):
        offset = _skip_nb_name(raw, offset)
        if offset + 10 > len(raw):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", raw[offset : offset + 10])
        offset += 10
        rdata = raw[offset : offset + rdlen]
        offset += rdlen
        if rtype != 0x0021 or not rdata:
            continue
        count = rdata[0]
        pos = 1
        for _ in range(count):
            if pos + 18 > len(rdata):
                break
            record = rdata[pos : pos + 18]
            pos += 18
            flags = struct.unpack("!H", record[16:18])[0]
            name = record[0:15].decode("ascii", "ignore").strip(" \x00")
            suffix = record[15]
            if not name or flags & 0x8000:
                continue
            if suffix == 0x00:
                preferred.append(name)
            if name not in names:
                names.append(name)
    for name in preferred:
        if name in names:
            return [name] + [item for item in names if item != name]
    return names


def query_netbios_name(ip: str, timeout: float = 0.4) -> str:
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return ""
    if address.version != 4:
        return ""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(max(0.1, float(timeout)))
        sock.sendto(nbstat_query_packet(), (str(address), 137))
        data, _addr = sock.recvfrom(2048)
        names = parse_nbstat_names(data)
        return names[0] if names else ""
    except OSError:
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def build_capture(
    params: dict, interfaces: list[str] | tuple[str, ...]
) -> tuple[list[str], str, int]:
    if not isinstance(params, dict):
        raise DiagnosticsError("Parameter ungueltig")
    iface = clean_interface(params.get("iface"), interfaces)
    proto = str(params.get("proto") or "any").strip().lower()
    if proto not in CAPTURE_PROTOS:
        raise DiagnosticsError("Capture-Protokoll ungueltig")
    host = ""
    raw_host = str(params.get("host") or "").strip()
    if raw_host:
        try:
            host = str(ipaddress.ip_address(raw_host))
        except ValueError as exc:
            raise DiagnosticsError(
                "Capture-Host muss eine IPv4/IPv6-Adresse sein"
            ) from exc
    raw_port = str(params.get("port") or "").strip()
    port: int | None = None
    if raw_port:
        if proto not in ("tcp", "udp"):
            raise DiagnosticsError("Capture-Port ist nur bei TCP/UDP erlaubt")
        port = _int(raw_port, "Capture-Port", None, 1, 65535)
    count = _int(params.get("count"), "Paketanzahl", 10, 1, 100)
    timeout = _int(params.get("timeout_s"), "Capture-Dauer", 8, 3, 15)
    argv = [
        "/usr/bin/tcpdump", "-nn", "-tttt", "-l", "-i", iface, "-c", str(count)
    ]
    clauses: list[list[str]] = []
    if proto != "any":
        clauses.append([proto])
    if host:
        clauses.append(["host", host])
    if port is not None:
        clauses.append(["port", str(port)])
    for index, clause in enumerate(clauses):
        if index:
            argv.append("and")
        argv.extend(clause)
    display = f"{shlex.join(argv)} (max. {timeout}s)"
    return argv, display, timeout


def clip_output(text: object, limit: int = MAX_OUTPUT) -> str:
    value = str(text or "")
    if len(value) <= limit:
        return value
    head = min(20000, limit // 3)
    tail = max(1000, limit - head - 120)
    return (
        value[:head]
        + f"\n... [gekuerzt: {len(value) - head - tail} Zeichen] ...\n"
        + value[-tail:]
    )


# --------------------------------------------------------------------------
# conntrack parsing (Torch)
# --------------------------------------------------------------------------
_CONNTRACK_STATE_RE = re.compile(
    r"\b(ESTABLISHED|SYN_SENT|SYN_RECV|FIN_WAIT|TIME_WAIT|CLOSE_WAIT|LAST_ACK|CLOSED|UNREPLIED|ASSURED)\b"
)
_CONNTRACK_PROTOS = {
    "tcp", "udp", "icmp", "icmpv6", "sctp", "dccp", "gre", "esp", "ah",
    "igmp", "udplite",
}


def parse_conntrack(text: object, limit: int = 40) -> list[dict]:
    flows: list[dict] = []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("conntrack v") or "src=" not in line:
            continue
        tokens = line.split()

        def field(name: str) -> str:
            match = re.search(rf"\b{name}=([^\s]+)", line)
            return match.group(1) if match else ""

        src, dst = field("src"), field("dst")
        if not src or not dst:
            continue
        proto = ""
        for token in tokens[:8]:
            if token.lower() in _CONNTRACK_PROTOS:
                proto = token.lower()
                break
        states = [
            state
            for state in _CONNTRACK_STATE_RE.findall(line)
            if state != "ASSURED"
        ]
        state = states[0] if states else ""
        try:
            packets = int(field("packets") or 0)
        except ValueError:
            packets = 0
        try:
            byte_count = int(field("bytes") or 0)
        except ValueError:
            byte_count = 0
        flows.append(
            {
                "family": tokens[0] if tokens else "",
                "proto": proto,
                "state": state,
                "src": src,
                "sport": field("sport"),
                "dst": dst,
                "dport": field("dport"),
                "packets": packets,
                "bytes": byte_count,
                "in_iface": field("in").lower(),
                "out_iface": field("out").lower(),
            }
        )
    flows.sort(key=lambda item: (item["bytes"], item["packets"]), reverse=True)
    return flows[: max(1, min(int(limit), 2000))]


def resolve_flow_interfaces(
    flows: list[dict], interfaces: list[dict] | None
) -> list[dict]:
    """Best-effort interface names for conntrack flows from configured subnets."""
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
    for flow in flows or []:
        if not isinstance(flow, dict):
            continue
        item = dict(flow)
        src_if = match(str(item.get("src") or "")) or str(item.get("in_iface") or "").strip().lower()
        dst_if = match(str(item.get("dst") or "")) or str(item.get("out_iface") or "").strip().lower()
        item["iface_src"] = src_if
        item["iface_dst"] = dst_if
        if src_if and dst_if and src_if != dst_if:
            item["iface"] = f"{src_if} -> {dst_if}"
        elif src_if:
            item["iface"] = src_if
        elif dst_if:
            item["iface"] = dst_if
        else:
            item["iface"] = ""
        resolved.append(item)
    return resolved


# --------------------------------------------------------------------------
# Netwatch probes
# --------------------------------------------------------------------------
def probe_netwatch(
    host: str, probe: str, port: int, timeout_ms: int
) -> tuple[bool, float | None, str]:
    """Return (up, latency_ms, error)."""
    timeout_s = max(0.1, float(timeout_ms) / 1000.0)
    if probe == "tcp":
        if not port:
            return False, None, "TCP-Port fehlt"
        start = time.perf_counter()
        sock = None
        try:
            sock = socket.create_connection((host, int(port)), timeout=timeout_s)
            latency = (time.perf_counter() - start) * 1000.0
            return True, round(latency, 1), ""
        except OSError as exc:
            return False, None, str(exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if probe == "icmp":
        wait = max(1, int(math.ceil(timeout_s)))
        argv = ["/usr/bin/ping"]
        if is_ipv6(host):
            argv.append("-6")
        argv += ["-n", "-c", "1", "-W", str(wait), host]
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout_s + 1.5,
            )
        except subprocess.TimeoutExpired:
            return False, None, "Timeout"
        except OSError as exc:
            return False, None, str(exc)
        if proc.returncode == 0:
            match = re.search(r"time[=<]([\d.]+)\s*ms", proc.stdout)
            latency = float(match.group(1)) if match else None
            return True, round(latency, 1) if latency is not None else None, ""
        lines = [
            line.strip()
            for line in (proc.stdout or proc.stderr).splitlines()
            if line.strip()
        ]
        return False, None, (lines[-1] if lines else f"ping exit {proc.returncode}")[:200]
    return False, None, f"Unbekannte Probe {probe!r}"
