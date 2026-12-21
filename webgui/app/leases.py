"""Read-only DHCP lease parsers for dnsmasq (DHCPv4) and Kea (DHCPv6).

The root helper reads the system lease files as root and returns normalized
records to the web GUI. Parsing/formatting stays pure so it can be unit tested
without root or a running DHCP server.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import time
from pathlib import Path
from typing import Any, Callable

DNSMASQ_LEASE_FILE = "/var/lib/misc/dnsmasq.leases"
KEA_DHCP6_LEASE_FILE = "/var/lib/kea/kea-leases6.csv"
MAX_LEASE_FILE_BYTES = 4 * 1024 * 1024

KEA_STATE_LABELS = {
    0: "default",
    1: "declined",
    2: "expired-reclaimed",
    3: "released",
    4: "reset",
    5: "pending-reclaim",
    6: "expired",
}


def _ip_key(value: str) -> tuple[int, bytes]:
    try:
        parsed = ipaddress.ip_address(value)
        return (parsed.version, parsed.packed)
    except ValueError:
        return (99, str(value).encode("utf-8", "replace"))


def _int_or_zero(value: Any) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def parse_dnsmasq_leases(text: str, now: int | None = None) -> list[dict]:
    """Parse active IPv4 leases from dnsmasq's lease file.

    Format: ``<expiry unix ts> <mac> <ip> <hostname> <client-id>``.
    An expiry of 0 means an infinite lease; expired lines are ignored.
    """
    current = int(time.time() if now is None else now)
    leases: dict[tuple[str, str], dict] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        expiry_s, mac, address, hostname = parts[:4]
        client_id = parts[4] if len(parts) > 4 else ""
        try:
            expiry = int(expiry_s)
            parsed_ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed_ip.version != 4:
            continue
        if expiry != 0 and expiry <= current:
            continue
        if hostname == "*":
            hostname = ""
        mac_norm = mac.strip().lower()
        record = {
            "family": 4,
            "interface": "",
            "address": str(parsed_ip),
            "ip": str(parsed_ip),
            "mac": mac_norm,
            "hostname": hostname,
            "client_id": client_id,
            "duid": "",
            "iaid": "",
            "subnet_id": "",
            "prefix_len": "",
            "lease_type": "",
            "valid_lifetime": None,
            "state": 0,
            "state_label": "default",
            "expires_at": expiry if expiry > 0 else None,
            "infinite": expiry == 0,
            "remaining_s": None if expiry == 0 else max(0, expiry - current),
            "source": "dnsmasq",
        }
        leases[(mac_norm, str(parsed_ip))] = record
    return sorted(leases.values(), key=lambda entry: (_ip_key(entry["address"]), entry["mac"]))


def parse_kea_leases6(text: str, now: int | None = None) -> list[dict]:
    """Parse active IPv6 leases from a Kea memfile CSV lease database.

    Only default/active leases (state 0) that have not expired are returned.
    Kea keeps reclaimed/historical records in the same CSV file, so filtering
    on state is important for displaying current leases.
    """
    current = int(time.time() if now is None else now)
    if not (text or "").strip():
        return []
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    leases: dict[tuple[str, str, str], dict] = {}
    for row in reader:
        if not isinstance(row, dict):
            continue
        address = str(row.get("address") or "").strip()
        if not address:
            continue
        try:
            parsed_ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed_ip.version != 6:
            continue
        state = _int_or_zero(row.get("state"))
        if state != 0:
            continue
        expire = _int_or_zero(row.get("expire"))
        valid_lifetime = _int_or_zero(row.get("valid_lifetime"))
        if expire != 0 and expire <= current:
            continue
        hostname = str(row.get("hostname") or "").strip().strip('"')
        hwaddr = str(row.get("hwaddr") or "").strip().lower()
        duid = str(row.get("duid") or "").strip().lower()
        iaid = str(row.get("iaid") or "").strip()
        record = {
            "family": 6,
            "interface": "",
            "address": str(parsed_ip),
            "ip": str(parsed_ip),
            "mac": hwaddr,
            "hostname": hostname,
            "client_id": "",
            "duid": duid,
            "iaid": iaid,
            "subnet_id": str(row.get("subnet_id") or "").strip(),
            "prefix_len": str(row.get("prefix_len") or "").strip(),
            "lease_type": str(row.get("lease_type") or "").strip(),
            "valid_lifetime": valid_lifetime,
            "state": state,
            "state_label": KEA_STATE_LABELS.get(state, str(state)),
            "expires_at": expire if expire > 0 else None,
            "infinite": expire == 0,
            "remaining_s": None if expire == 0 else max(0, expire - current),
            "source": "kea",
        }
        key = (record["address"], duid, iaid)
        existing = leases.get(key)
        if existing is None or (record["expires_at"] or 0) >= (existing["expires_at"] or 0):
            leases[key] = record
    return sorted(
        leases.values(),
        key=lambda entry: (_ip_key(entry["address"]), entry["duid"], entry["iaid"]),
    )


def attach_interfaces(entries: list[dict], interfaces: list[dict] | None) -> list[dict]:
    """Attach the configured interface name whose subnet contains the lease IP."""
    networks: list[tuple[int, ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    for item in interfaces or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name:
            continue
        for address in item.get("addresses") or []:
            try:
                iface = ipaddress.ip_interface(str(address))
            except ValueError:
                continue
            networks.append((iface.version, iface.network, name))
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        try:
            address = ipaddress.ip_address(str(entry.get("address") or ""))
        except ValueError:
            continue
        for version, network, name in networks:
            if version == address.version and address in network:
                entry["interface"] = name
                break
    return entries


def collect_leases(
    dnsmasq_path: str | Path = DNSMASQ_LEASE_FILE,
    kea_path: str | Path = KEA_DHCP6_LEASE_FILE,
    now: int | None = None,
) -> dict:
    """Read both lease files and return normalized active leases plus source info."""
    current = int(time.time() if now is None else now)
    result: dict[str, Any] = {
        "generated_at": current,
        "ipv4": [],
        "ipv6": [],
        "sources": {},
    }
    specs: list[tuple[str, str, Path, Callable[[str, int], list[dict]]]] = [
        ("dnsmasq", "ipv4", Path(dnsmasq_path), parse_dnsmasq_leases),
        ("kea", "ipv6", Path(kea_path), parse_kea_leases6),
    ]
    for source, family_key, path, parser in specs:
        info: dict[str, Any] = {
            "path": str(path),
            "exists": False,
            "entries": 0,
            "error": "",
        }
        try:
            stat = path.stat()
            info["exists"] = True
            if stat.st_size > MAX_LEASE_FILE_BYTES:
                info["error"] = f"Lease-Datei zu gross ({stat.st_size} Bytes)"
            else:
                text = path.read_text(encoding="utf-8", errors="replace")
                entries = parser(text, current)
                result[family_key] = entries
                info["entries"] = len(entries)
                info["mtime"] = int(stat.st_mtime)
        except FileNotFoundError:
            info["exists"] = False
        except csv.Error as exc:
            info["error"] = f"Lease-Datei ungueltig: {exc}"
        except OSError as exc:
            info["error"] = str(exc)
        result["sources"][source] = info
    return result
