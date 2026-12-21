"""IP blocklist state, parser and helpers for Scutarius (Phase 40).

Blocklists are fetched by the root helper (HTTP/HTTPS only, size/time limited),
parsed into collapsed IPv4/IPv6 networks and applied by rules.py as nftables
*ip blocklist* sets (bl_ipv4 / bl_ipv6) with automatic drop rules in the
input, forward and output chains.

Private, loopback, link-local, multicast and other non-global networks are
always ignored so a feed can never lock out the LAN/management network.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
import uuid
from typing import Any

STATE_FILE = "blocklists.json"
BACKUP_PREFIX = "blocklists-"

MAX_LISTS = 20
MAX_ENTRIES_PER_LIST = 20000
MAX_TOTAL_ENTRIES = 50000
MAX_RAW_NETWORKS = 80000
MAX_URL_LENGTH = 500
MAX_BLOCKLIST_BYTES = 4_000_000
MAX_LINE_LENGTH = 512

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
URL_FORBIDDEN_RE = re.compile(r"[\s\x00-\x1f\x7f]")

FAMILIES = ("ipv4", "ipv6")

# Curated templates for the GUI add form. They are only suggestions and are
# never enabled automatically; availability/licensing must be checked by the
# operator.
PRESETS: tuple[dict, ...] = (
    {
        "key": "firehol_level1",
        "name": "FireHOL Level 1",
        "family": "ipv4",
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "description": "Hochsichere IP-Blockliste (FireHOL Level 1, IPv4)",
        "description_en": "High-security IP blocklist (FireHOL Level 1, IPv4)",
    },
    {
        "key": "spamhaus_drop",
        "name": "Spamhaus DROP",
        "family": "ipv4",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "description": "Spamhaus DROP (bekannte gekaperte Netze, IPv4)",
        "description_en": "Spamhaus DROP (known hijacked networks, IPv4)",
    },
    {
        "key": "spamhaus_dropv6",
        "name": "Spamhaus DROPv6",
        "family": "ipv6",
        "url": "https://www.spamhaus.org/drop/dropv6.txt",
        "description": "Spamhaus DROP (bekannte gekaperte Netze, IPv6)",
        "description_en": "Spamhaus DROP (known hijacked networks, IPv6)",
    },
    {
        "key": "feodo_ip",
        "name": "abuse.ch Feodo Tracker IPs",
        "family": "ipv4",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "description": "Feodo-Tracker-C2-IPs (abuse.ch, ggf. Auth-Key erforderlich)",
        "description_en": "Feodo Tracker C2 IPs (abuse.ch, auth key may be required)",
    },
)


class BlocklistError(ValueError):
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
            raise BlocklistError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise BlocklistError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise BlocklistError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise BlocklistError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise BlocklistError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise BlocklistError(f"{what} fehlt")
    if len(text) > max_len:
        raise BlocklistError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise BlocklistError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise BlocklistError(
            f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)"
        )
    return ident


def normalize_url(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise BlocklistError("Listen-URL fehlt")
    if len(raw) > MAX_URL_LENGTH:
        raise BlocklistError(f"Listen-URL darf hoechstens {MAX_URL_LENGTH} Zeichen haben")
    if URL_FORBIDDEN_RE.search(raw):
        raise BlocklistError("Listen-URL enthaelt Leer- oder Steuerzeichen")
    parts = urllib.parse.urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise BlocklistError("Listen-URL muss mit http:// oder https:// beginnen")
    if not parts.netloc or not parts.hostname:
        raise BlocklistError("Listen-URL braucht einen Host")
    if parts.username is not None or parts.password is not None:
        raise BlocklistError("Listen-URL darf keine Zugangsdaten enthalten")
    try:
        port = parts.port
    except ValueError as exc:
        raise BlocklistError("Listen-URL hat einen ungueltigen Port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise BlocklistError("Listen-URL hat einen ungueltigen Port")
    return urllib.parse.urlunsplit(
        (scheme, parts.netloc, parts.path or "/", parts.query, "")
    )


def _fmt_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
    max_prefix = 32 if network.version == 4 else 128
    if network.prefixlen == max_prefix:
        return str(network.network_address)
    return str(network)


def _blockable(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if network.prefixlen == 0:
        return False
    try:
        return bool(network.is_global)
    except ValueError:
        return False


def _clean_entries(value: object, family: str, what: str, max_items: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise BlocklistError(f"{what} muss eine Liste sein")
    if len(value) > max_items:
        raise BlocklistError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    version = 4 if family == "ipv4" else 6
    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for item in value:
        try:
            network = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError as exc:
            raise BlocklistError(f"{what}: ungueltiger Eintrag {item!r}") from exc
        if network.version != version:
            raise BlocklistError(f"{what}: Eintrag {item!r} passt nicht zu {family}")
        if _blockable(network):
            networks.add(network)
    collapsed = list(ipaddress.collapse_addresses(networks))
    if len(collapsed) > max_items:
        raise BlocklistError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
    return [_fmt_network(net) for net in collapsed]


def normalize_source(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise BlocklistError("Blockliste ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Listen-Name", 64, required=True)
    description = _text(raw.get("description"), "Beschreibung", 160)
    url = normalize_url(raw.get("url"))
    family = str(raw.get("family") or "ipv4").strip().lower()
    if family not in FAMILIES:
        raise BlocklistError("Blocklisten-Familie muss ipv4 oder ipv6 sein")
    entries = _clean_entries(
        raw.get("entries") if raw.get("entries") is not None else [],
        family,
        f"Blockliste {name}",
        MAX_ENTRIES_PER_LIST,
    )
    return {
        "id": ident,
        "name": name,
        "description": description,
        "url": url,
        "family": family,
        "enabled": _bool(raw.get("enabled"), True),
        "updated_at": _int(
            raw.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295
        ),
        "error": _text(raw.get("error"), "Blocklisten-Fehler", 240),
        "skipped": _int(raw.get("skipped"), "Uebersprungene Eintraege", 0, 0, 1000000),
        "truncated": _bool(raw.get("truncated"), False),
        "entries": entries,
    }


def default_state() -> dict:
    """Default state with common feeds preconfigured but disabled.

    The feeds are seeded with no entries; the operator must explicitly enable
    them and refresh sources before any network is blocked.
    """
    lists = []
    for preset in PRESETS:
        source = normalize_source(
            {
                "id": preset["key"],
                "name": preset["name"],
                "description": preset.get("description", ""),
                "url": preset["url"],
                "family": preset["family"],
                "enabled": False,
                "entries": [],
            }
        )
        lists.append(source)
    lists.sort(key=lambda entry: entry["name"].casefold())
    return {"version": 1, "lists": lists}


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise BlocklistError("Blocklisten-State ist korrupt")
    raw_lists = raw.get("lists")
    if raw_lists is None:
        raw_lists = []
    if not isinstance(raw_lists, list):
        raise BlocklistError("lists muss eine Liste sein")
    if len(raw_lists) > MAX_LISTS:
        raise BlocklistError(f"Hoechstens {MAX_LISTS} Blocklisten erlaubt")
    lists: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    total = 0
    for item in raw_lists:
        source = normalize_source(item)
        if source["id"] in ids:
            raise BlocklistError(f"Doppelte Blocklisten-ID {source['id']}")
        key = source["name"].casefold()
        if key in names:
            raise BlocklistError(f"Doppelter Blocklisten-Name {source['name']!r}")
        ids.add(source["id"])
        names.add(key)
        total += len(source["entries"])
        if total > MAX_TOTAL_ENTRIES:
            raise BlocklistError(
                f"Zu viele Blocklisten-Eintraege insgesamt (max. {MAX_TOTAL_ENTRIES})"
            )
        lists.append(source)
    lists.sort(key=lambda entry: entry["name"].casefold())
    return {"version": 1, "lists": lists}


def parse_blocklist(
    text: object,
    family: str,
    max_entries: int = MAX_ENTRIES_PER_LIST,
) -> dict:
    """Parse plain IP/CIDR lines, hosts lines and common blocklist formats."""
    family = str(family or "ipv4").strip().lower()
    if family not in FAMILIES:
        raise BlocklistError("Blocklisten-Familie muss ipv4 oder ipv6 sein")
    version = 4 if family == "ipv4" else 6
    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    skipped = 0
    truncated = False
    lines = 0
    for raw in str(text or "").splitlines():
        lines += 1
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";", "//", "!")):
            continue
        # Strip inline comments (Spamhaus uses '; SBL...', others '#').
        for marker in ("#", ";"):
            if marker in line:
                line = line.split(marker, 1)[0].strip()
        if not line:
            continue
        if len(line) > MAX_LINE_LENGTH:
            skipped += 1
            continue
        tokens = line.split()
        if not tokens:
            continue
        first = tokens[0]
        candidate = first
        # Hosts format: 0.0.0.0 domain / :: domain -> only IP entries are used.
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            skipped += 1
            continue
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            skipped += 1
            continue
        if network.version != version or not _blockable(network):
            skipped += 1
            continue
        networks.add(network)
        if len(networks) > MAX_RAW_NETWORKS:
            truncated = True
            break
        if len(networks) >= max_entries * 4:
            # Collapse periodically so large overlapping feeds stay bounded.
            collapsed = list(ipaddress.collapse_addresses(networks))
            if len(collapsed) > max_entries:
                truncated = True
                networks = set(collapsed[:max_entries])
                break
    collapsed = list(ipaddress.collapse_addresses(networks))
    collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
    if len(collapsed) > max_entries:
        truncated = True
        collapsed = collapsed[:max_entries]
    return {
        "entries": [_fmt_network(net) for net in collapsed],
        "skipped": skipped,
        "truncated": truncated,
        "lines": lines,
    }


def effective_entries(state: dict) -> tuple[list[str], list[str]]:
    """Return collapsed (ipv4_entries, ipv6_entries) for enabled lists."""
    by_family: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {
        "ipv4": set(),
        "ipv6": set(),
    }
    for item in state.get("lists") or []:
        if not item.get("enabled", True):
            continue
        family = item.get("family", "ipv4")
        for entry in item.get("entries") or []:
            try:
                network = ipaddress.ip_network(str(entry), strict=False)
            except ValueError:
                continue
            if network.version != (4 if family == "ipv4" else 6):
                continue
            if _blockable(network):
                by_family[family].add(network)
    result: list[str] = []
    for family in ("ipv4", "ipv6"):
        collapsed = list(ipaddress.collapse_addresses(by_family[family]))
        collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
        result.append([_fmt_network(net) for net in collapsed])
    return result[0], result[1]


def summary(state: dict) -> dict:
    v4, v6 = effective_entries(state)
    lists = state.get("lists") or []
    updated = [int(item.get("updated_at") or 0) for item in lists]
    return {
        "lists": len(lists),
        "enabled": sum(1 for item in lists if item.get("enabled", True)),
        "entries_ipv4": len(v4),
        "entries_ipv6": len(v6),
        "entries_raw": sum(len(item.get("entries") or []) for item in lists),
        "errors": sum(1 for item in lists if item.get("error")),
        "last_update": max(updated) if updated else 0,
    }
