"""Geo-IP country filter state and helpers for Scutarius.

Country networks are fetched by the root helper from ipdeny.com aggregated
feeds for the selected ISO 3166-1 alpha-2 country codes.  The combined
networks are rendered by rules.py as nftables sets geo_ipv4/geo_ipv6 with
automatic drop rules in input/forward/output.
"""

from __future__ import annotations

import gettext
import ipaddress
import json
import re
import uuid
from pathlib import Path
from typing import Any

STATE_FILE = "geoip.json"
BACKUP_PREFIX = "geoip-"
ISO_CODES_FILE = Path("/usr/share/iso-codes/json/iso_3166-1.json")
LOCALE_DIR = "/usr/share/locale"
FALLBACK_DE = {
    "au": "Australien", "at": "Österreich", "be": "Belgien", "br": "Brasilien",
    "ca": "Kanada", "ch": "Schweiz", "cn": "China", "cz": "Tschechien",
    "de": "Deutschland", "dk": "Dänemark", "es": "Spanien", "fi": "Finnland",
    "fr": "Frankreich", "gb": "Vereinigtes Königreich", "gr": "Griechenland",
    "hk": "Hongkong", "hu": "Ungarn", "id": "Indonesien", "ie": "Irland",
    "il": "Israel", "in": "Indien", "it": "Italien", "jp": "Japan",
    "kr": "Südkorea", "mx": "Mexiko", "nl": "Niederlande", "no": "Norwegen",
    "nz": "Neuseeland", "pl": "Polen", "pt": "Portugal", "ro": "Rumänien",
    "ru": "Russland", "se": "Schweden", "sg": "Singapur", "sk": "Slowakei",
    "tr": "Türkei", "tw": "Taiwan", "ua": "Ukraine", "us": "Vereinigte Staaten",
    "vn": "Vietnam", "za": "Südafrika",
}

MAX_COUNTRIES = 100
MAX_FEED_ENTRIES = 60000
MAX_TOTAL_ENTRIES = 120000
MAX_WHITELIST_IPS = 256

COUNTRY_RE = re.compile(r"^[a-z]{2}$")
FAMILIES = ("ipv4", "ipv6")
MODES = ("block", "allow")
DEFAULT_MODE = "block"
# Private/reserved ranges stay exempt from allowlist drops so LAN, VPN, DHCP,
# link-local and multicast traffic continue to work.
LOCAL_IPV4_NETWORKS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
LOCAL_IPV6_NETWORKS = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
)
URL_V4 = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
URL_V6 = "https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{cc}-aggregated.zone"

# Small fallback when iso-codes is not installed (normal Ubuntu has it).
FALLBACK_COUNTRIES = (
    ("au", "Australia"), ("at", "Austria"), ("be", "Belgium"), ("br", "Brazil"),
    ("ca", "Canada"), ("ch", "Switzerland"), ("cn", "China"), ("cz", "Czechia"),
    ("de", "Germany"), ("dk", "Denmark"), ("es", "Spain"), ("fi", "Finland"),
    ("fr", "France"), ("gb", "United Kingdom"), ("gr", "Greece"), ("hk", "Hong Kong"),
    ("hu", "Hungary"), ("id", "Indonesia"), ("ie", "Ireland"), ("il", "Israel"),
    ("in", "India"), ("it", "Italy"), ("jp", "Japan"), ("kr", "South Korea"),
    ("mx", "Mexico"), ("nl", "Netherlands"), ("no", "Norway"), ("nz", "New Zealand"),
    ("pl", "Poland"), ("pt", "Portugal"), ("ro", "Romania"), ("ru", "Russia"),
    ("se", "Sweden"), ("sg", "Singapore"), ("sk", "Slovakia"), ("tr", "Türkiye"),
    ("tw", "Taiwan"), ("ua", "Ukraine"), ("us", "United States"), ("vn", "Vietnam"),
    ("za", "South Africa"),
)


class GeoIpError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _int(value: object, what: str, default: int, minimum: int, maximum: int) -> int:
    if value is None or (isinstance(value, str) and not value.strip()):
        number = default
    elif isinstance(value, bool):
        raise GeoIpError(f"{what} ist ungueltig")
    else:
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError) as exc:
            raise GeoIpError(f"{what} ist ungueltig: {value!r}") from exc
    if not minimum <= number <= maximum:
        raise GeoIpError(f"{what} muss zwischen {minimum} und {maximum} liegen")
    return number


def normalize_country(value: object) -> str:
    code = str(value or "").strip().lower()
    if not COUNTRY_RE.fullmatch(code):
        raise GeoIpError(f"Ungueltiger Laendercode: {value!r}")
    return code


def normalize_mode(value: object) -> str:
    mode = str(value or DEFAULT_MODE).strip().lower()
    if mode not in MODES:
        raise GeoIpError(f"Ungueltiger Geo-IP-Modus: {value!r}")
    return mode


def normalize_whitelist_entry(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise GeoIpError("Whitelist-IP/CIDR fehlt")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise GeoIpError(f"Ungueltige Whitelist-IP/CIDR: {value!r}") from exc
    if network.prefixlen == 0:
        raise GeoIpError("0.0.0.0/0 und ::/0 sind in der Geo-IP-Whitelist nicht erlaubt")
    return str(network)


def parse_whitelist(value: object) -> list[str]:
    if value is None:
        items: list[str] = []
    elif isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    elif isinstance(value, str):
        items = re.split(r"[\s,;]+", value.strip())
    else:
        raise GeoIpError("Geo-IP-Whitelist muss eine Liste sein")
    result: list[str] = []
    seen: set[str] = set()
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        normalized = normalize_whitelist_entry(text)
        if normalized not in seen:
            if len(result) >= MAX_WHITELIST_IPS:
                raise GeoIpError(f"Hoechstens {MAX_WHITELIST_IPS} Whitelist-Eintraege erlaubt")
            seen.add(normalized)
            result.append(normalized)
    result.sort(
        key=lambda item: (
            ipaddress.ip_network(item).version,
            int(ipaddress.ip_network(item).network_address),
            ipaddress.ip_network(item).prefixlen,
        )
    )
    return result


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
        raise GeoIpError(f"{what} muss eine Liste sein")
    if len(value) > max_items:
        raise GeoIpError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    version = 4 if family == "ipv4" else 6
    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for item in value:
        try:
            network = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError as exc:
            raise GeoIpError(f"{what}: ungueltiger Eintrag {item!r}") from exc
        if network.version != version:
            raise GeoIpError(f"{what}: Eintrag {item!r} passt nicht zu {family}")
        if _blockable(network):
            networks.add(network)
    collapsed = list(ipaddress.collapse_addresses(networks))
    if len(collapsed) > max_items:
        raise GeoIpError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
    return [_fmt_network(net) for net in collapsed]


def parse_country_feed(text: object, family: str, max_entries: int = MAX_FEED_ENTRIES) -> list[str]:
    if family not in FAMILIES:
        raise GeoIpError("Geo-IP-Familie muss ipv4 oder ipv6 sein")
    version = 4 if family == "ipv4" else 6
    networks: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for raw in str(text or "").splitlines():
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";")):
            continue
        for marker in ("#", ";"):
            if marker in line:
                line = line.split(marker, 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if network.version != version or not _blockable(network):
            continue
        networks.add(network)
        if len(networks) >= max_entries * 4:
            collapsed = list(ipaddress.collapse_addresses(networks))
            if len(collapsed) > max_entries:
                networks = set(collapsed[:max_entries])
                break
            networks = set(collapsed)
    collapsed = list(ipaddress.collapse_addresses(networks))
    collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
    if len(collapsed) > max_entries:
        collapsed = collapsed[:max_entries]
    return [_fmt_network(net) for net in collapsed]


def default_state() -> dict:
    return {
        "version": 1,
        "enabled": False,
        "mode": DEFAULT_MODE,
        "whitelist": [],
        "countries": [],
        "feeds": {},
        "updated_at": 0,
    }


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise GeoIpError("Geo-IP-State ist korrupt")
    raw_countries = raw.get("countries")
    if raw_countries is None:
        raw_countries = []
    if not isinstance(raw_countries, list):
        raise GeoIpError("countries muss eine Liste sein")
    if len(raw_countries) > MAX_COUNTRIES:
        raise GeoIpError(f"Hoechstens {MAX_COUNTRIES} Laender erlaubt")
    countries: list[str] = []
    for item in raw_countries:
        code = normalize_country(item)
        if code not in countries:
            countries.append(code)
    countries.sort()
    raw_feeds = raw.get("feeds")
    if raw_feeds is None:
        raw_feeds = {}
    if not isinstance(raw_feeds, dict):
        raise GeoIpError("feeds muss ein Objekt sein")
    feeds: dict[str, dict] = {}
    total = 0
    for code in countries:
        raw_feed = raw_feeds.get(code)
        if not isinstance(raw_feed, dict):
            raw_feed = {}
        ipv4 = _clean_entries(
            raw_feed.get("ipv4"), "ipv4", f"Geo-IP {code} IPv4", MAX_FEED_ENTRIES
        )
        ipv6 = _clean_entries(
            raw_feed.get("ipv6"), "ipv6", f"Geo-IP {code} IPv6", MAX_FEED_ENTRIES
        )
        total += len(ipv4) + len(ipv6)
        if total > MAX_TOTAL_ENTRIES:
            raise GeoIpError(
                f"Zu viele Geo-IP-Eintraege insgesamt (max. {MAX_TOTAL_ENTRIES})"
            )
        error = str(raw_feed.get("error") or "").replace("\n", " ").strip()[:240]
        feeds[code] = {
            "ipv4": ipv4,
            "ipv6": ipv6,
            "updated_at": _int(
                raw_feed.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295
            ),
            "error": error,
        }
    whitelist = parse_whitelist(raw.get("whitelist"))
    return {
        "version": 1,
        "enabled": _bool(raw.get("enabled"), False),
        "mode": normalize_mode(raw.get("mode")),
        "whitelist": whitelist,
        "countries": countries,
        "feeds": feeds,
        "updated_at": _int(raw.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295),
    }


def effective_entries(state: dict) -> tuple[list[str], list[str]]:
    if not state.get("enabled"):
        return [], []
    by_family: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {
        "ipv4": set(),
        "ipv6": set(),
    }
    for code in state.get("countries") or []:
        feed = (state.get("feeds") or {}).get(code) or {}
        for family in FAMILIES:
            for entry in feed.get(family) or []:
                try:
                    network = ipaddress.ip_network(str(entry), strict=False)
                except ValueError:
                    continue
                version = 4 if family == "ipv4" else 6
                if network.version == version and _blockable(network):
                    by_family[family].add(network)
    result: list[str] = []
    for family in FAMILIES:
        collapsed = list(ipaddress.collapse_addresses(by_family[family]))
        collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
        result.append([_fmt_network(net) for net in collapsed])
    return result[0], result[1]


def effective_whitelist(state: dict) -> tuple[list[str], list[str]]:
    by_family: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {
        "ipv4": set(),
        "ipv6": set(),
    }
    for entry in state.get("whitelist") or []:
        try:
            network = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            continue
        family = "ipv4" if network.version == 4 else "ipv6"
        by_family[family].add(network)
    result: list[str] = []
    for family in FAMILIES:
        collapsed = list(ipaddress.collapse_addresses(by_family[family]))
        collapsed.sort(key=lambda net: (int(net.network_address), net.prefixlen))
        result.append([_fmt_network(net) for net in collapsed])
    return result[0], result[1]


def summary(state: dict) -> dict:
    v4, v6 = effective_entries(state)
    feeds = state.get("feeds") or {}
    countries = state.get("countries") or []
    errors = 0
    latest = 0
    pending = 0
    for code in countries:
        feed = feeds.get(code) or {}
        if feed.get("error"):
            errors += 1
        updated = int(feed.get("updated_at") or 0)
        if updated:
            latest = max(latest, updated)
        if not feed.get("ipv4") and not feed.get("ipv6"):
            pending += 1
    return {
        "enabled": bool(state.get("enabled")),
        "mode": state.get("mode", DEFAULT_MODE),
        "whitelist": len(state.get("whitelist") or []),
        "countries": len(countries),
        "errors": errors,
        "pending": pending,
        "entries_ipv4": len(v4),
        "entries_ipv6": len(v6),
        "entries_raw": sum(
            len((feed or {}).get("ipv4") or []) + len((feed or {}).get("ipv6") or [])
            for feed in feeds.values()
        ),
        "last_update": latest or int(state.get("updated_at") or 0),
    }


def _german_translator():
    try:
        return gettext.translation(
            "iso_3166-1", localedir=LOCALE_DIR, languages=["de"], fallback=False
        )
    except Exception:  # noqa: BLE001 - gettext/locale files may be missing
        return None


def country_choices(lang: str = "de") -> list[dict]:
    """Return ISO 3166-1 entries localized for the UI with bilingual search."""
    use_german = str(lang or "de").strip().lower().startswith("de")
    translator = _german_translator()
    choices: list[dict] = []
    try:
        data = json.loads(ISO_CODES_FILE.read_text(encoding="utf-8"))
        for item in data.get("3166-1", []):
            code = str(item.get("alpha_2") or "").strip().lower()
            if not COUNTRY_RE.fullmatch(code):
                continue
            english = str(item.get("common_name") or item.get("name") or code.upper())
            german = ""
            if translator is not None:
                try:
                    german = str(translator.gettext(english) or "").strip()
                except Exception:  # noqa: BLE001
                    german = ""
            if not german or german == english:
                german = FALLBACK_DE.get(code, "")
            display = german if use_german and german else english
            search = " ".join(
                part for part in (english, german, code.upper(), code) if part
            )
            choices.append(
                {
                    "code": code,
                    "name": display,
                    "name_en": english,
                    "name_de": german,
                    "search": search,
                }
            )
    except (OSError, ValueError, AttributeError):
        for code, name in FALLBACK_COUNTRIES:
            german = FALLBACK_DE.get(code, "")
            display = german if use_german and german else name
            search = " ".join(part for part in (name, german, code.upper(), code) if part)
            choices.append(
                {
                    "code": code,
                    "name": display,
                    "name_en": name,
                    "name_de": german,
                    "search": search,
                }
            )
    seen: set[str] = set()
    unique: list[dict] = []
    for item in choices:
        if item["code"] in seen:
            continue
        seen.add(item["code"])
        unique.append(item)
    unique.sort(key=lambda item: item["name"].casefold())
    return unique


def country_feed_url(code: str, family: str) -> str:
    cc = normalize_country(code)
    if family == "ipv4":
        return URL_V4.format(cc=cc)
    if family == "ipv6":
        return URL_V6.format(cc=cc)
    raise GeoIpError("Geo-IP-Familie muss ipv4 oder ipv6 sein")


def new_country_feed() -> dict:
    return {"ipv4": [], "ipv6": [], "updated_at": 0, "error": ""}


def clean_url_preview(code: str) -> dict:
    return {"ipv4": country_feed_url(code, "ipv4"), "ipv6": country_feed_url(code, "ipv6")}
