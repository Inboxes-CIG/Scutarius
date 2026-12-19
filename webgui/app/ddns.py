"""Dynamic DNS state and helpers for fw01 (Phase 18).

State lives in /etc/scutarius/ddns.json version 1:

    {"version": 1,
     "entries": [{"id", "name", "enabled", "provider": "duckdns"|"dyndns2"|"custom",
                  "hostname", "domain", "username", "password", "token",
                  "url", "interface", "ip_url"}]}

Secrets are stored in ddns.json (scutarius 0600, excluded from backups without
secrets). The root helper uses build_update_request() to call the provider
with curl and stores runtime results in /run/scutarius-ddns-state.json.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
import uuid

import diagnostics

STATE_FILE = "ddns.json"
PROVIDERS = ("duckdns", "ipv64", "dyndns2", "custom")
PROVIDER_LABELS = {
    "duckdns": "DuckDNS",
    "ipv64": "IPv64.net",
    "dyndns2": "DynDNS2 / No-IP",
    "custom": "Custom URL",
}
DEFAULT_DYNDNS2_URL = "https://dynupdate.no-ip.com/nic/update"
IPV64_UPDATE_URL = "https://ipv64.net/nic/update"
DEFAULT_IP_URL = "https://api.ipify.org"
MAX_ENTRIES = 20
ID_RE = re.compile(r"^[a-f0-9]{12}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}$")
DUCKDNS_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DUCKDNS_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~-]{8,128}$")
PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")


class DdnsError(ValueError):
    pass


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "on", "yes", "ja")


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise DdnsError(f"{what} fehlt")
    if len(text) > max_len:
        raise DdnsError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise DdnsError(f"{what} enthaelt Steuerzeichen")
    return text


def _secret(value: object, what: str, required: bool = True, max_len: int = 256) -> str:
    text = str(value or "")
    if not text.strip():
        if required:
            raise DdnsError(f"{what} fehlt")
        return ""
    if len(text) > max_len:
        raise DdnsError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise DdnsError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise DdnsError(f"Ungueltige DDNS-ID {value!r}")
    return ident


def _hostname(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise DdnsError("Hostname fehlt")
    try:
        return diagnostics.clean_host(text, "Hostname")
    except diagnostics.DiagnosticsError as exc:
        raise DdnsError(str(exc)) from exc


def _url(value: object, what: str, allowed_placeholders: set[str] | None = None) -> str:
    text = str(value or "").strip()
    if not text:
        raise DdnsError(f"{what} fehlt")
    if len(text) > 500:
        raise DdnsError(f"{what} darf hoechstens 500 Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text):
        raise DdnsError(f"{what} enthaelt ungueltige Zeichen")
    stripped = text
    if "{" in text or "}" in text:
        if allowed_placeholders is None:
            raise DdnsError(f"{what} darf keine Platzhalter enthalten")
        for name in PLACEHOLDER_RE.findall(text):
            if name not in allowed_placeholders:
                raise DdnsError(f"{what}: unbekannter Platzhalter {{{name}}}")
        stripped = PLACEHOLDER_RE.sub("", text)
        if "{" in stripped or "}" in stripped:
            raise DdnsError(f"{what} enthaelt unvollstaendige Platzhalter")
    try:
        parsed = urllib.parse.urlsplit(stripped)
    except ValueError as exc:
        raise DdnsError(f"{what} ist ungueltig") from exc
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise DdnsError(f"{what} muss mit http:// oder https:// beginnen")
    if parsed.username is not None or parsed.password is not None:
        raise DdnsError(f"{what}: Zugangsdaten bitte in Benutzer/Passwort-Feldern angeben")
    return text


def normalize_entry(raw: object, interfaces: list[str] | set[str] | None = None) -> dict:
    if not isinstance(raw, dict):
        raise DdnsError("DDNS-Eintrag ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Name", 64, required=True)
    if len(name) < 2:
        raise DdnsError("Name muss mindestens 2 Zeichen haben")
    provider = str(raw.get("provider") or "").strip().lower()
    if provider not in PROVIDERS:
        raise DdnsError("Provider muss duckdns, ipv64, dyndns2 oder custom sein")
    iface = str(raw.get("interface") or "").strip()
    if iface:
        if not IFACE_RE.fullmatch(iface):
            raise DdnsError(f"Ungueltiges Interface {iface!r}")
        if interfaces is not None and iface not in set(interfaces):
            raise DdnsError(f"Unbekanntes Interface {iface!r}")
    ip_url = _url(raw.get("ip_url") or DEFAULT_IP_URL, "IP-URL")

    hostname = domain = username = password = token = url = ""
    if provider == "duckdns":
        domain = str(raw.get("domain") or "").strip().lower()
        if domain.endswith(".duckdns.org"):
            domain = domain[: -len(".duckdns.org")]
        if not domain:
            raise DdnsError("DuckDNS-Domain fehlt")
        if not DUCKDNS_DOMAIN_RE.fullmatch(domain):
            raise DdnsError("Ungueltige DuckDNS-Domain (nur Kleinbuchstaben, Ziffern, Bindestrich)")
        token = str(raw.get("token") or "").strip()
        if not token:
            raise DdnsError("DuckDNS-Token fehlt")
        if not DUCKDNS_TOKEN_RE.fullmatch(token):
            raise DdnsError("Ungueltiger DuckDNS-Token")
        hostname = f"{domain}.duckdns.org"
    elif provider == "ipv64":
        domain = str(raw.get("domain") or "").strip().lower()
        if not domain:
            raise DdnsError("IPv64-Domain fehlt")
        domain = _hostname(domain)
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            raise DdnsError("IPv64-Domain muss ein Hostname sein")
        token = str(raw.get("token") or "").strip()
        if not token:
            raise DdnsError("IPv64-Update-Token fehlt")
        if not DUCKDNS_TOKEN_RE.fullmatch(token):
            raise DdnsError("Ungueltiger IPv64-Update-Token")
        url_text = str(raw.get("url") or "").strip()
        url = _url(url_text, "Update-Endpunkt") if url_text else ""
        hostname = domain
    elif provider == "dyndns2":
        hostname = _hostname(raw.get("hostname"))
        username = _text(raw.get("username"), "Benutzername", 128, required=True)
        password = _secret(raw.get("password"), "Passwort", required=True)
        url = _url(raw.get("url") or DEFAULT_DYNDNS2_URL, "Update-URL")
    else:  # custom
        hostname = _hostname(raw.get("hostname"))
        url = _url(raw.get("url"), "Update-URL", allowed_placeholders={"ip", "hostname"})
        if "{ip}" not in url:
            raise DdnsError("Custom-URL muss den Platzhalter {ip} enthalten")
        username = _text(raw.get("username"), "Benutzername", 128)
        password = _secret(raw.get("password"), "Passwort", required=False)
        if bool(username) != bool(password):
            raise DdnsError("Benutzername und Passwort muessen gemeinsam gesetzt werden")

    return {
        "id": ident,
        "name": name,
        "enabled": _bool(raw.get("enabled"), True),
        "provider": provider,
        "hostname": hostname,
        "domain": domain,
        "username": username,
        "password": password,
        "token": token,
        "url": url,
        "interface": iface,
        "ip_url": ip_url,
    }


def default_state() -> dict:
    return {"version": 1, "entries": []}


def normalize_state(raw: object, interfaces: list[str] | set[str] | None = None) -> dict:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise DdnsError("DDNS-State ist korrupt")
    raw_entries = raw.get("entries")
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list):
        raise DdnsError("entries muss eine Liste sein")
    if len(raw_entries) > MAX_ENTRIES:
        raise DdnsError(f"Hoechstens {MAX_ENTRIES} DDNS-Eintraege erlaubt")
    entries: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    for item in raw_entries:
        entry = normalize_entry(item, interfaces)
        if entry["id"] in ids:
            raise DdnsError(f"Doppelte DDNS-ID {entry['id']}")
        if entry["name"].casefold() in names:
            raise DdnsError(f"Doppelter DDNS-Name {entry['name']!r}")
        ids.add(entry["id"])
        names.add(entry["name"].casefold())
        entries.append(entry)
    entries.sort(key=lambda e: (e["name"].casefold(), e["id"]))
    return {"version": 1, "entries": entries}


def find_entry(state: dict, entry_id: str) -> dict | None:
    ident = str(entry_id or "").strip().lower()
    return next((e for e in state.get("entries") or [] if e.get("id") == ident), None)


def build_update_request(entry: dict, ip: str) -> dict:
    """Return the provider request for one DDNS entry and IP address."""
    value = str(ip or "").strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise DdnsError(f"Ungueltige IP-Adresse {ip!r}") from exc
    value = str(address)
    provider = entry.get("provider")
    if provider == "duckdns":
        query = urllib.parse.urlencode(
            {"domains": entry.get("domain", ""), "token": entry.get("token", ""), "ip": value}
        )
        return {
            "url": "https://www.duckdns.org/update?" + query,
            "username": "",
            "password": "",
            "mode": "duckdns",
        }
    if provider == "ipv64":
        base = str(entry.get("url") or IPV64_UPDATE_URL)
        separator = "&" if "?" in base else "?"
        ip_key = "ip" if address.version == 4 else "ip6"
        query = urllib.parse.urlencode(
            {
                "key": entry.get("token", ""),
                "domain": entry.get("domain", ""),
                ip_key: value,
            }
        )
        return {
            "url": base + separator + query,
            "username": "",
            "password": "",
            "mode": "ipv64",
        }
    if provider == "dyndns2":
        base = str(entry.get("url") or DEFAULT_DYNDNS2_URL)
        separator = "&" if "?" in base else "?"
        query = urllib.parse.urlencode({"hostname": entry.get("hostname", ""), "myip": value})
        return {
            "url": base + separator + query,
            "username": str(entry.get("username") or ""),
            "password": str(entry.get("password") or ""),
            "mode": "dyndns2",
        }
    if provider == "custom":
        url = str(entry.get("url") or "")
        url = url.replace("{ip}", urllib.parse.quote(value, safe=""))
        url = url.replace("{hostname}", urllib.parse.quote(str(entry.get("hostname") or ""), safe=""))
        return {
            "url": url,
            "username": str(entry.get("username") or ""),
            "password": str(entry.get("password") or ""),
            "mode": "custom",
        }
    raise DdnsError("Unbekannter DDNS-Provider")


def redact(text: object, entry: dict) -> str:
    value = str(text or "")
    for key in ("password", "token"):
        secret = str(entry.get(key) or "")
        if secret:
            value = value.replace(secret, "***")
            encoded = urllib.parse.quote(secret, safe="")
            if encoded != secret:
                value = value.replace(encoded, "***")
    return value[:400]


def summary(state: dict) -> dict:
    entries = state.get("entries") or []
    return {
        "entries": len(entries),
        "enabled": sum(1 for e in entries if e.get("enabled")),
    }
