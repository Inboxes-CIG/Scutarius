"""DNS filtering (blocklists, allowlist, custom rules) for fw01 (Phase 8).

The GUI owns /etc/scutarius/dns-filter.json. The root helper fetches blocklist
sources (HTTP/HTTPS only, time limited; no size/count cap) and renders the dnsmasq drop-in
/etc/dnsmasq.d/scutarius-filter.conf, validates it with `dnsmasq --test` and
restarts dnsmasq with rollback.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
import uuid

STATE_FILE = "dns-filter.json"
FILTER_CONF_FILE = "/etc/dnsmasq.d/scutarius-filter.conf"
BACKUP_PREFIX = "dnsfilter-"

MODES = {
    "nullip": "Null-IP (0.0.0.0 / ::)",
    "nxdomain": "NXDOMAIN (lokal ablehnen)",
}
MAX_SOURCES = 20
MAX_SOURCE_DOMAINS = None
MAX_TOTAL_DOMAINS = None
MAX_CUSTOM = 5000
MAX_INPUT_DOMAINS = 2000
MAX_URL_LENGTH = 500
MAX_BLOCKLIST_BYTES = None
MAX_LINE_LENGTH = 512

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{3,31}$")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
URL_FORBIDDEN_RE = re.compile(r"[\s\x00-\x1f\x7f]")


class DnsFilterError(ValueError):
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
            raise DnsFilterError(f"{what} fehlt")
        number = default
    else:
        if isinstance(value, bool):
            raise DnsFilterError(f"{what} ist ungueltig")
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise DnsFilterError(f"{what} ist ungueltig: {value!r}")
        number = int(text)
    if minimum is not None and number < minimum:
        raise DnsFilterError(f"{what} muss mindestens {minimum} sein")
    if maximum is not None and number > maximum:
        raise DnsFilterError(f"{what} darf hoechstens {maximum} sein")
    return number


def _text(value: object, what: str, max_len: int, required: bool = False) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if required and not text:
        raise DnsFilterError(f"{what} fehlt")
    if len(text) > max_len:
        raise DnsFilterError(f"{what} darf hoechstens {max_len} Zeichen haben")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise DnsFilterError(f"{what} enthaelt Steuerzeichen")
    return text


def _ident(value: object) -> str:
    ident = str(value or "").strip().lower() or uuid.uuid4().hex[:12]
    if not ID_RE.fullmatch(ident):
        raise DnsFilterError(
            f"Ungueltige ID {value!r} (4-32 Zeichen: Kleinbuchstaben, Ziffern, _ -)"
        )
    return ident


def normalize_domain(value: object, what: str = "Domain") -> str:
    text = str(value or "").strip().lower()
    if text.startswith("||"):
        text = text[2:]
        # tolerate common adblock suffixes: ||domain^ / ||domain^$third-party
        for sep in ("^", "$", "/"):
            if sep in text:
                text = text.split(sep, 1)[0]
    if text.startswith("*."):
        text = text[2:]
    text = text.lstrip(".")
    text = text.rstrip(".")
    if not text:
        raise DnsFilterError(f"{what} fehlt")
    if len(text) > 253:
        raise DnsFilterError(f"{what} ist zu lang (max. 253 Zeichen)")
    if any(ord(ch) > 127 for ch in text):
        try:
            text = text.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise DnsFilterError(f"{what} ist ungueltig: {value!r}") from exc
    if not re.fullmatch(r"[a-z0-9.-]+", text):
        raise DnsFilterError(f"{what} enthaelt ungueltige Zeichen: {value!r}")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        raise DnsFilterError(f"{what} muss ein Domainname sein, keine IP: {value!r}")
    labels = text.split(".")
    if len(labels) < 2:
        raise DnsFilterError(f"{what} braucht mindestens zwei Labels: {value!r}")
    if labels[-1].isdigit():
        raise DnsFilterError(f"{what} hat eine ungueltige Endung: {value!r}")
    for label in labels:
        if not LABEL_RE.fullmatch(label):
            raise DnsFilterError(f"{what} ist ungueltig: {value!r}")
    return text


def parse_domain_input(value: object, what: str = "Domain") -> list[str]:
    """Parse a textarea/comma separated list of domains (strict)."""
    text = str(value or "").strip()
    if not text:
        raise DnsFilterError("Mindestens eine Domain angeben")
    if len(text) > 200000:
        raise DnsFilterError("Eingabe ist zu lang")
    result: list[str] = []
    seen: set[str] = set()
    for token in re.split(r"[\s,;]+", text):
        if not token:
            continue
        domain = normalize_domain(token, what)
        if domain not in seen:
            seen.add(domain)
            result.append(domain)
        if len(result) > MAX_INPUT_DOMAINS:
            raise DnsFilterError(
                f"Zu viele Domains pro Eingabe (max. {MAX_INPUT_DOMAINS})"
            )
    if not result:
        raise DnsFilterError("Mindestens eine Domain angeben")
    return result


def normalize_source_url(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise DnsFilterError("Quell-URL fehlt")
    if len(raw) > MAX_URL_LENGTH:
        raise DnsFilterError(f"Quell-URL darf hoechstens {MAX_URL_LENGTH} Zeichen haben")
    if URL_FORBIDDEN_RE.search(raw):
        raise DnsFilterError("Quell-URL enthaelt Leer- oder Steuerzeichen")
    parts = urllib.parse.urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise DnsFilterError("Quell-URL muss mit http:// oder https:// beginnen")
    if not parts.netloc or not parts.hostname:
        raise DnsFilterError("Quell-URL braucht einen Host")
    if parts.username is not None or parts.password is not None:
        raise DnsFilterError("Quell-URL darf keine Zugangsdaten enthalten")
    try:
        port = parts.port
    except ValueError as exc:
        raise DnsFilterError("Quell-URL hat einen ungueltigen Port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise DnsFilterError("Quell-URL hat einen ungueltigen Port")
    return urllib.parse.urlunsplit(
        (scheme, parts.netloc, parts.path or "/", parts.query, "")
    )


def _clean_domains(value: object, what: str, max_items: int | None) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise DnsFilterError(f"{what} muss eine Liste sein")
    if max_items is not None and len(value) > max_items:
        raise DnsFilterError(f"{what}: hoechstens {max_items} Eintraege erlaubt")
    result: set[str] = set()
    for item in value:
        result.add(normalize_domain(item, what))
    return sorted(result)


def normalize_source(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise DnsFilterError("Quelle ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Quellen-Name", 64, required=True)
    description = _text(raw.get("description"), "Beschreibung", 160)
    url = normalize_source_url(raw.get("url"))
    domains_raw = raw.get("domains")
    if domains_raw is None:
        domains_raw = []
    if not isinstance(domains_raw, list):
        raise DnsFilterError("Quellen-Domains muessen eine Liste sein")
    domains = _clean_domains(domains_raw, f"Quelle {name}", MAX_SOURCE_DOMAINS)
    return {
        "id": ident,
        "name": name,
        "description": description,
        "url": url,
        "enabled": _bool(raw.get("enabled"), True),
        "updated_at": _int(raw.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295),
        "error": _text(raw.get("error"), "Quellen-Fehler", 200),
        "domains": domains,
    }


def default_state() -> dict:
    return {
        "version": 1,
        "enabled": False,
        "mode": "nullip",
        "custom_block": [],
        "custom_allow": [],
        "sources": [],
    }


def normalize_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise DnsFilterError("DNS-Filter-State ist korrupt")
    mode = str(raw.get("mode") or "nullip").strip().lower()
    if mode not in MODES:
        raise DnsFilterError("Modus muss nullip oder nxdomain sein")
    custom_block = _clean_domains(raw.get("custom_block"), "Custom-Blockliste", MAX_CUSTOM)
    custom_allow = _clean_domains(raw.get("custom_allow"), "Allowlist", MAX_CUSTOM)
    raw_sources = raw.get("sources")
    if raw_sources is None:
        raw_sources = []
    if not isinstance(raw_sources, list):
        raise DnsFilterError("sources muss eine Liste sein")
    if len(raw_sources) > MAX_SOURCES:
        raise DnsFilterError(f"Hoechstens {MAX_SOURCES} Quellen erlaubt")
    sources: list[dict] = []
    ids: set[str] = set()
    names: set[str] = set()
    total = 0
    for item in raw_sources:
        source = normalize_source(item)
        if source["id"] in ids:
            raise DnsFilterError(f"Doppelte Quellen-ID {source['id']}")
        key = source["name"].casefold()
        if key in names:
            raise DnsFilterError(f"Doppelter Quellen-Name {source['name']!r}")
        ids.add(source["id"])
        names.add(key)
        total += len(source["domains"])
        if MAX_TOTAL_DOMAINS is not None and total > MAX_TOTAL_DOMAINS:
            raise DnsFilterError(
                f"Zu viele Quellen-Domains insgesamt (max. {MAX_TOTAL_DOMAINS})"
            )
        sources.append(source)
    return {
        "version": 1,
        "enabled": _bool(raw.get("enabled"), False),
        "mode": mode,
        "custom_block": custom_block,
        "custom_allow": custom_allow,
        "sources": sources,
    }


def _dnsmasq_domain_candidates(line: str) -> list[str] | None:
    """Extract domains from dnsmasq blocklist lines (local=/d/, address=/d/0.0.0.0)."""
    lower = line.lower()
    if not (lower.startswith("local=/") or lower.startswith("address=/") or lower.startswith("server=/")):
        return None
    payload = line.split("=", 1)[1]
    parts = [part.strip() for part in payload.split("/") if part.strip()]
    candidates: list[str] = []
    for part in parts:
        if part in ("#", "0.0.0.0", "::", "::1", "127.0.0.1"):
            continue
        try:
            ipaddress.ip_address(part)
        except ValueError:
            candidates.append(part)
    return candidates


def parse_blocklist(text: object, max_domains: int | None = None) -> dict:
    """Parse hosts/plain/Adblock/dnsmasq-style blocklist text.

    Returns {"domains": [...], "skipped": int, "truncated": bool, "lines": int}.
    """
    domains: set[str] = set()
    skipped = 0
    truncated = False
    lines = 0
    for raw in str(text or "").splitlines():
        lines += 1
        line = raw.strip()
        if not line or line[0] in ("#", "!"):
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if len(line) > MAX_LINE_LENGTH:
            skipped += 1
            continue
        dnsmasq_candidates = _dnsmasq_domain_candidates(line)
        if dnsmasq_candidates is not None:
            candidates = dnsmasq_candidates
        else:
            tokens = line.split()
            if not tokens:
                continue
            first = tokens[0]
            if first.startswith("||"):
                candidates = [first]
            else:
                try:
                    ipaddress.ip_address(first)
                except ValueError:
                    candidates = tokens
                else:
                    candidates = tokens[1:]
        for candidate in candidates:
            if len(candidate) > 253 or candidate.startswith("@@"):
                skipped += 1
                continue
            try:
                domain = normalize_domain(candidate)
            except DnsFilterError:
                skipped += 1
                continue
            if domain not in domains:
                if max_domains is not None and len(domains) >= max_domains:
                    truncated = True
                    break
                domains.add(domain)
        if truncated:
            break
    return {
        "domains": sorted(domains),
        "skipped": skipped,
        "truncated": truncated,
        "lines": lines,
    }


def effective_rules(state: dict) -> tuple[list[str], list[str]]:
    """Return (blocked_domains_sorted, allow_domains_sorted).

    Allow entries win: a blocked domain equal to or below an allowlisted
    domain is dropped from the effective blocklist. Allow subdomains of a
    blocked parent stay in the allow list (rendered as more-specific
    server=/domain/# overrides) and are not blocked themselves.
    """
    blocked: set[str] = set(state.get("custom_block") or [])
    for source in state.get("sources") or []:
        if source.get("enabled", True):
            blocked.update(source.get("domains") or [])
    allows = set(state.get("custom_allow") or [])

    def covered(domain: str) -> bool:
        parts = domain.split(".")
        for index in range(len(parts) - 1):
            if ".".join(parts[index:]) in allows:
                return True
        return False

    effective = sorted(domain for domain in blocked if not covered(domain))
    return effective, sorted(allows)


def render_filter_conf(state: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 DNS-Filter - GENERATED by scutarius (dnsfilter.py)",
        "# Manual edits are overwritten by DNS-Filter/Interfaces apply.",
        "# ============================================================================",
    ]
    if not state.get("enabled"):
        lines.append("# DNS-Filter deaktiviert (keine Sperrregeln)")
        return "\n".join(lines) + "\n"
    blocked, allows = effective_rules(state)
    mode = state.get("mode", "nullip")
    lines.append(
        f"# Modus: {mode} - {len(blocked)} Sperrdomains, {len(allows)} Allowlist-Eintraege"
    )
    if allows:
        lines.append("# Allowlist (Ausnahmen, umgehen die Blockliste)")
        for domain in allows:
            lines.append(f"server=/{domain}/#")
    if blocked:
        lines.append("# Blockliste")
        if mode == "nxdomain":
            for domain in blocked:
                lines.append(f"local=/{domain}/")
        else:
            for domain in blocked:
                lines.append(f"address=/{domain}/0.0.0.0")
                lines.append(f"address=/{domain}/::")
    if not blocked and not allows:
        lines.append("# Keine aktiven Filterregeln")
    return "\n".join(lines) + "\n"


def summary(state: dict) -> dict:
    blocked, allows = effective_rules(state)
    sources = state.get("sources") or []
    return {
        "enabled": bool(state.get("enabled")),
        "mode": state.get("mode", "nullip"),
        "custom_block": len(state.get("custom_block") or []),
        "custom_allow": len(state.get("custom_allow") or []),
        "sources": len(sources),
        "sources_enabled": sum(1 for source in sources if source.get("enabled", True)),
        "source_domains": sum(len(source.get("domains") or []) for source in sources),
        "effective_blocked": len(blocked),
        "allow_entries": len(allows),
        "error_sources": sum(1 for source in sources if source.get("error")),
    }
