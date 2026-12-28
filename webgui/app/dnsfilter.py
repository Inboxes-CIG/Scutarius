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
from pathlib import Path

STATE_FILE = "dns-filter.json"
FILTER_CONF_FILE = "/etc/dnsmasq.d/scutarius-filter.conf"
SOURCE_DIR = Path("/etc/scutarius/dnsfilter-sources")
BACKUP_PREFIX = "dnsfilter-"
INLINE_DOMAIN_LIMIT = 250_000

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


def _source_file_name(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if not re.fullmatch(r"[a-z0-9_-]{4,32}\.txt", text):
        raise DnsFilterError("Ungueltiger Quellen-Dateiname")
    return text


def normalize_source(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise DnsFilterError("Quelle ist korrupt")
    ident = _ident(raw.get("id"))
    name = _text(raw.get("name"), "Quellen-Name", 64, required=True)
    description = _text(raw.get("description"), "Beschreibung", 160)
    url = normalize_source_url(raw.get("url"))
    domains_file = _source_file_name(raw.get("domains_file"))
    if domains_file:
        domains: list[str] = []
        domain_count = _int(
            raw.get("domain_count"), "Quellen-Domainanzahl", 0, 0, 2_000_000_000
        )
    else:
        domains_raw = raw.get("domains")
        if domains_raw is None:
            domains_raw = []
        if not isinstance(domains_raw, list):
            raise DnsFilterError("Quellen-Domains muessen eine Liste sein")
        domains = _clean_domains(domains_raw, f"Quelle {name}", MAX_SOURCE_DOMAINS)
        domain_count = len(domains)
    return {
        "id": ident,
        "name": name,
        "description": description,
        "url": url,
        "enabled": _bool(raw.get("enabled"), True),
        "updated_at": _int(raw.get("updated_at"), "Aktualisierungszeit", 0, 0, 4294967295),
        "error": _text(raw.get("error"), "Quellen-Fehler", 200),
        "domains": domains,
        "domains_file": domains_file,
        "domain_count": domain_count,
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
        total += int(source.get("domain_count") or 0)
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


def parse_blocklist_line(raw: object) -> tuple[list[str], int]:
    """Parse one blocklist line and return (normalized_domains, skipped_count)."""
    line = str(raw or "").strip()
    if not line or line[0] in ("#", "!"):
        return [], 0
    if "#" in line:
        line = line.split("#", 1)[0].strip()
    if not line:
        return [], 0
    if len(line) > MAX_LINE_LENGTH:
        return [], 1
    dnsmasq_candidates = _dnsmasq_domain_candidates(line)
    if dnsmasq_candidates is not None:
        candidates = dnsmasq_candidates
    else:
        tokens = line.split()
        if not tokens:
            return [], 0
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
    domains: list[str] = []
    skipped = 0
    for candidate in candidates:
        if len(candidate) > 253 or candidate.startswith("@@"):
            skipped += 1
            continue
        try:
            domain = normalize_domain(candidate)
        except DnsFilterError:
            skipped += 1
            continue
        domains.append(domain)
    return domains, skipped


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
        found, line_skipped = parse_blocklist_line(raw)
        skipped += line_skipped
        for domain in found:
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


def _covered_by_allow(domain: str, allows: set[str]) -> bool:
    if not allows:
        return False
    parts = domain.split(".")
    for index in range(len(parts) - 1):
        if ".".join(parts[index:]) in allows:
            return True
    return False


def effective_rules(state: dict) -> tuple[list[str], list[str]]:
    """Return (blocked_domains_sorted, allow_domains_sorted).

    Allow entries win: a blocked domain equal to or below an allowlisted
    domain is dropped from the effective blocklist. Allow subdomains of a
    blocked parent stay in the allow list (rendered as more-specific
    server=/domain/# overrides) and are not blocked themselves.
    """
    blocked: set[str] = set(state.get("custom_block") or [])
    for source in state.get("sources") or []:
        if source.get("enabled", True) and not source.get("domains_file"):
            blocked.update(source.get("domains") or [])
    allows = set(state.get("custom_allow") or [])
    effective = sorted(domain for domain in blocked if not _covered_by_allow(domain, allows))
    return effective, sorted(allows)


def _enabled_file_sources(state: dict) -> list[dict]:
    return [
        source
        for source in (state.get("sources") or [])
        if source.get("enabled", True) and source.get("domains_file")
    ]


def iter_filter_lines(state: dict, source_dir: Path | str | None = None):
    """Yield generated dnsmasq drop-in lines, streaming file-backed sources."""
    yield "# ============================================================================"
    yield "# fw01 DNS-Filter - GENERATED by scutarius (dnsfilter.py)"
    yield "# Manual edits are overwritten by DNS-Filter/Interfaces apply."
    yield "# ============================================================================"
    if not state.get("enabled"):
        yield "# DNS-Filter deaktiviert (keine Sperrregeln)"
        return
    blocked, allows = effective_rules(state)
    file_sources = _enabled_file_sources(state)
    file_total = sum(int(source.get("domain_count") or 0) for source in file_sources)
    mode = state.get("mode", "nullip")
    yield (
        f"# Modus: {mode} - {len(blocked) + file_total} Sperrdomains, "
        f"{len(allows)} Allowlist-Eintraege"
    )
    if allows:
        yield "# Allowlist (Ausnahmen, umgehen die Blockliste)"
        for domain in allows:
            yield f"server=/{domain}/#"
    emitted = False
    if blocked:
        emitted = True
        yield "# Blockliste"
        if mode == "nxdomain":
            for domain in blocked:
                yield f"local=/{domain}/"
        else:
            for domain in blocked:
                yield f"address=/{domain}/0.0.0.0"
                yield f"address=/{domain}/::"
    if file_sources:
        base_dir = Path(source_dir) if source_dir is not None else SOURCE_DIR
        allows_set = set(allows)
        if not emitted:
            yield "# Blockliste"
        for source in file_sources:
            path = base_dir / str(source.get("domains_file") or "")
            if not path.is_file():
                raise DnsFilterError(f"Quelldatei {source.get('domains_file')} fehlt")
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    for raw in handle:
                        domain = raw.strip()
                        if not domain or _covered_by_allow(domain, allows_set):
                            continue
                        emitted = True
                        if mode == "nxdomain":
                            yield f"local=/{domain}/"
                        else:
                            yield f"address=/{domain}/0.0.0.0"
                            yield f"address=/{domain}/::"
            except OSError as exc:
                raise DnsFilterError(f"Quelldatei {source.get('domains_file')} nicht lesbar: {exc}") from exc
    if not emitted and not allows:
        yield "# Keine aktiven Filterregeln"


def render_filter_conf(state: dict, source_dir: Path | str | None = None) -> str:
    return "\n".join(iter_filter_lines(state, source_dir=source_dir)) + "\n"


def summary(state: dict) -> dict:
    blocked, allows = effective_rules(state)
    sources = state.get("sources") or []
    file_total = sum(
        int(source.get("domain_count") or 0)
        for source in sources
        if source.get("enabled", True) and source.get("domains_file")
    )
    return {
        "enabled": bool(state.get("enabled")),
        "mode": state.get("mode", "nullip"),
        "custom_block": len(state.get("custom_block") or []),
        "custom_allow": len(state.get("custom_allow") or []),
        "sources": len(sources),
        "sources_enabled": sum(1 for source in sources if source.get("enabled", True)),
        "source_domains": sum(int(source.get("domain_count") or 0) for source in sources),
        "effective_blocked": len(blocked) + file_total,
        "allow_entries": len(allows),
        "error_sources": sum(1 for source in sources if source.get("error")),
    }
