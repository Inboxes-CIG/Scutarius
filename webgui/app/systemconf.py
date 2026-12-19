"""System-level configuration models (NTP / chrony) for scutarius.

Kept separate from the root helper so the web app can validate forms before
asking the privileged helper to render and apply the configuration.
"""

from __future__ import annotations

import ipaddress
import re

NTP_FILE = "ntp.json"
CHRONY_SOURCES = "/etc/chrony/sources.d/scutarius.sources"
CHRONY_CONF = "/etc/chrony/conf.d/scutarius.conf"
CHRONY_UBUNTU_SOURCES = "/etc/chrony/sources.d/ubuntu-ntp-pools.sources"
CHRONY_DISABLED_DIR = "/etc/chrony/scutarius-disabled"

HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class SystemConfigError(ValueError):
    pass


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _as_bool(value: object, default: bool, what: str) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "on", "yes", "ja"):
        return True
    if text in ("0", "false", "off", "no", "nein", ""):
        return False
    raise SystemConfigError(f"Ungueltiger Wert fuer {what}: {value!r}")


def _as_int(value: object, default: int, what: str, low: int, high: int) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise SystemConfigError(f"Ungueltiger Wert fuer {what}: {value!r}")
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise SystemConfigError(f"Ungueltiger Wert fuer {what}: {value!r}") from exc
    if not low <= number <= high:
        raise SystemConfigError(f"{what} muss zwischen {low} und {high} liegen")
    return number


def _split_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[\s,;]+", value.strip())
    elif isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(re.split(r"[\s,;]+", str(item).strip()))
    else:
        raise SystemConfigError("Ungueltige Liste")
    return [part.strip() for part in parts if part.strip()]


# ---------------------------------------------------------------------------
# NTP / chrony
# ---------------------------------------------------------------------------
def default_ntp() -> dict:
    return {
        "client_enabled": True,
        "servers": ["ntp.ubuntu.com"],
        "pool_mode": True,
        "nts": False,
        "server_enabled": False,
        "allow": [],
        "local_stratum": 0,
    }


def normalize_host(value: object, what: str) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 253 or any(ch.isspace() or ord(ch) < 32 for ch in text):
        raise SystemConfigError(f"Ungueltiger {what}: {value!r}")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not HOST_RE.fullmatch(text) or ".." in text:
        raise SystemConfigError(f"Ungueltiger {what}: {value!r}")
    return text


def _normalize_allow(value: object) -> list[str]:
    networks: list[str] = []
    for token in _split_list(value):
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise SystemConfigError(f"Ungueltiges Erlaubnis-Netz: {token!r}") from exc
        if network.is_unspecified or network.prefixlen == 0:
            raise SystemConfigError("0.0.0.0/0 bzw. ::/0 ist fuer NTP-Server nicht erlaubt")
        text = str(network)
        if text not in networks:
            networks.append(text)
    if len(networks) > 16:
        raise SystemConfigError("Hoechstens 16 Erlaubnis-Netze")
    return networks


def normalize_ntp(raw: object) -> dict:
    defaults = default_ntp()
    if not isinstance(raw, dict):
        raise SystemConfigError("NTP-Zustand ist korrupt")
    client_enabled = _as_bool(raw.get("client_enabled"), defaults["client_enabled"], "NTP-Client")
    pool_mode = _as_bool(raw.get("pool_mode"), defaults["pool_mode"], "Pool-Modus")
    nts = _as_bool(raw.get("nts"), defaults["nts"], "NTS")
    server_enabled = _as_bool(
        raw.get("server_enabled"), defaults["server_enabled"], "NTP-Server"
    )
    servers_raw = raw.get("servers", defaults["servers"])
    if isinstance(servers_raw, str):
        parts = [line.strip() for line in servers_raw.splitlines() if line.strip()]
    elif isinstance(servers_raw, (list, tuple)):
        parts = [str(item).strip() for item in servers_raw if str(item).strip()]
    else:
        raise SystemConfigError("NTP-Serverliste ungueltig")
    servers: list[str] = []
    for item in parts:
        host = normalize_host(item, "NTP-Server")
        if host not in servers:
            servers.append(host)
    if len(servers) > 16:
        raise SystemConfigError("Hoechstens 16 NTP-Server")
    if client_enabled and not servers:
        raise SystemConfigError("Mindestens ein NTP-Server ist fuer den Client erforderlich")
    allow = _normalize_allow(raw.get("allow"))
    local_stratum = _as_int(
        raw.get("local_stratum"), defaults["local_stratum"], "Lokale Stratum", 0, 15
    )
    return {
        "client_enabled": client_enabled,
        "servers": servers,
        "pool_mode": pool_mode,
        "nts": nts,
        "server_enabled": server_enabled,
        "allow": allow,
        "local_stratum": local_stratum,
    }


def render_chrony_sources(ntp: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 chrony sources - GENERATED by scutarius (System > NTP)",
        "# Source: /etc/scutarius/ntp.json - manual edits are overwritten.",
        "# ============================================================================",
    ]
    if not ntp.get("client_enabled") or not ntp.get("servers"):
        lines.append("# NTP client disabled (no upstream sources)")
        return "\n".join(lines) + "\n"
    nts = " nts" if ntp.get("nts") else ""
    for host in ntp["servers"]:
        if ntp.get("pool_mode"):
            lines.append(f"pool {host} iburst maxsources 4{nts}")
        else:
            lines.append(f"server {host} iburst{nts}")
    return "\n".join(lines) + "\n"


def render_chrony_conf(ntp: dict) -> str:
    lines = [
        "# ============================================================================",
        "# fw01 chrony server options - GENERATED by scutarius (System > NTP)",
        "# Source: /etc/scutarius/ntp.json - manual edits are overwritten.",
        "# ============================================================================",
    ]
    if not ntp.get("server_enabled"):
        lines.append("# NTP server disabled")
        return "\n".join(lines) + "\n"
    allow = ntp.get("allow") or []
    if allow:
        for network in allow:
            lines.append(f"allow {network}")
    else:
        lines.append("# NTP server enabled but no allowed client networks configured")
    stratum = int(ntp.get("local_stratum") or 0)
    if stratum > 0:
        lines.append(f"local stratum {stratum}")
    return "\n".join(lines) + "\n"
