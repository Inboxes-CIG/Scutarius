"""External WebGUI access settings (allowed WAN source IPs/CIDRs)."""

from __future__ import annotations

import ipaddress
import re

import config as appconfig

MAX_IPS = 64
ENABLED_KEY = "gui_access_enabled"
IPS_KEY = "gui_access_ips"


class GuiAccessError(ValueError):
    pass


def _network(value: object) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    text = str(value or "").strip()
    if not text:
        raise GuiAccessError("Quell-IP/CIDR fehlt")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise GuiAccessError(f"Ungueltige Quell-IP/CIDR: {value!r}") from exc
    if network.prefixlen == 0:
        raise GuiAccessError("0.0.0.0/0 und ::/0 sind nicht erlaubt")
    return network


def parse_ips(value: object, strict: bool = True) -> list[str]:
    if isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    elif isinstance(value, str):
        items = re.split(r"[\s,;]+", value.strip())
    elif value is None:
        items = []
    else:
        if strict:
            raise GuiAccessError("Erlaubte Quell-IPs muessen eine Liste sein")
        items = []
    result: list[str] = []
    seen: set[str] = set()
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        try:
            network = _network(text)
        except GuiAccessError:
            if strict:
                raise
            continue
        normalized = str(network)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
            if len(result) > MAX_IPS:
                if strict:
                    raise GuiAccessError(f"Hoechstens {MAX_IPS} Quell-IPs/CIDRs erlaubt")
                result = result[:MAX_IPS]
                break
    result.sort(
        key=lambda item: (
            ipaddress.ip_network(item).version,
            int(ipaddress.ip_network(item).network_address),
            ipaddress.ip_network(item).prefixlen,
        )
    )
    return result


def normalize_settings(raw: object, strict: bool = True) -> dict:
    data = raw if isinstance(raw, dict) else {}
    enabled_raw = data.get(ENABLED_KEY, False)
    if isinstance(enabled_raw, bool):
        enabled = enabled_raw
    else:
        enabled = str(enabled_raw or "").strip().lower() in ("1", "true", "on", "yes", "ja")
    ips = parse_ips(data.get(IPS_KEY), strict=strict)
    if strict and enabled and not ips:
        raise GuiAccessError("Externer GUI-Zugriff aktiv: mindestens eine Quell-IP/CIDR angeben")
    return {"enabled": enabled, "ips": ips}


def load_settings(cfg: dict | None = None) -> dict:
    data = appconfig.load_config() if cfg is None else cfg
    return normalize_settings(data, strict=False)


def active_networks(cfg: dict) -> list[str]:
    settings = load_settings(cfg)
    if not settings["enabled"]:
        return []
    return settings["ips"]
