"""Central configuration for the scutarius web GUI."""

from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

PRODUCT_NAME = "Scutarius"
PRODUCT_VENDOR = "Inboxes"
PRODUCT_VERSION = "0.8.41"

STATE_DIR = Path(os.environ.get("SCUTARIUS_STATE_DIR", "/etc/scutarius"))
ROOT_HELPER = "/usr/local/sbin/scutarius-root"

SERVICES = {
    "nftables": "Firewall (nftables)",
    "suricata": "Suricata IPS",
    "strongswan": "IPsec (strongSwan)",
    "wg-quick@wg0": "WireGuard",
    "ocserv": "OpenConnect VPN",
    "scutarius-openvpn-user": "OpenVPN User-VPN",
    "scutarius-openvpn-s2s-server": "OpenVPN Site-to-Site",
    "dnsmasq": "DHCP/DNS (dnsmasq)",
    "scutarius": "WebGUI",
    "ssh": "SSH",
    "fail2ban": "Fail2Ban",
}
UNITS = list(SERVICES.keys())

DEFAULT_CONFIG = {
    "site_name": "fw01",
    "hostname": "fw01",
    "fqdn": "fw01.lan",
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_ip": "192.168.56.10",
    "lan_net": "192.168.56.0/24",
    "management_interface": "lan0",
    "management_ip": "192.168.56.10",
    "gui_port": 8443,
    "gui_access_enabled": False,
    "gui_access_ips": [],
    "wg_endpoint": "192.168.56.10",
    "wg_net": "10.10.0.0/24",
    "wg_port": 51820,
    "ipsec_pool": "10.20.0.0/24",
}

SESSION_HOURS = 8
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 300


def load_config() -> dict:
    import json

    cfg = dict(DEFAULT_CONFIG)
    raw: dict = {}
    try:
        with open(STATE_DIR / "config.json", "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        if isinstance(loaded, dict):
            raw = loaded
            cfg.update(raw)
    except (OSError, ValueError):
        pass
    if "hostname" not in raw and raw.get("site_name"):
        cfg["hostname"] = str(raw["site_name"])
    if "fqdn" not in raw:
        cfg["fqdn"] = f"{cfg.get('hostname') or 'fw01'}.lan"
    return cfg


def effective_fqdn(cfg: dict | None = None) -> str:
    """Return the configured FQDN, falling back to hostname.lan / fw01.lan."""
    if cfg is None:
        cfg = load_config()
    fqdn = str(cfg.get("fqdn") or "").strip()
    if fqdn:
        return fqdn
    host = str(cfg.get("hostname") or cfg.get("site_name") or "fw01").strip() or "fw01"
    return f"{host}.lan"
